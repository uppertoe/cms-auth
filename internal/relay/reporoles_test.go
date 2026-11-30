package relay

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/cms-auth/internal/config"
)

const (
	repoHandbook = "anaes-data-lab/rch-handbooks-hugo"
	repoRegional = "anaes-data-lab/rch-regional-hugo"
	repoHome     = "anaes-data-lab/rch-dash-hugo"
)

// repoRolesConfig is a gateway broker serving three sites, each with its
// own editing role.
func repoRolesConfig(t *testing.T, apiRoot string) *config.Config {
	t.Helper()
	cfg := gatewayConfig(t)
	cfg.TrustRemoteRoles = true
	cfg.AllowedRepos = []string{repoHandbook, repoRegional, repoHome}
	cfg.RepoRoles = map[string][]string{
		"handbook": {repoHandbook},
		"regional": {repoRegional},
		"home":     {repoHome},
	}
	if apiRoot != "" {
		cfg.APIRoot = apiRoot
	}
	return cfg
}

// signIn runs /auth with the given Remote-Roles (nil sends none) and returns
// the editor in the issued session, or ok=false when sign-in was refused.
func signIn(t *testing.T, s *Server, roles *string) (Editor, string, bool) {
	t.Helper()
	h := validGatewayHeaders()
	if roles != nil {
		h[gatewayRolesHeader] = *roles
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, gatewayRequest(h))
	body := rec.Body.String()
	if !containsSuccess(body) {
		return Editor{}, "", false
	}
	tok := extractToken(t, body)
	ed, err := s.parseSession(tok)
	if err != nil {
		t.Fatalf("issued session does not parse: %v", err)
	}
	return ed, tok, true
}

func containsSuccess(body string) bool {
	return strings.Contains(body, "authorization:github:success:")
}

// apiStatus sends one proxied GET with the session token.
func apiStatus(t *testing.T, s *Server, tok, path string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api"+path, nil)
	req.Header.Set("Authorization", "token "+tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec.Code
}

// reached reports whether the proxy forwarded the request (anything other
// than its own 401 or 403).
func reached(code int) bool { return code != http.StatusUnauthorized && code != http.StatusForbidden }

func TestRepoRolesOneRoleReachesOnlyItsRepo(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := newServer(repoRolesConfig(t, gh.URL))

	ed, tok, ok := signIn(t, s, ptr("handbook"))
	if !ok {
		t.Fatal("holder of the handbook role was refused")
	}
	if !slices.Equal(ed.Repos, []string{repoHandbook}) {
		t.Fatalf("session repos = %v", ed.Repos)
	}
	if code := apiStatus(t, s, tok, "/repos/"+repoHandbook); code != http.StatusOK {
		t.Errorf("own repo: status = %d, want 200", code)
	}
	for _, other := range []string{repoRegional, repoHome} {
		if code := apiStatus(t, s, tok, "/repos/"+other+"/contents/x.md"); code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", other, code)
		}
	}
}

func TestRepoRolesTwoRolesReachBoth(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := newServer(repoRolesConfig(t, gh.URL))

	ed, tok, ok := signIn(t, s, ptr("regional, handbook"))
	if !ok {
		t.Fatal("holder of two mapped roles was refused")
	}
	if !slices.Equal(ed.Repos, []string{repoHandbook, repoRegional}) {
		t.Fatalf("session repos = %v, want both, sorted", ed.Repos)
	}
	for _, repo := range []string{repoHandbook, repoRegional} {
		if code := apiStatus(t, s, tok, "/repos/"+repo); !reached(code) {
			t.Errorf("%s: status = %d, want forwarded", repo, code)
		}
	}
	if code := apiStatus(t, s, tok, "/repos/"+repoHome); code != http.StatusForbidden {
		t.Errorf("unmapped repo: status = %d, want 403", code)
	}
}

func TestRepoRolesOneRoleForSeveralRepos(t *testing.T) {
	cfg := repoRolesConfig(t, "")
	cfg.RepoRoles["editor"] = []string{repoHandbook, repoHome}
	ed, _, ok := signIn(t, newServer(cfg), ptr("editor"))
	if !ok || !slices.Equal(ed.Repos, []string{repoHome, repoHandbook}) {
		t.Fatalf("ok=%v repos=%v, want both, sorted", ok, ed.Repos)
	}
}

func TestRepoRolesRefusals(t *testing.T) {
	cases := []struct {
		name  string
		roles *string
	}{
		{"no mapped role", ptr("user, editor")},
		{"empty Remote-Roles", ptr("")},
		{"near miss", ptr("handbooks, Handbook, handbook-editor")},
		// The group fallback cannot say which sites a person edits.
		{"no Remote-Roles, editor group present", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, ok := signIn(t, newServer(repoRolesConfig(t, "")), tc.roles); ok {
				t.Error("session issued")
			}
		})
	}
}

func TestRepoRolesRefusesTokenWithoutRepoList(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := newServer(repoRolesConfig(t, gh.URL))

	// A token from before REPO_ROLES was set carries no repository list.
	legacy := session(t, s, "jane@example.org", "Jane")
	if code := apiStatus(t, s, legacy, "/repos/"+repoHandbook); code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 so the CMS signs in again", code)
	}
	if code := apiStatus(t, s, legacy, "/user"); code != http.StatusUnauthorized {
		t.Errorf("/user: status = %d, want 401", code)
	}
}

func TestWithoutRepoRolesTokenWithoutRepoListKeepsAllRepos(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)
	tok := session(t, s, "jane@example.org", "Jane")
	if code := apiStatus(t, s, tok, "/repos/"+repoHandbook); code != http.StatusOK {
		t.Errorf("status = %d, want 200 (today's behaviour)", code)
	}
}

func TestScopedTokenKeepsItsListWithoutRepoRoles(t *testing.T) {
	// A scoped token still reaches only its own list after REPO_ROLES is
	// removed again: dropping the map never widens an issued token.
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	cfg := testConfig(t)
	cfg.APIRoot = gh.URL
	cfg.AllowedRepos = []string{repoHandbook, repoRegional}
	s := newServer(cfg)
	tok := s.mintSession(Editor{Sub: "u", Email: "jane@example.org", Name: "Jane", Exp: time.Now().Add(time.Hour).Unix(), Repos: []string{repoRegional}})
	if code := apiStatus(t, s, tok, "/repos/"+repoHandbook); code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}

func TestRepoRolesUnmappedRepoRefusedForIssuedToken(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	cfg := repoRolesConfig(t, gh.URL)
	s := newServer(cfg)
	_, tok, ok := signIn(t, s, ptr("handbook"))
	if !ok {
		t.Fatal("sign-in refused")
	}
	// The owner removes the handbook from the map; the 4-hour token must
	// stop reaching it at once, not at expiry.
	delete(cfg.RepoRoles, "handbook")
	if code := apiStatus(t, s, tok, "/repos/"+repoHandbook); code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}

func TestRepoRolesScopedPaths(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := newServer(repoRolesConfig(t, gh.URL))
	_, tok, ok := signIn(t, s, ptr("handbook"))
	if !ok {
		t.Fatal("sign-in refused")
	}
	for path, want := range map[string]int{
		"/user":       http.StatusOK, // synthesised from the editor
		"/user/repos": http.StatusForbidden,
		"/graphql":    http.StatusForbidden,
		// Encoded dot segments decode to "..", which the proxy refuses; the
		// router itself redirects literal ones to the clean path.
		"/repos/" + repoHandbook + "/contents/%2E%2E/%2E%2E/rch-regional-hugo/contents/x.md": http.StatusForbidden,
		"/repos/" + repoHandbook + "/contents/%2e/x.md":                                      http.StatusForbidden,
		"/repos/" + repoHandbook + "/contents/../../rch-regional-hugo/contents/x.md":         http.StatusTemporaryRedirect,
		// GitHub matches names without regard to case; the proxy does not.
		"/repos/Anaes-Data-Lab/rch-handbooks-hugo": http.StatusForbidden,
	} {
		if code := apiStatus(t, s, tok, path); code != want {
			t.Errorf("%s: status = %d, want %d", path, code, want)
		}
	}
}

func TestDotSegmentRefusedWithoutRepoRoles(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)
	tok := session(t, s, "jane@example.org", "Jane")
	if code := apiStatus(t, s, tok, "/repos/"+repoHandbook+"/contents/%2E%2E/%2E%2E/someone/private"); code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", code)
	}
}
