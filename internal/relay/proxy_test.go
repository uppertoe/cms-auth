package relay

import (
	"context"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func genTestKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(crand.Reader, 2048)
}

// verifyRS256 checks an RS256 signature over signingInput (the raw
// "header.claims" string) using the App public key.
func verifyRS256(key *rsa.PrivateKey, signingInput, sigB64 string) error {
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(signingInput))
	return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig)
}

// capturedCommit records the author/committer a proxied commit carried.
type capturedCommit struct {
	Author    map[string]string `json:"author"`
	Committer map[string]string `json:"committer"`
	Message   string            `json:"message"`
}

// stubGitHub serves the installation-token endpoint and a commit endpoint that
// records the authorship it received. mintCount counts token mints (for caching).
func stubGitHub(t *testing.T, gotCommit *capturedCommit, mintCount *int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/app/installations/456/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("installation mint missing app jwt")
		}
		*mintCount++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "ghs_installation",
			"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
		})
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_installation" {
			t.Errorf("/user not carrying installation token: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"login": "bot"})
	})
	mux.HandleFunc("/repos/example-org/handbook-site", func(w http.ResponseWriter, r *http.Request) {
		// An installation-token repo response OMITS the per-user permissions block.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"full_name":      "example-org/handbook-site",
			"owner":          map[string]string{"login": "example-org"},
			"default_branch": "main",
		})
	})
	mux.HandleFunc("/repos/example-org/handbook-site/git/commits", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ghs_installation" {
			t.Errorf("commit not carrying installation token")
		}
		if gotCommit != nil {
			_ = json.NewDecoder(r.Body).Decode(gotCommit)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"sha":"newsha"}`)
	})
	return httptest.NewServer(mux)
}

func proxyServer(t *testing.T, gh *httptest.Server) *Server {
	cfg := testConfig(t)
	cfg.APIRoot = gh.URL
	return newServer(cfg)
}

func session(t *testing.T, s *Server, email, name string) string {
	t.Helper()
	return s.mintSession(Editor{Sub: "u1", Email: email, Name: name, Exp: time.Now().Add(time.Hour).Unix()})
}

func TestProxyUnauthorizedWithoutSession(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/user", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// Decap's GitHub backend parses every API reply as JSON, so a refused or
// expired session must answer with GitHub's error shape, not plain text;
// otherwise the editor sees a parse error instead of the sign-in button.
func TestProxyErrorsAreJSON(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	req := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	req.Header.Set("Origin", "https://handbook.example.org")
	req.Header.Set("Authorization", "token not-a-session")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want JSON", ct)
	}
	var body struct{ Message string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Message != "Bad credentials" {
		t.Fatalf("body = %q (err %v), want GitHub's Bad credentials message", rec.Body.String(), err)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://handbook.example.org" {
		t.Fatalf("Access-Control-Allow-Origin = %q; the browser must be able to read the error", got)
	}
}

func TestProxyCORSPreflight(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	req := httptest.NewRequest(http.MethodOptions, "/api/repos/example-org/handbook-site/contents/x.md", nil)
	req.Header.Set("Origin", "https://handbook.example.org")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://handbook.example.org" {
		t.Errorf("ACAO = %q", got)
	}
}

func TestProxyRejectsDisallowedRepo(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	req := httptest.NewRequest(http.MethodGet, "/api/repos/someone/private/contents/secrets.md", nil)
	req.Header.Set("Authorization", "token "+session(t, s, "jane@example.org", "Jane"))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

// /user is SYNTHESIZED from the signed-in editor (an installation token can't
// answer /user), and it must match the identity we stamp as commit author.
func TestProxyUserSynthesizedFromEditor(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	req := httptest.NewRequest(http.MethodGet, "/api/user", nil)
	req.Header.Set("Authorization", "token "+session(t, s, "jane@example.org", "Jane Doe"))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var u map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if u["email"] != "jane@example.org" || u["name"] != "Jane Doe" {
		t.Errorf("synthetic user = %+v, want the editor identity", u)
	}
}

// GET /repos/{owner}/{repo} must carry permissions.push=true so Decap's
// hasWriteAccess() passes -- an installation-token response omits it.
func TestProxyRepoRootInjectsPushPermission(t *testing.T) {
	gh := stubGitHub(t, nil, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	req := httptest.NewRequest(http.MethodGet, "/api/repos/example-org/handbook-site", nil)
	req.Header.Set("Authorization", "token "+session(t, s, "jane@example.org", "Jane"))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var repo struct {
		Permissions map[string]bool `json:"permissions"`
		Owner       struct {
			Login string `json:"login"`
		} `json:"owner"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &repo); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if !repo.Permissions["push"] {
		t.Errorf("permissions.push not injected: %+v", repo.Permissions)
	}
	if repo.Owner.Login != "example-org" {
		t.Errorf("owner not preserved through injection: %q", repo.Owner.Login)
	}
}

// The headline behaviour: a commit is authored as the editor, committed as the
// bot — even though the CMS only ever held a session token.
func TestProxyStampsEditorAsAuthor(t *testing.T) {
	var got capturedCommit
	gh := stubGitHub(t, &got, new(int))
	defer gh.Close()
	s := proxyServer(t, gh)

	commitBody := `{"message":"Edit page","tree":"treesha","parents":["p1"]}`
	req := httptest.NewRequest(http.MethodPost,
		"/api/repos/example-org/handbook-site/git/commits", strings.NewReader(commitBody))
	req.Header.Set("Authorization", "token "+session(t, s, "jane@example.org", "Jane Doe"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if got.Author["email"] != "jane@example.org" || got.Author["name"] != "Jane Doe" {
		t.Errorf("author = %+v, want the editor", got.Author)
	}
	if got.Committer["email"] != "bot@example.org" || got.Committer["name"] != "Example CMS Bot" {
		t.Errorf("committer = %+v, want the bot", got.Committer)
	}
	if got.Message != "Edit page" {
		t.Errorf("message mangled: %q", got.Message)
	}
}

func TestInstallationTokenCached(t *testing.T) {
	mints := 0
	gh := stubGitHub(t, nil, &mints)
	defer gh.Close()
	s := proxyServer(t, gh)

	tok := "token " + session(t, s, "jane@example.org", "Jane")
	for i := 0; i < 3; i++ {
		// a genuinely proxied endpoint (/user is synthesized, mints no token)
		req := httptest.NewRequest(http.MethodGet, "/api/repos/example-org/handbook-site", nil)
		req.Header.Set("Authorization", tok)
		s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}
	if mints != 1 {
		t.Fatalf("installation token minted %d times, want 1 (cached)", mints)
	}
}

// appJWT is a real RS256 JWT verifiable with the App public key.
func TestAppJWTSignsAndVerifies(t *testing.T) {
	key := appKey(t)
	m := newInstallationTokenMinter(reqConfig{AppID: 99, Key: key, APIRoot: "https://api.github.com"}, http.DefaultClient)
	jwt, err := m.appJWT()
	if err != nil {
		t.Fatalf("appJWT: %v", err)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt has %d parts, want 3", len(parts))
	}
	if err := verifyRS256(key, parts[0]+"."+parts[1], parts[2]); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

// scopedGitHub mints a distinct token for each repository named in the mint
// request, records every mint's body, and answers any other request with 200
// while recording the path and the token it carried.
type scopedGitHub struct {
	*httptest.Server
	mints     []map[string]any
	forwarded []string // "METHOD path token"
}

func newScopedGitHub(t *testing.T) *scopedGitHub {
	t.Helper()
	g := &scopedGitHub{}
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/installations/456/access_tokens" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			g.mints = append(g.mints, body)
			repos, _ := body["repositories"].([]any)
			name := "none"
			if len(repos) == 1 {
				name, _ = repos[0].(string)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_" + name,
				"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			})
			return
		}
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		g.forwarded = append(g.forwarded, r.Method+" "+r.URL.Path+" "+tok)
		_, _ = io.WriteString(w, `{}`)
	}))
	return g
}

func scopedServer(t *testing.T, g *scopedGitHub) (*Server, string) {
	t.Helper()
	cfg := testConfig(t)
	cfg.APIRoot = g.URL
	cfg.AllowedRepos = []string{"example-org/handbook-site", "example-org/regional-site"}
	s := newServer(cfg)
	return s, "token " + session(t, s, "jane@example.org", "Jane")
}

func send(s *Server, tok, method, path string) int {
	req := httptest.NewRequest(method, "/api"+path, strings.NewReader(`{}`))
	req.Header.Set("Authorization", tok)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec.Code
}

// Every call Decap's GitHub backend makes in simple publish mode (read from
// decap-cms@3.14.1's packages/decap-cms-backend-github/src/API.ts) is
// forwarded.
func TestProxyForwardsDecapCalls(t *testing.T) {
	g := newScopedGitHub(t)
	defer g.Close()
	s, tok := scopedServer(t, g)
	const repo = "/repos/example-org/handbook-site"
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, repo},                                         // hasWriteAccess
		{http.MethodGet, repo + "/branches/main"},                      // getDefaultBranch
		{http.MethodGet, repo + "/git/trees/main:content%2Fdocs"},      // listFiles, getFileSha
		{http.MethodGet, repo + "/git/trees/main:"},                    // a file at the root
		{http.MethodGet, repo + "/git/blobs/abc123"},                   // readFile
		{http.MethodGet, repo + "/commits?path=content/a.md&sha=main"}, // readFileMetadata
		{http.MethodPost, repo + "/git/blobs"},                         // uploadBlob
		{http.MethodPost, repo + "/git/trees"},                         // createTree
		{http.MethodPost, repo + "/git/commits"},                       // createCommit
		{http.MethodPatch, repo + "/git/refs/heads/main"},              // patchBranch
	} {
		if code := send(s, tok, c.method, c.path); code != http.StatusOK {
			t.Errorf("%s %s: status = %d, want forwarded (200)", c.method, c.path, code)
		}
	}
	if len(g.forwarded) != 10 {
		t.Errorf("forwarded %d requests, want 10: %v", len(g.forwarded), g.forwarded)
	}
}

// Calls Decap does not make in simple publish mode are refused before they
// reach GitHub, even within an allowed repository.
func TestProxyRefusesOtherGitHubCalls(t *testing.T) {
	g := newScopedGitHub(t)
	defer g.Close()
	s, tok := scopedServer(t, g)
	const repo = "/repos/example-org/handbook-site"
	for _, c := range []struct{ method, path string }{
		{http.MethodPatch, repo},          // repository settings
		{http.MethodDelete, repo},         // delete the repository
		{http.MethodGet, repo + "/hooks"}, // webhooks
		{http.MethodPost, repo + "/hooks"},
		{http.MethodGet, repo + "/collaborators"}, // people
		{http.MethodPut, repo + "/collaborators/someone"},
		{http.MethodGet, repo + "/releases"},
		{http.MethodGet, repo + "/keys"}, // deploy keys
		{http.MethodGet, repo + "/actions/secrets"},
		{http.MethodPost, repo + "/forks"}, // open authoring
		{http.MethodPost, repo + "/merge-upstream"},
		{http.MethodGet, repo + "/pulls"}, // editorial workflow
		{http.MethodPost, repo + "/pulls"},
		{http.MethodPut, repo + "/issues/1/labels"},
		{http.MethodGet, repo + "/compare/a...b"},
		{http.MethodGet, repo + "/git/refs/meta/_decap_cms"},
		{http.MethodPost, repo + "/git/refs"}, // new branches or tags
		{http.MethodDelete, repo + "/git/refs/heads/main"},
		{http.MethodPatch, repo + "/git/refs/tags/v1"},
		{http.MethodGet, repo + "/contents/README.md"}, // the Contents API
		{http.MethodPut, repo + "/contents/README.md"},
		{http.MethodDelete, repo + "/contents/README.md"},
		{http.MethodGet, repo + "/commits/abc/status"},
		{http.MethodPut, repo + "/git/commits"}, // right path, wrong method
		{http.MethodDelete, repo + "/git/blobs/abc"},
		{http.MethodGet, "/rate_limit"},
		{http.MethodGet, "/user/repos"},
		{http.MethodPost, "/user"},
		{http.MethodGet, "/repos/example-org"},
		{http.MethodPost, "/graphql"},
	} {
		if code := send(s, tok, c.method, c.path); code != http.StatusForbidden {
			t.Errorf("%s %s: status = %d, want 403", c.method, c.path, code)
		}
	}
	if len(g.forwarded) != 0 || len(g.mints) != 0 {
		t.Errorf("GitHub was contacted: forwarded %v, mints %d", g.forwarded, len(g.mints))
	}
}

// Each repository gets its own installation token, scoped to that
// repository alone and cached separately; a request carries the token of
// the repository in its path.
func TestInstallationTokenPerRepository(t *testing.T) {
	g := newScopedGitHub(t)
	defer g.Close()
	s, tok := scopedServer(t, g)
	for i := 0; i < 2; i++ {
		for _, repo := range []string{"handbook-site", "regional-site"} {
			if code := send(s, tok, http.MethodGet, "/repos/example-org/"+repo+"/branches/main"); code != http.StatusOK {
				t.Fatalf("%s: status = %d", repo, code)
			}
		}
	}
	if len(g.mints) != 2 {
		t.Fatalf("minted %d tokens, want one per repository: %v", len(g.mints), g.mints)
	}
	for i, want := range []string{"handbook-site", "regional-site"} {
		repos, _ := g.mints[i]["repositories"].([]any)
		if len(repos) != 1 || repos[0] != want {
			t.Errorf("mint %d repositories = %v, want [%s]", i, g.mints[i]["repositories"], want)
		}
		perms, _ := g.mints[i]["permissions"].(map[string]any)
		if len(perms) != 1 || perms["contents"] != "write" {
			t.Errorf("mint %d permissions = %v, want contents:write only", i, perms)
		}
	}
	for _, f := range g.forwarded {
		parts := strings.Fields(f) // METHOD path token
		repo := strings.Split(parts[1], "/")[3]
		if parts[2] != "ghs_"+repo {
			t.Errorf("%s carried %s, want the token for %s", parts[1], parts[2], repo)
		}
	}
}

func TestMinterRefusesUnlistedRepository(t *testing.T) {
	g := newScopedGitHub(t)
	defer g.Close()
	m := newInstallationTokenMinter(reqConfig{
		AppID: 1, InstallationID: 456, Key: appKey(t), APIRoot: g.URL,
		Repos: []string{"example-org/handbook-site"},
	}, http.DefaultClient)
	for _, repo := range []string{"example-org/other-site", "other-org/handbook-site", "", "handbook-site"} {
		if _, err := m.get(context.Background(), repo); err == nil {
			t.Errorf("minted a token for %q", repo)
		}
	}
	if len(g.mints) != 0 {
		t.Errorf("GitHub was asked to mint %d tokens", len(g.mints))
	}
}
