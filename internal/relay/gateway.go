package relay

import (
	"crypto/subtle"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Gateway mode: the broker sits behind an authenticating reverse proxy (the
// gateway) that signs the editor in before /auth is reached and adds
// Remote-Email and Remote-Roles. The proxy also injects X-Gateway-Secret,
// and the identity headers are trusted only alongside it, so a request that
// reaches the broker any other way cannot assert an identity. The proxy must
// gate /auth only: /api stays authenticated by the session token, because the
// CMS calls it cross-origin without the gateway cookie.
//
// REPO_ROLES gives each site its own editing role. The editor is admitted by
// holding at least one mapped role, the session token lists exactly the
// repositories those roles allow, and the proxy refuses every other
// repository. A request without Remote-Roles is refused.

const (
	gatewaySecretHeader = "X-Gateway-Secret"
	gatewayEmailHeader  = "Remote-Email"
	gatewayRolesHeader  = "Remote-Roles"
)

// A plain address only: break-glass sessions arrive as "breakglass:<id>".
var gatewayEmailPattern = regexp.MustCompile(`^[^\s@:,]+@[^\s@:,]+\.[^\s@:,]+$`)

func (s *Server) gatewayAuth(w http.ResponseWriter, r *http.Request) {
	if p := r.URL.Query().Get("provider"); p != "" && p != "github" {
		http.Error(w, "unsupported provider", http.StatusBadRequest)
		return
	}
	editor, reason := s.gatewayEditor(r)
	if reason != "" {
		s.log.Warn("gateway sign-in refused", "reason", reason)
		s.renderResult(w, "", "authentication failed")
		return
	}
	editor.Exp = time.Now().Add(s.cfg.SessionTTL).Unix()
	s.log.Info("cms session issued", "email", editor.Email, "name", editor.Name)
	s.renderResult(w, s.mintSession(editor), "")
}

// gatewayEditor returns the editor the gateway vouches for, or a reason for
// refusing (for the log only; the browser sees a generic failure).
func (s *Server) gatewayEditor(r *http.Request) (Editor, string) {
	presented := r.Header.Get(gatewaySecretHeader)
	if presented == "" || subtle.ConstantTimeCompare([]byte(presented), []byte(s.cfg.GatewaySecret)) != 1 {
		return Editor{}, "missing or wrong gateway secret"
	}
	if len(r.Header.Values(gatewayEmailHeader)) != 1 {
		return Editor{}, "no single Remote-Email"
	}
	email := strings.ToLower(strings.TrimSpace(r.Header.Get(gatewayEmailHeader)))
	if !gatewayEmailPattern.MatchString(email) {
		return Editor{}, "Remote-Email is not a plain address"
	}
	repos, reason := s.gatewayEditorRepos(r)
	if reason != "" {
		return Editor{}, reason
	}
	return Editor{Sub: email, Email: email, Name: nameFromEmail(email), Repos: repos}, ""
}

// gatewayEditorRepos returns the repositories the editor's roles allow under
// REPO_ROLES, sorted and without repeats, or a reason for refusing.
func (s *Server) gatewayEditorRepos(r *http.Request) ([]string, string) {
	values := r.Header.Values(gatewayRolesHeader)
	if len(values) == 0 {
		return nil, "no Remote-Roles; REPO_ROLES admits by role only"
	}
	seen := map[string]bool{}
	var repos []string
	for _, role := range splitHeaderList(strings.Join(values, ",")) {
		for _, repo := range s.cfg.RepoRoles[role] {
			if !seen[repo] {
				seen[repo] = true
				repos = append(repos, repo)
			}
		}
	}
	if len(repos) == 0 {
		return nil, "Remote-Roles holds no role named in REPO_ROLES"
	}
	sort.Strings(repos)
	return repos, ""
}

func splitHeaderList(v string) []string {
	return strings.FieldsFunc(v, func(c rune) bool {
		return c == ',' || c == ' ' || c == '\t'
	})
}

// nameFromEmail turns "jane.citizen@example.org" into "Jane Citizen" for the
// commit author name; the gateway knows addresses, not display names.
func nameFromEmail(email string) string {
	local := email
	if i := strings.IndexByte(email, '@'); i >= 0 {
		local = email[:i]
	}
	words := strings.FieldsFunc(local, func(c rune) bool { return c == '.' || c == '_' || c == '-' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	if len(words) == 0 {
		return local
	}
	return strings.Join(words, " ")
}
