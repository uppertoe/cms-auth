package relay

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// maxRewriteBody bounds how much of a commit-bearing request body we buffer to
// rewrite authorship. Commit-creation payloads are small (a message + tree sha +
// parents); large content (blobs) goes through a different endpoint and is
// streamed, not buffered. Anything larger than this on a rewrite endpoint is
// rejected rather than silently passed with un-stamped authorship.
const maxRewriteBody = 1 << 20 // 1 MiB

// proxyAPI is the CMS-facing GitHub API proxy. The CMS points its api_root here
// and sends `Authorization: token <session-token>`. We validate that session,
// swap in an App installation token for that one repository (server-side), stamp the commit
// author with the logged-in editor, and forward to GitHub. The App credential
// never reaches the browser.
func (s *Server) proxyAPI(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	s.setCORS(w, origin)

	if r.Method == http.MethodOptions { // CORS preflight
		w.WriteHeader(http.StatusNoContent)
		return
	}

	editor, err := s.editorFromRequest(r)
	if err != nil {
		apiError(w, "Bad credentials", http.StatusUnauthorized)
		return
	}

	// Path after the /api prefix, e.g. /repos/owner/name/git/commits.
	upstreamPath := strings.TrimPrefix(r.URL.Path, "/api")
	if !s.requestAllowed(r.Method, upstreamPath, editor) {
		apiError(w, "forbidden", http.StatusForbidden)
		return
	}

	// Identity/access surface that a GitHub App installation token cannot produce
	// but Decap's github backend probes at startup. We present the signed-in editor
	// -- the SAME identity stampAuthorship writes as the commit author -- so what
	// the CMS shows and what lands in git history never diverge. See the two
	// helpers below (writeSyntheticUser / injectRepoPermissions) and README.
	if r.Method == http.MethodGet && upstreamPath == "/user" {
		s.writeSyntheticUser(w, origin, editor)
		return
	}

	// Every forwarded request names one repository (requestAllowed admits
	// nothing else), and it carries a token minted for that repository alone.
	repo, _, _ := splitRepoPath(upstreamPath)
	token, err := s.ghTokens.get(r.Context(), repo)
	if err != nil {
		s.log.Error("installation token mint failed", "err", err)
		apiError(w, "bad gateway", http.StatusBadGateway)
		return
	}

	// Build the outbound request body: rewrite authorship on commit-bearing
	// endpoints, stream everything else unbuffered.
	body, contentLen, err := s.outboundBody(r, upstreamPath, editor)
	if err != nil {
		apiError(w, "bad request", http.StatusBadRequest)
		return
	}

	target := s.cfg.APIRoot + upstreamPath
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
	if err != nil {
		apiError(w, "bad gateway", http.StatusBadGateway)
		return
	}
	copyProxyHeaders(outReq.Header, r.Header)
	outReq.Header.Set("Authorization", "Bearer "+token)
	if outReq.Header.Get("Accept") == "" {
		outReq.Header.Set("Accept", "application/vnd.github+json")
	}
	outReq.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if contentLen >= 0 {
		outReq.ContentLength = contentLen
		outReq.Header.Set("Content-Length", strconv.FormatInt(contentLen, 10))
	}

	resp, err := s.apiClient.Do(outReq)
	if err != nil {
		apiError(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Decap's hasWriteAccess() reads permissions.push from GET /repos/{owner}/{repo},
	// but an installation-token response omits the per-user permissions block. The
	// App is scoped to contents:write on this repo, so push access is exactly true;
	// inject it. Small body, safe to buffer -- everything else streams unbuffered.
	outBody := io.Reader(resp.Body)
	outLen := resp.ContentLength
	if isRepoRootGet(r.Method, upstreamPath) && resp.StatusCode == http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxRewriteBody+1))
		injected := injectRepoPermissions(raw)
		outBody = bytes.NewReader(injected)
		outLen = int64(len(injected))
	}

	for k, vs := range resp.Header {
		lk := strings.ToLower(k)
		// content-length is re-derived below (it changes when we inject); drop the
		// upstream one so a rewritten body can't be truncated to the old length.
		if hopByHop[lk] || lk == "content-length" || strings.EqualFold(k, "Access-Control-Allow-Origin") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if outLen >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(outLen, 10))
	}
	s.setCORS(w, origin) // keep our CORS headers authoritative over any upstream echo
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, outBody)
}

// writeSyntheticUser answers GET /user. An App installation token has no "user"
// (that endpoint needs a user-to-server token), but Decap's github backend needs
// a user object for identity and display. We present the signed-in editor -- the
// same identity stampAuthorship writes as the commit author -- so the CMS shows
// who is editing and it never diverges from git history.
func (s *Server) writeSyntheticUser(w http.ResponseWriter, origin string, e Editor) {
	u := map[string]any{
		"login":      e.Email, // display handle only; the commit author is stamped separately
		"name":       e.Name,
		"email":      e.Email,
		"avatar_url": "",
		"type":       "User",
	}
	b, _ := json.Marshal(u)
	s.setCORS(w, origin)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

// injectRepoPermissions adds a user-style permissions block to a repo object.
// Malformed bodies pass through unchanged (GitHub errors are surfaced as-is).
func injectRepoPermissions(raw []byte) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	perms, _ := json.Marshal(map[string]bool{
		"admin": true, "maintain": true, "push": true, "triage": true, "pull": true,
	})
	obj["permissions"] = perms
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

// isRepoRootGet matches GET /repos/{owner}/{repo} exactly (the repo object), not
// its sub-resources (contents, git, branches, ...).
func isRepoRootGet(method, p string) bool {
	if method != http.MethodGet || !strings.HasPrefix(p, "/repos/") {
		return false
	}
	rest := strings.Trim(strings.TrimPrefix(p, "/repos/"), "/")
	return strings.Count(rest, "/") == 1
}

// editorFromRequest validates the session token the CMS sends as
// `Authorization: token <...>` (github backend style) or a Bearer token.
func (s *Server) editorFromRequest(r *http.Request) (Editor, error) {
	auth := r.Header.Get("Authorization")
	tok := ""
	if v, ok := strings.CutPrefix(auth, "token "); ok {
		tok = v
	} else if v, ok := strings.CutPrefix(auth, "Bearer "); ok {
		tok = v
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return Editor{}, errNoToken
	}
	return s.parseSession(tok)
}

// requestAllowed restricts the proxy to the repositories we serve and, within
// each, to the calls Decap's GitHub backend makes in simple publish mode
// (decapAllowed). GET /user is answered by the broker itself. Everything else
// is refused, so the App token cannot be driven beyond the CMS's own surface.
// GraphQL is not forwarded at all, since a query names its repository in the
// body.
//
// A path with a "." or ".." segment is refused, so that the repository read
// here is the one GitHub resolves. An editor whose session lists
// repositories (REPO_ROLES) reaches only those, and only while REPO_ROLES
// still maps one of them.
func (s *Server) requestAllowed(method, p string, e Editor) bool {
	if hasDotSegment(p) {
		return false
	}
	if p == "/user" {
		return method == http.MethodGet
	}
	repo, sub, ok := splitRepoPath(p)
	if !ok || !containsStr(s.cfg.AllowedRepos, repo) || !decapAllowed(method, sub) {
		return false
	}
	scoped := len(e.Repos) > 0 || len(s.cfg.RepoRoles) > 0
	if !scoped {
		return true
	}
	return containsStr(e.Repos, repo) && s.repoMapped(repo)
}

// splitRepoPath splits /repos/{owner}/{name}[/{sub}] into "owner/name" and
// the sub-path, which is empty for the repository itself.
func splitRepoPath(p string) (repo, sub string, ok bool) {
	rest, found := strings.CutPrefix(p, "/repos/")
	if !found {
		return "", "", false
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if len(parts) == 3 {
		sub = parts[2]
	}
	return parts[0] + "/" + parts[1], sub, true
}

// decapAllowed lists the repository calls that Decap's GitHub backend makes
// with publish_mode: simple, read from packages/decap-cms-backend-github at
// the decap-cms@3.14.1 tag (API.ts and implementation.tsx), the version the
// sites pin. The editorial workflow (pulls, labels, compare, statuses, the
// cms/ branches and the meta/_decap_cms ref), open authoring (forks,
// merge-upstream, collaborators) and GraphQL are left out: no site turns
// them on, and a site that does gets a 403 until this list is widened with
// it. A Decap upgrade must re-read the backend against this list.
func decapAllowed(method, sub string) bool {
	switch method {
	case http.MethodGet:
		switch {
		case sub == "": // hasWriteAccess: the repository object
			return true
		case strings.HasPrefix(sub, "branches/"): // getDefaultBranch
			return true
		case strings.HasPrefix(sub, "git/trees/"): // listFiles, getFileSha
			return true
		case strings.HasPrefix(sub, "git/blobs/"): // readFile, media display
			return true
		case sub == "commits": // readFileMetadata: ?path=&sha=
			return true
		}
	case http.MethodPost:
		switch sub {
		case "git/blobs", "git/trees", "git/commits": // uploadBlob, createTree, createCommit
			return true
		}
	case http.MethodPatch:
		// patchBranch: move the branch to the new commit. Decap force-moves
		// only cms/ branches, which belong to the editorial workflow.
		return strings.HasPrefix(sub, "git/refs/heads/")
	}
	return false
}

// repoMapped reports whether REPO_ROLES still names the repository for some
// role, so that removing a site from the map takes effect on tokens already
// issued. Without REPO_ROLES, a scoped token keeps its own list.
func (s *Server) repoMapped(repo string) bool {
	if len(s.cfg.RepoRoles) == 0 {
		return true
	}
	for _, repos := range s.cfg.RepoRoles {
		if containsStr(repos, repo) {
			return true
		}
	}
	return false
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// outboundBody returns the body to forward. On commit-bearing endpoints it
// buffers, rewrites author/committer, and returns a fixed length; otherwise it
// returns the original stream and length -1 (chunked/unknown, streamed).
func (s *Server) outboundBody(r *http.Request, upstreamPath string, e Editor) (io.Reader, int64, error) {
	if r.Body == nil || !isCommitEndpoint(r.Method, upstreamPath) {
		return r.Body, -1, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRewriteBody+1))
	if err != nil {
		return nil, 0, err
	}
	if len(raw) > maxRewriteBody {
		return nil, 0, errBodyTooLarge
	}
	rewritten := s.stampAuthorship(raw, e)
	return bytes.NewReader(rewritten), int64(len(rewritten)), nil
}

// stampAuthorship sets author = the editor and committer = the bot on a commit
// payload. If the body isn't the JSON object we expect, it's passed through
// unchanged (GitHub will reject a malformed body itself).
func (s *Server) stampAuthorship(raw []byte, e Editor) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return raw
	}
	author, _ := json.Marshal(map[string]string{"name": e.Name, "email": e.Email})
	committer, _ := json.Marshal(map[string]string{"name": s.cfg.CommitterName, "email": s.cfg.CommitterEmail})
	obj["author"] = author
	obj["committer"] = committer
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

// isCommitEndpoint matches the one forwarded call that carries commit
// authorship: the Git Data API's create-commit. (The Contents API also
// writes commits, but Decap does not call it and requestAllowed refuses it.)
func isCommitEndpoint(method, p string) bool {
	_, sub, ok := splitRepoPath(p)
	return ok && method == http.MethodPost && sub == "git/commits"
}

func (s *Server) setCORS(w http.ResponseWriter, origin string) {
	if origin == "" || !containsStr(s.cfg.AllowedOrigins, origin) {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, If-None-Match, If-Match")
	h.Set("Access-Control-Expose-Headers", "ETag, Link, X-RateLimit-Remaining, X-RateLimit-Reset")
	h.Set("Access-Control-Max-Age", "600")
}

var hopByHop = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true,
	"transfer-encoding": true, "te": true, "trailer": true, "upgrade": true,
	"authorization": true, // never forward the client's Authorization; we set our own
}

func copyProxyHeaders(dst, src http.Header) {
	for k, vs := range src {
		lk := strings.ToLower(k)
		// Drop accept-encoding so Go's transport adds its own and transparently
		// decompresses the response -- injectRepoPermissions must see plain JSON.
		if hopByHop[lk] || lk == "host" || lk == "cookie" || lk == "content-length" ||
			lk == "origin" || lk == "accept-encoding" || strings.HasPrefix(lk, "x-forwarded-") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// sentinel errors
var (
	errNoToken      = errString("no session token")
	errBodyTooLarge = errString("request body too large to stamp")
)

type errString string

func (e errString) Error() string { return string(e) }

// apiError answers an /api request that the broker refuses itself, with the
// body GitHub's API gives for the same status: a JSON object whose message
// says what went wrong. Decap's GitHub backend parses every API reply as
// JSON, including errors, so a plain-text body showed the editor a parse
// error, where a refused session should send them back to the sign-in
// button. The CORS headers set earlier stay on the reply.
func apiError(w http.ResponseWriter, message string, code int) {
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(struct {
		Message string `json:"message"`
	}{message})
}
