package relay

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/uppertoe/cms-auth/internal/config"
)

const testGatewaySecret = "gateway-secret-gateway-secret-0123"

func gatewayConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := testConfig(t)
	cfg.AuthMode = "gateway"
	cfg.GatewaySecret = testGatewaySecret
	cfg.TrustRemoteRoles = true
	cfg.RepoRoles = map[string][]string{"handbook": {cfg.AllowedRepos[0]}}
	return cfg
}

func gatewayRequest(headers map[string]string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/auth?provider=github&scope=repo", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func validGatewayHeaders() map[string]string {
	return map[string]string{
		gatewaySecretHeader: testGatewaySecret,
		gatewayEmailHeader:  "Jane.Citizen@Example.org",
		gatewayRolesHeader:  "user, handbook",
	}
}

func TestGatewayAuthMintsSession(t *testing.T) {
	s := newServer(gatewayConfig(t))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, gatewayRequest(validGatewayHeaders()))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "authorization:github:success:") {
		t.Fatalf("success handshake missing")
	}
	ed, err := s.parseSession(extractToken(t, body))
	if err != nil {
		t.Fatalf("session token invalid: %v", err)
	}
	if ed.Email != "jane.citizen@example.org" || ed.Name != "Jane Citizen" {
		t.Errorf("editor = %+v", ed)
	}
}

func TestGatewayAuthRefusals(t *testing.T) {
	cases := map[string]func(h map[string]string){
		"no secret":      func(h map[string]string) { delete(h, gatewaySecretHeader) },
		"wrong secret":   func(h map[string]string) { h[gatewaySecretHeader] = "x" + testGatewaySecret[1:] },
		"no email":       func(h map[string]string) { delete(h, gatewayEmailHeader) },
		"break-glass":    func(h map[string]string) { h[gatewayEmailHeader] = "breakglass:ward-4" },
		"not an address": func(h map[string]string) { h[gatewayEmailHeader] = "jane" },
		"no roles":       func(h map[string]string) { delete(h, gatewayRolesHeader) },
		"no mapped role": func(h map[string]string) { h[gatewayRolesHeader] = "user" },
		"role prefix":    func(h map[string]string) { h[gatewayRolesHeader] = "handbooks" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := newServer(gatewayConfig(t))
			h := validGatewayHeaders()
			mutate(h)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, gatewayRequest(h))
			body := rec.Body.String()
			if !strings.Contains(body, "authorization:github:error:") || strings.Contains(body, "success") {
				t.Errorf("want an error handshake; body=%s", body)
			}
			if !strings.Contains(body, `authorization:github:error:{\"message\":`) {
				t.Errorf("error handshake is not JSON; body=%s", body)
			}
		})
	}
}

func TestGatewayModeHasNoCallback(t *testing.T) {
	s := newServer(gatewayConfig(t))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/callback?code=x&state=y", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestOIDCModeIgnoresGatewayHeaders(t *testing.T) {
	cfg := testConfig(t)
	cfg.AuthMode = "oidc"
	s := newServer(cfg)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, gatewayRequest(validGatewayHeaders()))
	if rec.Code != http.StatusFound {
		t.Errorf("status = %d, want the OIDC redirect (302)", rec.Code)
	}
}

// gatewayOutcome runs one /auth request and reports whether a session was
// issued, failing the test if the response is neither handshake.
func gatewayOutcome(t *testing.T, cfg *config.Config, h map[string]string) bool {
	t.Helper()
	rec := httptest.NewRecorder()
	newServer(cfg).Handler().ServeHTTP(rec, gatewayRequest(h))
	body := rec.Body.String()
	switch {
	case strings.Contains(body, "authorization:github:success:"):
		return true
	case strings.Contains(body, "authorization:github:error:"):
		return false
	}
	t.Fatalf("no handshake; status=%d body=%s", rec.Code, body)
	return false
}

// The group fallback is gone: a group cannot say which sites a person
// edits, so Remote-Groups admits nobody, whatever it holds.
func TestGatewayIgnoresRemoteGroups(t *testing.T) {
	h := validGatewayHeaders()
	delete(h, gatewayRolesHeader)
	h["Remote-Groups"] = "user, cms-editors, handbook"
	if gatewayOutcome(t, gatewayConfig(t), h) {
		t.Error("Remote-Groups admitted an editor without Remote-Roles")
	}
}

// A broker built without REPO_ROLES (Load refuses to, but a Server could be
// made that way) admits nobody, rather than every role holder.
func TestGatewayWithoutRepoRolesAdmitsNobody(t *testing.T) {
	cfg := gatewayConfig(t)
	cfg.RepoRoles = nil
	if gatewayOutcome(t, cfg, validGatewayHeaders()) {
		t.Error("a session was issued with no REPO_ROLES")
	}
}

func TestGatewaySecretCheckedBeforeRemoteRoles(t *testing.T) {
	cfg := gatewayConfig(t)
	h := validGatewayHeaders()
	delete(h, gatewaySecretHeader)
	if gatewayOutcome(t, cfg, h) {
		t.Error("Remote-Roles admitted a request without the gateway secret")
	}
}

func ptr(s string) *string { return &s }
