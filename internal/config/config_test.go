package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func testKeyPEM(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func TestLoadKeyPEM_Base64(t *testing.T) {
	pemBytes := testKeyPEM(t)
	t.Setenv("GITHUB_APP_PRIVATE_KEY_B64", base64.StdEncoding.EncodeToString(pemBytes))

	got, err := loadKeyPEM()
	if err != nil {
		t.Fatalf("loadKeyPEM: %v", err)
	}
	if _, err := parseRSAKey(got); err != nil {
		t.Fatalf("parseRSAKey: %v", err)
	}
}

func TestLoadKeyPEM_RejectsMultipleSources(t *testing.T) {
	t.Setenv("GITHUB_APP_PRIVATE_KEY_B64", "x")
	t.Setenv("GITHUB_APP_PRIVATE_KEY", "y")
	if _, err := loadKeyPEM(); err == nil {
		t.Fatal("expected error when two key sources are set")
	}
}

func TestLoadKeyPEM_RejectsNone(t *testing.T) {
	if _, err := loadKeyPEM(); err == nil {
		t.Fatal("expected error when no key source is set")
	}
}

func TestParseRSAKey_PKCS8(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := parseRSAKey(pemBytes); err != nil {
		t.Fatalf("PKCS#8 key rejected: %v", err)
	}
}

func setGatewayEnv(t *testing.T) {
	t.Helper()
	t.Setenv("BASE_URL", "https://cms-auth.example.org")
	t.Setenv("ALLOWED_ORIGINS", "https://handbook.example.org")
	t.Setenv("ALLOWED_REPOS", "owner/handbook,owner/regional")
	t.Setenv("COMMITTER_EMAIL", "bot@example.org")
	t.Setenv("GITHUB_APP_ID", "1")
	t.Setenv("GITHUB_APP_INSTALLATION_ID", "2")
	t.Setenv("GITHUB_APP_PRIVATE_KEY_B64", base64.StdEncoding.EncodeToString(testKeyPEM(t)))
	t.Setenv("AUTH_MODE", "gateway")
	t.Setenv("GATEWAY_SECRET", "gateway-secret-gateway-secret-0123")
	t.Setenv("TRUST_REMOTE_ROLES", "true")
	t.Setenv("REPO_ROLES", "owner/handbook=handbook")
	t.Setenv("EDITOR_ROLE", "")
	t.Setenv("EDITOR_GROUP", "")
}

func TestLoad_GatewayModeNeedsNoOIDC(t *testing.T) {
	setGatewayEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AuthMode != "gateway" || !c.TrustRemoteRoles || len(c.RepoRoles) != 1 {
		t.Errorf("config = %+v", c)
	}
}

func TestLoad_GatewayIsTheDefaultMode(t *testing.T) {
	setGatewayEnv(t)
	t.Setenv("AUTH_MODE", "")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AuthMode != "gateway" {
		t.Errorf("AuthMode = %q, want gateway", c.AuthMode)
	}
	// Without AUTH_MODE, the OIDC settings are not what is asked for.
	t.Setenv("GATEWAY_SECRET", "")
	_, err = Load()
	if err == nil || !strings.Contains(err.Error(), "GATEWAY_SECRET") || strings.Contains(err.Error(), "OIDC") {
		t.Errorf("err = %v, want GATEWAY_SECRET missing and no OIDC setting asked for", err)
	}
}

func TestLoad_GatewayModeRefusesToStartWithoutRepoRoles(t *testing.T) {
	for _, v := range []string{"", "   "} {
		setGatewayEnv(t)
		t.Setenv("REPO_ROLES", v)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "REPO_ROLES") {
			t.Errorf("REPO_ROLES=%q: err = %v, want REPO_ROLES missing", v, err)
		}
	}
}

func TestLoad_GatewayModeNeedsTrustRemoteRoles(t *testing.T) {
	for _, v := range []string{"", "false"} {
		setGatewayEnv(t)
		t.Setenv("TRUST_REMOTE_ROLES", v)
		if _, err := Load(); err == nil {
			t.Errorf("TRUST_REMOTE_ROLES=%q was accepted", v)
		}
	}
}

func TestLoad_GatewayModeRefusesRetiredSettings(t *testing.T) {
	for _, name := range []string{"EDITOR_ROLE", "EDITOR_GROUP"} {
		setGatewayEnv(t)
		t.Setenv(name, "editor")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s set: err = %v, want a refusal naming it", name, err)
		}
	}
}

func TestLoad_GatewayModeRejectsShortSecret(t *testing.T) {
	setGatewayEnv(t)
	t.Setenv("GATEWAY_SECRET", "short")
	if _, err := Load(); err == nil {
		t.Error("expected error for a short GATEWAY_SECRET")
	}
}

func TestLoad_OIDCModeStillLoads(t *testing.T) {
	setGatewayEnv(t)
	t.Setenv("AUTH_MODE", "oidc")
	t.Setenv("REPO_ROLES", "")
	t.Setenv("TRUST_REMOTE_ROLES", "")
	t.Setenv("GATEWAY_SECRET", "")
	t.Setenv("OIDC_ISSUER", "https://sso.example.org")
	t.Setenv("OIDC_CLIENT_ID", "cms-auth")
	t.Setenv("OIDC_CLIENT_SECRET", "secret")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AuthMode != "oidc" || c.RepoRoles != nil {
		t.Errorf("config = %+v", c)
	}
}

func TestLoad_RejectsUnknownMode(t *testing.T) {
	setGatewayEnv(t)
	t.Setenv("AUTH_MODE", "saml")
	if _, err := Load(); err == nil {
		t.Error("expected error for an unknown AUTH_MODE")
	}
}

func setRepoRolesEnv(t *testing.T) {
	t.Helper()
	setGatewayEnv(t)
}

func TestLoad_RepoRoles(t *testing.T) {
	setRepoRolesEnv(t)
	t.Setenv("REPO_ROLES", " owner/handbook=handbook, owner/regional=regional,owner/handbook=editor,owner/regional=editor,owner/handbook=handbook ")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := map[string][]string{
		"handbook": {"owner/handbook"},
		"regional": {"owner/regional"},
		"editor":   {"owner/handbook", "owner/regional"},
	}
	if len(c.RepoRoles) != len(want) {
		t.Fatalf("RepoRoles = %v", c.RepoRoles)
	}
	for role, repos := range want {
		got := c.RepoRoles[role]
		if len(got) != len(repos) {
			t.Fatalf("%s: %v, want %v", role, got, repos)
		}
		for i := range repos {
			if got[i] != repos[i] {
				t.Errorf("%s: %v, want %v", role, got, repos)
			}
		}
	}
}

func TestLoad_RepoRolesRefused(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"not in ALLOWED_REPOS", map[string]string{"REPO_ROLES": "owner/other=handbook"}},
		{"no role", map[string]string{"REPO_ROLES": "owner/handbook="}},
		{"no repo", map[string]string{"REPO_ROLES": "=handbook"}},
		{"no equals", map[string]string{"REPO_ROLES": "owner/handbook"}},
		{"not owner/name", map[string]string{"REPO_ROLES": "handbook=handbook"}},
		{"too many slashes", map[string]string{"REPO_ROLES": "owner/handbook/x=handbook"}},
		{"role with capitals", map[string]string{"REPO_ROLES": "owner/handbook=Handbook"}},
		{"role with a space", map[string]string{"REPO_ROLES": "owner/handbook=hand book"}},
		{"wildcard role", map[string]string{"REPO_ROLES": "owner/handbook=*"}},
		{"with EDITOR_ROLE", map[string]string{"REPO_ROLES": "owner/handbook=handbook", "EDITOR_ROLE": "editor"}},
		{"roles not trusted", map[string]string{"REPO_ROLES": "owner/handbook=handbook", "TRUST_REMOTE_ROLES": "false"}},
		{"oidc mode, roles not trusted", map[string]string{"REPO_ROLES": "owner/handbook=handbook", "AUTH_MODE": "oidc", "TRUST_REMOTE_ROLES": "", "OIDC_ISSUER": "https://sso.example.org", "OIDC_CLIENT_ID": "x", "OIDC_CLIENT_SECRET": "y"}},
		{"oidc mode", map[string]string{"REPO_ROLES": "owner/handbook=handbook", "AUTH_MODE": "oidc", "OIDC_ISSUER": "https://sso.example.org", "OIDC_CLIENT_ID": "x", "OIDC_CLIENT_SECRET": "y"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setRepoRolesEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if c, err := Load(); err == nil {
				t.Errorf("accepted: RepoRoles = %v", c.RepoRoles)
			}
		})
	}
}
