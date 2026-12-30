package triage

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/arifbalik/crakit/internal/backupagent"
)

func TestAdminUIEmbeddedAssetsAndHeaders(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		AdminPassword: "admin-test-password",
		Domain:        "cra.test",
	}, store)

	for _, path := range []string{"/", "/admin/", "/admin/app.css", "/admin/app.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Fatalf("GET %s missing strict CSP, got %q", path, csp)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("GET %s missing X-Frame-Options: DENY", path)
		}
	}
}

func TestAdminAuthFailClosedSessionAndForwardAuthCSRF(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fail-closed when neither AdminPassword nor AdminTrustForwardAuth is enabled.
	closed := NewHandler(Config{WebhookSecret: []byte("wh")}, store)
	rec := httptest.NewRecorder()
	closed.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 fail-closed when admin auth unconfigured, got %d", rec.Code)
	}

	// 2. Local password login + CSRF enforcement + logout.
	h := NewHandler(Config{
		WebhookSecret:         []byte("wh"),
		AdminPassword:         "secret-admin-pw",
		AdminTrustForwardAuth: true,
		Domain:                "cra.test",
	}, store)

	// Unauthenticated overview -> 401.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", rec.Code)
	}

	// Missing CSRF header on login -> 403.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/api/login", strings.NewReader(`{"username":"admin","password":"secret-admin-pw"}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", rec.Code)
	}

	// Valid login -> 200 + HttpOnly SameSite=Strict cookie.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/login", strings.NewReader(`{"username":"admin","password":"secret-admin-pw"}`))
	req.Header.Set("X-Requested-With", "crakit-admin")
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != adminCookieName || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected hardened session cookie, got %+v", cookies)
	}
	sessionCookie := cookies[0]

	// Authenticated overview via session cookie -> 200.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil)
	req.AddCookie(sessionCookie)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 overview with cookie, got %d: %s", rec.Code, rec.Body.String())
	}

	// ForwardAuth non-admin group -> 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil)
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Remote-Groups", "developers")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for non-admin ForwardAuth group, got %d", rec.Code)
	}

	// ForwardAuth admin group -> 200.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil)
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Remote-Groups", "admins,ROLE_TENANT_ADMIN")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for admins ForwardAuth group, got %d", rec.Code)
	}

	// Cross-site POST rejected even with CSRF header.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/api/logout", strings.NewReader(`{}`))
	req.Header.Set("X-Requested-With", "crakit-admin")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}
}

func TestAdminOpenBaoUnsealKeysAndSigningAudit(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	const validShare1 = "shamir-share-secret-one"
	const validShare2 = "shamir-share-secret-two"

	var (
		mu             sync.Mutex
		sealed         = true
		progress       = 0
		allowListKeys  = false
		expectedToken  = "openbao-signer-tok"
	)

	mockBao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sys/seal-status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":         "shamir",
				"initialized":  true,
				"sealed":       sealed,
				"t":            2,
				"n":            3,
				"progress":     progress,
				"version":      "2.7.4",
				"storage_type": "raft",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sys/unseal":
			var body struct {
				Key   string `json:"key"`
				Reset bool   `json:"reset"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Reset {
				progress = 0
				_ = json.NewEncoder(w).Encode(map[string]any{
					"initialized": true, "sealed": sealed, "t": 2, "n": 3, "progress": 0,
				})
				return
			}
			if body.Key != validShare1 && body.Key != validShare2 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid share " + body.Key}})
				return
			}
			progress++
			if progress >= 2 {
				sealed = false
				progress = 0
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "shamir", "initialized": true, "sealed": sealed, "t": 2, "n": 3, "progress": progress,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys" && r.URL.Query().Get("list") == "true":
			if r.Header.Get("X-Vault-Token") != expectedToken {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if !allowListKeys {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": []string{"demo-fw"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/demo-fw":
			if r.Header.Get("X-Vault-Token") != expectedToken {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":                   "demo-fw",
					"type":                   "ed25519",
					"latest_version":         1,
					"min_decryption_version": 1,
					"min_encryption_version": 0,
					"exportable":             false,
					"supports_signing":       true,
					"auto_rotate_period":     7776000,
					"keys": map[string]any{
						"1": map[string]any{
							"creation_time": "2026-12-29T00:00:00Z",
							"public_key":    pubB64,
						},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/demo-fw":
			if sealed {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var body struct {
				Input string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := base64.StdEncoding.DecodeString(body.Input)
			sig := ed25519.Sign(priv, raw)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"signature":   "vault:v1:" + base64.StdEncoding.EncodeToString(sig),
					"key_version": 1,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockBao.Close()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret:         []byte("wh"),
		AdminTrustForwardAuth: true,
		SignToken:             "ci-sign-token-secret",
		OpenBaoURL:            mockBao.URL,
		OpenBaoToken:          expectedToken,
	}, store)

	adminReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var r bytes.Reader
		var req *http.Request
		if body != nil {
			raw, _ := json.Marshal(body)
			r = *bytes.NewReader(raw)
			req = httptest.NewRequest(method, path, &r)
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, nil)
		}
		req.Header.Set("Remote-User", "operator1")
		req.Header.Set("Remote-Groups", "admins")
		req.Header.Set("X-Requested-With", "crakit-admin")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Seal status reports sealed.
	stRec := adminReq(http.MethodGet, "/admin/api/signing/status", nil)
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"sealed":true`) {
		t.Fatalf("expected sealed=true, got %d %s", stRec.Code, stRec.Body.String())
	}

	// 2. Bad share must be redacted even if OpenBao echoed it in error.
	badShare := "wrong-shamir-share-xyz"
	badRec := adminReq(http.MethodPost, "/admin/api/signing/unseal", map[string]any{"key": badShare})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid share, got %d", badRec.Code)
	}
	if strings.Contains(badRec.Body.String(), badShare) {
		t.Fatalf("unseal error leaked submitted share: %s", badRec.Body.String())
	}

	// 3. Submit 2 valid shares -> unsealed, and shares never appear in audit.
	u1 := adminReq(http.MethodPost, "/admin/api/signing/unseal", map[string]any{"key": validShare1})
	if u1.Code != http.StatusOK || !strings.Contains(u1.Body.String(), `"progress":1`) {
		t.Fatalf("expected progress=1 on first share, got %d %s", u1.Code, u1.Body.String())
	}
	u2 := adminReq(http.MethodPost, "/admin/api/signing/unseal", map[string]any{"key": validShare2})
	if u2.Code != http.StatusOK || !strings.Contains(u2.Body.String(), `"sealed":false`) {
		t.Fatalf("expected sealed=false after threshold, got %d %s", u2.Code, u2.Body.String())
	}

	// 4. Sign a digest via /v1/sign so signing audit captures it.
	signReq := httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(`{"key":"demo-fw","digest":"`+strings.Repeat("ab", 32)+`"}`))
	signReq.Header.Set("Authorization", "Bearer ci-sign-token-secret")
	signReq.Header.Set("Content-Type", "application/json")
	signRec := httptest.NewRecorder()
	h.ServeHTTP(signRec, signReq)
	if signRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/sign failed: %d %s", signRec.Code, signRec.Body.String())
	}

	// 5. Audit log contains both sign and unseal entries, with ZERO secrets.
	auditRec := adminReq(http.MethodGet, "/admin/api/signing/audit", nil)
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/api/signing/audit failed: %d", auditRec.Code)
	}
	auditBody := auditRec.Body.String()
	for _, secret := range []string{validShare1, validShare2, badShare, "ci-sign-token-secret", expectedToken} {
		if strings.Contains(auditBody, secret) {
			t.Fatalf("signing audit leaked secret %q: %s", secret, auditBody)
		}
	}
	if !strings.Contains(auditBody, `"action":"sign"`) || !strings.Contains(auditBody, `"action":"unseal"`) {
		t.Fatalf("expected both sign and unseal entries in audit: %s", auditBody)
	}

	// 6. Keys endpoint works even when OpenBao returns 403 on list (discovers demo-fw from audit + supports ?key= lookup).
	keysRec := adminReq(http.MethodGet, "/admin/api/signing/keys", nil)
	if keysRec.Code != http.StatusOK {
		t.Fatalf("GET /admin/api/signing/keys failed: %d %s", keysRec.Code, keysRec.Body.String())
	}
	if !strings.Contains(keysRec.Body.String(), `"list_permitted":false`) || !strings.Contains(keysRec.Body.String(), `"key":"demo-fw"`) {
		t.Fatalf("expected graceful fallback key discovery, got: %s", keysRec.Body.String())
	}
}

func TestAdminBackupProxyOverUnixSocket(t *testing.T) {
	tmp := t.TempDir()
	sock := filepath.Join(tmp, "backup-agent.sock")
	const agentTok = "backup-proxy-token-xyz"

	ag, err := backupagent.New(backupagent.Config{
		RootDir:       tmp,
		Token:         agentTok,
		BackupEnvFile: filepath.Join(tmp, "backup.env"),
		TimerFile:     filepath.Join(tmp, "crakit-backup.timer"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ag.Handler()}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Disconnected handler returns connected=false gracefully.
	hOffline := NewHandler(Config{
		WebhookSecret:         []byte("wh"),
		AdminTrustForwardAuth: true,
		BackupAgentSocket:     filepath.Join(tmp, "missing.sock"),
		BackupAgentToken:      agentTok,
	}, store)
	req := httptest.NewRequest(http.MethodGet, "/admin/api/backup/status", nil)
	req.Header.Set("Remote-User", "admin")
	req.Header.Set("Remote-Groups", "admins")
	rr := httptest.NewRecorder()
	hOffline.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"connected":false`) {
		t.Fatalf("expected soft connected=false when socket missing, got %d %s", rr.Code, rr.Body.String())
	}

	// Connected handler proxies status & config update through Unix socket.
	hOnline := NewHandler(Config{
		WebhookSecret:         []byte("wh"),
		AdminTrustForwardAuth: true,
		BackupAgentSocket:     sock,
		BackupAgentToken:      agentTok,
	}, store)
	req = httptest.NewRequest(http.MethodGet, "/admin/api/backup/status", nil)
	req.Header.Set("Remote-User", "admin")
	req.Header.Set("Remote-Groups", "admins")
	rr = httptest.NewRecorder()
	hOnline.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"connected":true`) {
		t.Fatalf("expected connected=true via unix socket, got %d %s", rr.Code, rr.Body.String())
	}
}
