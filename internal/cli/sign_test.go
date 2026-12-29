package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type mockTransitKey struct {
	Name                 string
	Type                 string
	LatestVersion        int
	MinDecryptionVersion int
	MinEncryptionVersion int
	Exportable           bool
	DeletionAllowed      bool
	SupportsSigning      bool
	AutoRotatePeriod     int64
	Keys                 map[string]map[string]any
}

type mockOpenBaoState struct {
	mu           sync.Mutex
	adminToken   string
	signerToken  string
	sealed       bool
	sealType     string
	recoverySeal bool
	keys         map[string]*mockTransitKey
	rotateCalls  int
	configCalls  int
	lastConfig   map[string]any
}

func generateTestECDSAPEM(t *testing.T) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	sum := sha256.Sum256(spki)
	return pemText, hex.EncodeToString(sum[:])
}

func generateTestEd25519Base64(t *testing.T) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sum := sha256.Sum256(pub)
	return base64.StdEncoding.EncodeToString(pub), hex.EncodeToString(sum[:])
}

func parseMockDurationSec(raw any) int64 {
	switch v := raw.(type) {
	case float64:
		return int64(v)
	case string:
		s := strings.TrimSpace(v)
		if s == "" || s == "0" {
			return 0
		}
		unit := s[len(s)-1]
		mul := int64(1)
		numStr := s
		switch unit {
		case 's':
			numStr = s[:len(s)-1]
		case 'm':
			mul = 60
			numStr = s[:len(s)-1]
		case 'h':
			mul = 3600
			numStr = s[:len(s)-1]
		case 'd':
			mul = 86400
			numStr = s[:len(s)-1]
		}
		n, _ := strconv.ParseInt(numStr, 10, 64)
		return n * mul
	default:
		return 0
	}
}

func newMockOpenBaoServer(t *testing.T, st *mockOpenBaoState) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/sys/seal-status" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":          st.sealType,
				"initialized":   true,
				"sealed":        st.sealed,
				"t":             1,
				"n":             1,
				"progress":      0,
				"version":       "2.7.4",
				"storage_type":  "raft",
				"recovery_seal": st.recoverySeal,
			})
			return
		}

		if st.sealed {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"Vault is sealed"}})
			return
		}

		tok := r.Header.Get("X-Vault-Token")
		isAdmin := st.adminToken != "" && tok == st.adminToken
		isSigner := st.signerToken != "" && tok == st.signerToken
		if !isAdmin && !isSigner {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
			return
		}

		// List keys: GET /v1/transit/keys?list=true
		if r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys" && r.URL.Query().Get("list") == "true" {
			if !isAdmin {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			if len(st.keys) == 0 {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{}})
				return
			}
			names := make([]string, 0, len(st.keys))
			for k := range st.keys {
				names = append(names, k)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": names}})
			return
		}

		if !strings.HasPrefix(r.URL.Path, "/v1/transit/keys/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/v1/transit/keys/")
		parts := strings.Split(rest, "/")
		keyName := parts[0]
		k, exists := st.keys[keyName]
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"key not found"}})
			return
		}

		// Read key: GET /v1/transit/keys/:name
		if r.Method == http.MethodGet && len(parts) == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":                   k.Name,
					"type":                   k.Type,
					"latest_version":         k.LatestVersion,
					"min_decryption_version": k.MinDecryptionVersion,
					"min_encryption_version": k.MinEncryptionVersion,
					"exportable":             k.Exportable,
					"deletion_allowed":       k.DeletionAllowed,
					"supports_signing":       k.SupportsSigning,
					"auto_rotate_period":     k.AutoRotatePeriod,
					"keys":                   k.Keys,
				},
			})
			return
		}

		// Rotate key: POST /v1/transit/keys/:name/rotate
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "rotate" {
			if !isAdmin {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			st.rotateCalls++
			k.LatestVersion++
			var pub string
			if k.Type == "ed25519" {
				pub, _ = generateTestEd25519Base64(t)
			} else {
				pub, _ = generateTestECDSAPEM(t)
			}
			k.Keys[strconv.Itoa(k.LatestVersion)] = map[string]any{
				"creation_time": "2026-12-29T12:00:00Z",
				"public_key":    pub,
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"latest_version": k.LatestVersion}})
			return
		}

		// Update key config: POST /v1/transit/keys/:name/config
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "config" {
			if !isAdmin {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			st.configCalls++
			st.lastConfig = body
			if v, ok := body["min_decryption_version"].(float64); ok {
				k.MinDecryptionVersion = int(v)
			}
			if v, ok := body["min_encryption_version"].(float64); ok {
				k.MinEncryptionVersion = int(v)
			}
			if v, ok := body["auto_rotate_period"]; ok {
				k.AutoRotatePeriod = parseMockDurationSec(v)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSignStatus(t *testing.T) {
	st := &mockOpenBaoState{
		sealed:       true,
		sealType:     "shamir",
		recoverySeal: false,
	}
	srv := newMockOpenBaoServer(t, st)
	root := t.TempDir()

	var buf bytes.Buffer
	if err := RunSign(root, []string{"status", "--addr", srv.URL}, &buf); err != nil {
		t.Fatalf("sign status failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"STATE", "sealed", "shamir", "raft", "2.7.4"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in status output:\n%s", want, out)
		}
	}

	st.mu.Lock()
	st.sealed = false
	st.sealType = "pkcs11"
	st.recoverySeal = true
	st.mu.Unlock()

	buf.Reset()
	if err := RunSign(root, []string{"status", "--addr", srv.URL, "--json"}, &buf); err != nil {
		t.Fatalf("sign status --json failed: %v", err)
	}
	var parsed openBaoSealStatus
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("decode json status: %v", err)
	}
	if parsed.Sealed || parsed.Type != "pkcs11" || !parsed.RecoverySeal {
		t.Fatalf("unexpected seal status: %+v", parsed)
	}
}

func TestSignKeysAndShowWithSignerFallback(t *testing.T) {
	ecdsaPEM, ecdsaHash := generateTestECDSAPEM(t)
	edPub, edHash := generateTestEd25519Base64(t)

	st := &mockOpenBaoState{
		adminToken:  "admin-secret-token",
		signerToken: "signer-readonly-token",
		sealType:    "shamir",
		keys: map[string]*mockTransitKey{
			"gateway-ecdsa": {
				Name:                 "gateway-ecdsa",
				Type:                 "ecdsa-p256",
				LatestVersion:        1,
				MinDecryptionVersion: 1,
				SupportsSigning:      true,
				AutoRotatePeriod:     7776000,
				Keys: map[string]map[string]any{
					"1": {"creation_time": "2026-01-01T00:00:00Z", "public_key": ecdsaPEM},
				},
			},
			"sensor-ed": {
				Name:                 "sensor-ed",
				Type:                 "ed25519",
				LatestVersion:        1,
				MinDecryptionVersion: 1,
				SupportsSigning:      true,
				Keys: map[string]map[string]any{
					"1": {"creation_time": "2026-01-02T00:00:00Z", "public_key": edPub},
				},
			},
		},
	}
	srv := newMockOpenBaoServer(t, st)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secrets", "openbao-signer.token"), []byte("signer-readonly-token\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	// List keys with BAO_TOKEN.
	t.Setenv("BAO_TOKEN", "admin-secret-token")
	var buf bytes.Buffer
	if err := RunSign(root, []string{"keys", "--addr", srv.URL}, &buf); err != nil {
		t.Fatalf("sign keys failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"gateway-ecdsa", "ecdsa-p256", "90d", ecdsaHash[:16], "sensor-ed", "ed25519", edHash[:16]} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in keys table:\n%s", want, out)
		}
	}
	if strings.Contains(out, "admin-secret-token") {
		t.Fatalf("token leaked in output:\n%s", out)
	}

	// Show key without BAO_TOKEN: falls back to secrets/openbao-signer.token and exports PEM.
	t.Setenv("BAO_TOKEN", "")
	outPEM := filepath.Join(root, "exported", "gateway.pub.pem")
	buf.Reset()
	if err := RunSign(root, []string{"show", "gateway-ecdsa", "--addr", srv.URL, "--out", outPEM}, &buf); err != nil {
		t.Fatalf("sign show failed: %v", err)
	}
	if !strings.Contains(buf.String(), ecdsaHash) {
		t.Fatalf("expected key hash %s in show output:\n%s", ecdsaHash, buf.String())
	}
	written, err := os.ReadFile(outPEM)
	if err != nil {
		t.Fatalf("read exported pubkey: %v", err)
	}
	if strings.TrimSpace(string(written)) != strings.TrimSpace(ecdsaPEM) {
		t.Fatalf("exported PEM mismatch:\ngot:\n%s\nwant:\n%s", string(written), ecdsaPEM)
	}
	if fi, err := os.Stat(outPEM); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("exported PEM permissions = %v (err=%v), want 0644", fi.Mode().Perm(), err)
	}
}

func TestSignKeysEmptyList(t *testing.T) {
	st := &mockOpenBaoState{
		adminToken: "admin-tok",
		sealType:   "shamir",
		keys:       map[string]*mockTransitKey{},
	}
	srv := newMockOpenBaoServer(t, st)
	t.Setenv("BAO_TOKEN", "admin-tok")

	var buf bytes.Buffer
	if err := RunSign(t.TempDir(), []string{"keys", "--addr", srv.URL}, &buf); err != nil {
		t.Fatalf("sign keys on empty mount failed: %v", err)
	}
	if !strings.Contains(buf.String(), "No Transit keys found.") {
		t.Fatalf("unexpected empty keys output: %q", buf.String())
	}
}

func TestSignRotateAndConfigFlow(t *testing.T) {
	pemV1, hashV1 := generateTestECDSAPEM(t)
	st := &mockOpenBaoState{
		adminToken:  "rotate-admin-token",
		signerToken: "signer-only-token",
		sealType:    "shamir",
		keys: map[string]*mockTransitKey{
			"my-gateway": {
				Name:                 "my-gateway",
				Type:                 "ecdsa-p256",
				LatestVersion:        1,
				MinDecryptionVersion: 1,
				SupportsSigning:      true,
				Keys: map[string]map[string]any{
					"1": {"creation_time": "2026-01-01T00:00:00Z", "public_key": pemV1},
				},
			},
		},
	}
	srv := newMockOpenBaoServer(t, st)
	root := t.TempDir()
	tokenFile := filepath.Join(root, "admin.token")
	if err := os.WriteFile(tokenFile, []byte("rotate-admin-token\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAO_TOKEN", "")

	// Safety: out-of-range --min-decryption-version fails BEFORE calling /rotate.
	var buf bytes.Buffer
	err := RunSign(root, []string{
		"rotate", "my-gateway",
		"--addr", srv.URL,
		"--token-file", tokenFile,
		"--min-decryption-version", "5",
	}, &buf)
	if err == nil {
		t.Fatal("expected error when min-decryption-version exceeds next version")
	}
	if st.rotateCalls != 0 {
		t.Fatalf("rotate should not have been called on invalid flags; rotateCalls=%d", st.rotateCalls)
	}

	// Rotate with mixed positional/flag order, policy update, and public key export.
	pubOut := filepath.Join(root, "v2.pub.pem")
	buf.Reset()
	err = RunSign(root, []string{
		"rotate", "my-gateway",
		"--addr", srv.URL,
		"--token-file", tokenFile,
		"--auto-rotate-period", "90d",
		"--public-key-out", pubOut,
		"--json",
	}, &buf)
	if err != nil {
		t.Fatalf("sign rotate failed: %v", err)
	}
	if strings.Contains(buf.String(), "rotate-admin-token") {
		t.Fatal("admin token leaked into rotate output")
	}
	var rotOut struct {
		Status               string `json:"status"`
		PreviousVersion      int    `json:"previous_version"`
		LatestVersion        int    `json:"latest_version"`
		MinDecryptionVersion int    `json:"min_decryption_version"`
		AutoRotatePeriodSec  int64  `json:"auto_rotate_period_seconds"`
		KeyHashSHA256        string `json:"key_hash_sha256"`
		PublicKeyFile        string `json:"public_key_file"`
	}
	if err := json.Unmarshal(buf.Bytes(), &rotOut); err != nil {
		t.Fatalf("decode rotate json: %v\n%s", err, buf.String())
	}
	if rotOut.Status != "rotated" || rotOut.PreviousVersion != 1 || rotOut.LatestVersion != 2 {
		t.Fatalf("unexpected rotate response: %+v", rotOut)
	}
	if rotOut.AutoRotatePeriodSec != 90*86400 {
		t.Fatalf("auto_rotate_period_seconds = %d, want %d", rotOut.AutoRotatePeriodSec, 90*86400)
	}
	if rotOut.KeyHashSHA256 == "" || rotOut.KeyHashSHA256 == hashV1 {
		t.Fatalf("expected new public key hash distinct from v1 (%s), got %s", hashV1, rotOut.KeyHashSHA256)
	}
	if _, err := os.Stat(pubOut); err != nil {
		t.Fatalf("expected exported v2 public key at %s: %v", pubOut, err)
	}

	// Raise min-decryption-version via `crakit sign config` reading token from stdin (`--token-file -`).
	origStdin := signStdin
	signStdin = strings.NewReader("rotate-admin-token\n")
	defer func() { signStdin = origStdin }()

	buf.Reset()
	err = RunSign(root, []string{
		"config", "my-gateway",
		"--addr", srv.URL,
		"--token-file", "-",
		"--min-decryption-version", "2",
		"--auto-rotate-period", "off",
	}, &buf)
	if err != nil {
		t.Fatalf("sign config failed: %v", err)
	}
	if !strings.Contains(buf.String(), "min_verify=v2") || !strings.Contains(buf.String(), "auto_rotate=off") {
		t.Fatalf("unexpected config output:\n%s", buf.String())
	}

	// Confirm `show` marks v1 as retired and v2 as latest.
	buf.Reset()
	err = RunSign(root, []string{"show", "my-gateway", "--addr", srv.URL, "--token-file", tokenFile}, &buf)
	if err != nil {
		t.Fatalf("sign show after config failed: %v", err)
	}
	showOut := buf.String()
	if !strings.Contains(showOut, "v1") || !strings.Contains(showOut, "retired") || !strings.Contains(showOut, "v2") || !strings.Contains(showOut, "latest") {
		t.Fatalf("expected v1 retired and v2 latest in show output:\n%s", showOut)
	}
}

func TestSignValidationAndErrorHandling(t *testing.T) {
	pemV1, _ := generateTestECDSAPEM(t)
	st := &mockOpenBaoState{
		adminToken:  "admin-tok",
		signerToken: "signer-tok",
		sealType:    "shamir",
		keys: map[string]*mockTransitKey{
			"app": {
				Name:                 "app",
				Type:                 "ecdsa-p256",
				LatestVersion:        1,
				MinDecryptionVersion: 1,
				Keys: map[string]map[string]any{
					"1": {"public_key": pemV1},
				},
			},
		},
	}
	srv := newMockOpenBaoServer(t, st)
	root := t.TempDir()
	t.Setenv("BAO_TOKEN", "signer-tok")

	// Signer token gets 403 on rotate, and token is never echoed in error.
	var buf bytes.Buffer
	err := RunSign(root, []string{"rotate", "app", "--addr", srv.URL}, &buf)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error with signer token, got: %v", err)
	}
	if strings.Contains(err.Error(), "signer-tok") {
		t.Fatalf("token leaked in error message: %v", err)
	}

	// Sealed OpenBao returns actionable 503 error.
	st.mu.Lock()
	st.sealed = true
	st.mu.Unlock()
	t.Setenv("BAO_TOKEN", "admin-tok")
	err = RunSign(root, []string{"rotate", "app", "--addr", srv.URL}, &buf)
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 sealed error, got: %v", err)
	}

	// Input validation checks fail loudly without contacting server.
	cases := [][]string{
		{"rotate", "..", "--addr", srv.URL},
		{"rotate", "bad/key", "--addr", srv.URL},
		{"rotate", "app", "--mount", "../sys", "--addr", srv.URL},
		{"rotate", "app", "--addr", "ftp://bad"},
		{"rotate", "app", "--unknown-flag", "--addr", srv.URL},
		{"rotate", "app", "--auto-rotate-period", "never", "--addr", srv.URL},
		{"config", "app", "--addr", srv.URL}, // missing config flags
		{"show", "app", "--version", "0", "--addr", srv.URL},
		{"show", "app", "--version", "-1", "--addr", srv.URL},
	}
	for _, args := range cases {
		if err := RunSign(root, args, &buf); err == nil {
			t.Fatalf("expected validation error for args %v, got nil", args)
		}
	}

	// Rotate refuses fallback to secrets/openbao-signer.token when BAO_TOKEN is unset.
	if err := os.MkdirAll(filepath.Join(root, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secrets", "openbao-signer.token"), []byte("signer-tok\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAO_TOKEN", "")
	err = RunSign(root, []string{"rotate", "app", "--addr", srv.URL}, &buf)
	if err == nil || !strings.Contains(err.Error(), "BAO_TOKEN") {
		t.Fatalf("expected missing operator token error for rotate, got: %v", err)
	}
}
