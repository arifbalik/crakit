package triage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newMockOpenBaoServer(t *testing.T, expectedToken string) (*httptest.Server, *ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal spki: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	keyHash := sha256.Sum256(spki)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != expectedToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/transit/sign/"):
			var req struct {
				Input     string `json:"input"`
				Prehashed bool   `json:"prehashed"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			raw, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			digest := raw
			if !req.Prehashed {
				sum := sha256.Sum256(raw)
				digest = sum[:]
			}
			sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"signature":   "vault:v1:" + base64.StdEncoding.EncodeToString(sig),
					"key_version": 1,
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/transit/keys/"):
			keyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/keys/")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":           keyName,
					"type":           "ecdsa-p256",
					"latest_version": 1,
					"keys": map[string]any{
						"1": map[string]any{"public_key": pubPEM},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, priv, hex.EncodeToString(keyHash[:])
}

func TestSignJSONDigestAndVerify(t *testing.T) {
	baoSrv, priv, wantKeyHash := newMockOpenBaoServer(t, "bao-tok")
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		SignToken:     "sign-tok",
		OpenBaoURL:    baoSrv.URL,
		OpenBaoToken:  "bao-tok",
	}, store)

	payload := []byte("any-firmware-or-artifact-payload")
	digest := sha256.Sum256(payload)
	body, _ := json.Marshal(map[string]any{
		"key":    "demo-product",
		"digest": hex.EncodeToString(digest[:]),
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/sign", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer sign-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status        string `json:"status"`
		Backend       string `json:"backend"`
		Key           string `json:"key"`
		KeyType       string `json:"key_type"`
		KeyHashSHA256 string `json:"key_hash_sha256"`
		Signature     string `json:"signature"`
		PublicKeyPEM  string `json:"public_key_pem"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Status != "signed" || out.Backend != "openbao-transit" || out.Key != "demo-product" || out.KeyType != "ecdsa-p256" {
		t.Fatalf("unexpected response: %+v", out)
	}
	if out.KeyHashSHA256 != wantKeyHash {
		t.Fatalf("key_hash_sha256 = %s, want %s", out.KeyHashSHA256, wantKeyHash)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(out.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], sigBytes) {
		t.Fatal("ECDSA signature failed verification")
	}
}

func TestSignMultipartFileStream(t *testing.T) {
	baoSrv, priv, _ := newMockOpenBaoServer(t, "bao-tok")
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		SignToken:     "sign-tok",
		OpenBaoURL:    baoSrv.URL,
		OpenBaoToken:  "bao-tok",
	}, store)

	fileBytes := bytes.Repeat([]byte("A"), 8192)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("key", "gateway-os")
	fw, _ := mw.CreateFormFile("file", "gateway.raucb")
	_, _ = fw.Write(fileBytes)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/sign", &buf)
	req.Header.Set("Authorization", "Bearer sign-tok")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		File      string `json:"file"`
		FileSize  int64  `json:"file_size"`
		Digest    string `json:"digest"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	wantDigest := sha256.Sum256(fileBytes)
	if out.File != "gateway.raucb" || out.FileSize != int64(len(fileBytes)) || out.Digest != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("unexpected multipart sign metadata: %+v", out)
	}
	sigBytes, _ := base64.StdEncoding.DecodeString(out.Signature)
	if !ecdsa.VerifyASN1(&priv.PublicKey, wantDigest[:], sigBytes) {
		t.Fatal("multipart file signature failed verification")
	}
}

func TestSignGetKeyAndScopedTokens(t *testing.T) {
	baoSrv, _, wantKeyHash := newMockOpenBaoServer(t, "bao-tok")
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		SignTokens: map[string]string{
			"prod-a": "tok-a",
			"prod-b": "tok-b",
		},
		OpenBaoURL:   baoSrv.URL,
		OpenBaoToken: "bao-tok",
	}, store)

	// Authorized key lookup
	req := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/prod-a", nil)
	req.Header.Set("Authorization", "Bearer tok-a")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/sign/keys/prod-a status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), wantKeyHash) {
		t.Fatalf("expected key hash %s in response: %s", wantKeyHash, rec.Body.String())
	}

	// Cross-key token rejected
	req2 := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/prod-b", nil)
	req2.Header.Set("Authorization", "Bearer tok-a")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("cross-key lookup status = %d, want 401", rec2.Code)
	}

	// Ingest token cannot sign
	req3 := httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(`{"key":"prod-a","digest":"`+strings.Repeat("00", 32)+`"}`))
	req3.Header.Set("Authorization", "Bearer wrong-tok")
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusUnauthorized {
		t.Fatalf("bad token status = %d, want 401", rec3.Code)
	}
}

func TestSignFailClosedWhenOpenBaoUnconfigured(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		SignToken:     "sign-tok",
	}, store)

	req := httptest.NewRequest(http.MethodPost, "/v1/sign", strings.NewReader(`{"key":"demo","digest":"`+strings.Repeat("ab", 32)+`"}`))
	req.Header.Set("Authorization", "Bearer sign-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 when OpenBao unconfigured; body=%s", rec.Code, rec.Body.String())
	}
}
