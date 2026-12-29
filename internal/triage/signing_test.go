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

func TestSignMultipleFilesWithFoldersAndTraversalRejection(t *testing.T) {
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

	// Multi-file upload preserving nested folder relative paths
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("key", "release-bundle")
	f1, _ := mw.CreateFormFile("files", "boot/u-boot.bin")
	_, _ = f1.Write([]byte("uboot-bytes"))
	f2, _ := mw.CreateFormFile("files", "rootfs/system.ext4")
	_, _ = f2.Write([]byte("rootfs-bytes"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/sign", &buf)
	req.Header.Set("Authorization", "Bearer sign-tok")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("batch multipart sign status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Count      int `json:"count"`
		Signatures []struct {
			Name      string `json:"name"`
			Digest    string `json:"digest"`
			Signature string `json:"signature"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 2 || len(out.Signatures) != 2 {
		t.Fatalf("want 2 signatures, got %+v", out)
	}
	if out.Signatures[0].Name != "boot/u-boot.bin" || out.Signatures[1].Name != "rootfs/system.ext4" {
		t.Fatalf("folder paths not preserved: %+v", out.Signatures)
	}
	for i, raw := range [][]byte{[]byte("uboot-bytes"), []byte("rootfs-bytes")} {
		sum := sha256.Sum256(raw)
		sig, _ := base64.StdEncoding.DecodeString(out.Signatures[i].Signature)
		if !ecdsa.VerifyASN1(&priv.PublicKey, sum[:], sig) {
			t.Fatalf("signature %d failed verification", i)
		}
	}

	// Path traversal rejected
	var bad bytes.Buffer
	bmw := multipart.NewWriter(&bad)
	_ = bmw.WriteField("key", "release-bundle")
	bf, _ := bmw.CreateFormFile("files", "../etc/passwd")
	_, _ = bf.Write([]byte("bad"))
	_ = bmw.Close()
	breq := httptest.NewRequest(http.MethodPost, "/v1/sign", &bad)
	breq.Header.Set("Authorization", "Bearer sign-tok")
	breq.Header.Set("Content-Type", bmw.FormDataContentType())
	brec := httptest.NewRecorder()
	h.ServeHTTP(brec, breq)
	if brec.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d, want 400; body=%s", brec.Code, brec.Body.String())
	}
}

func TestSignJSONBatchItems(t *testing.T) {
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

	d1 := sha256.Sum256([]byte("part-1"))
	d2 := sha256.Sum256([]byte("part-2"))
	body, _ := json.Marshal(map[string]any{
		"key": "bundle",
		"items": []map[string]any{
			{"name": "images/a.bin", "digest": hex.EncodeToString(d1[:])},
			{"name": "images/b.bin", "digest": hex.EncodeToString(d2[:])},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/sign", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer sign-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch json status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Count      int `json:"count"`
		Signatures []struct {
			Name      string `json:"name"`
			Signature string `json:"signature"`
		} `json:"signatures"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Count != 2 || out.Signatures[0].Name != "images/a.bin" || out.Signatures[1].Name != "images/b.bin" {
		t.Fatalf("unexpected batch json output: %+v", out)
	}
	sig1, _ := base64.StdEncoding.DecodeString(out.Signatures[0].Signature)
	if !ecdsa.VerifyASN1(&priv.PublicKey, d1[:], sig1) {
		t.Fatal("batch json item 0 failed verification")
	}
}

func TestReleaseMultiFileAndFolderPreservation(t *testing.T) {
	var s3Paths []string
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			s3Paths = append(s3Paths, r.URL.Path)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(s3Srv.Close)

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		IngestToken:   "ing-tok",
		S3Endpoint:    s3Srv.URL,
		S3AccessKey:   "ak",
		S3SecretKey:   "sk",
		S3Bucket:      "cra-evidence",
	}, store)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("product", "gateway")
	_ = mw.WriteField("version", "2.0.0")
	p1, _ := mw.CreateFormFile("artifact", "boot/u-boot.bin")
	_, _ = p1.Write([]byte("uboot"))
	p2, _ := mw.CreateFormFile("artifact", "boot/u-boot.bin.sig")
	_, _ = p2.Write([]byte("sig1"))
	p3, _ := mw.CreateFormFile("artifact", "rootfs/os.squashfs")
	_, _ = p3.Write([]byte("rootfs"))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/release", &buf)
	req.Header.Set("Authorization", "Bearer ing-tok")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	want := []string{
		"/cra-evidence/gateway/v2.0.0/boot/u-boot.bin",
		"/cra-evidence/gateway/v2.0.0/boot/u-boot.bin.sig",
		"/cra-evidence/gateway/v2.0.0/rootfs/os.squashfs",
	}
	if len(s3Paths) != len(want) {
		t.Fatalf("s3Paths = %v, want %v", s3Paths, want)
	}
	for i := range want {
		if s3Paths[i] != want[i] {
			t.Fatalf("s3Paths[%d] = %q, want %q", i, s3Paths[i], want[i])
		}
	}
}

func TestSignGetKeyVersionAndMinDecryption(t *testing.T) {
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki1, _ := x509.MarshalPKIXPublicKey(&priv1.PublicKey)
	spki2, _ := x509.MarshalPKIXPublicKey(&priv2.PublicKey)
	pem1 := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki1}))
	pem2 := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki2}))
	sum1 := sha256.Sum256(spki1)
	sum2 := sha256.Sum256(spki2)
	hash1 := hex.EncodeToString(sum1[:])
	hash2 := hex.EncodeToString(sum2[:])

	baoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "bao-tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/my-gateway" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":                   "my-gateway",
					"type":                   "ecdsa-p256",
					"latest_version":         2,
					"min_decryption_version": 1,
					"keys": map[string]any{
						"1": map[string]any{"public_key": pem1},
						"2": map[string]any{"public_key": pem2},
					},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(baoSrv.Close)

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

	// Default returns latest version (v2).
	req := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/my-gateway", nil)
	req.Header.Set("Authorization", "Bearer sign-tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("latest key status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var latest struct {
		KeyVersion           int    `json:"key_version"`
		LatestVersion        int    `json:"latest_version"`
		MinDecryptionVersion int    `json:"min_decryption_version"`
		KeyHashSHA256        string `json:"key_hash_sha256"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &latest); err != nil {
		t.Fatal(err)
	}
	if latest.KeyVersion != 2 || latest.LatestVersion != 2 || latest.MinDecryptionVersion != 1 || latest.KeyHashSHA256 != hash2 {
		t.Fatalf("unexpected latest key response: %+v (want hash %s)", latest, hash2)
	}

	// Explicit ?version=1 returns rotated-out v1 public key for verifying older releases.
	reqV1 := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/my-gateway?version=1", nil)
	reqV1.Header.Set("Authorization", "Bearer sign-tok")
	recV1 := httptest.NewRecorder()
	h.ServeHTTP(recV1, reqV1)
	if recV1.Code != http.StatusOK {
		t.Fatalf("v1 key status = %d, want 200; body=%s", recV1.Code, recV1.Body.String())
	}
	var v1 struct {
		KeyVersion    int    `json:"key_version"`
		LatestVersion int    `json:"latest_version"`
		KeyHashSHA256 string `json:"key_hash_sha256"`
	}
	if err := json.Unmarshal(recV1.Body.Bytes(), &v1); err != nil {
		t.Fatal(err)
	}
	if v1.KeyVersion != 1 || v1.LatestVersion != 2 || v1.KeyHashSHA256 != hash1 {
		t.Fatalf("unexpected v1 key response: %+v (want hash %s)", v1, hash1)
	}

	// Missing version returns 404.
	reqMissing := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/my-gateway?version=99", nil)
	reqMissing.Header.Set("Authorization", "Bearer sign-tok")
	recMissing := httptest.NewRecorder()
	h.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("missing version status = %d, want 404; body=%s", recMissing.Code, recMissing.Body.String())
	}

	// Invalid version query parameter returns 400.
	for _, bad := range []string{"0", "-1", "abc"} {
		reqBad := httptest.NewRequest(http.MethodGet, "/v1/sign/keys/my-gateway?version="+bad, nil)
		reqBad.Header.Set("Authorization", "Bearer sign-tok")
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("bad version %q status = %d, want 400", bad, recBad.Code)
		}
	}
}
