package triage

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newMockOpenBao(t *testing.T, token string, priv *ecdsa.PrivateKey) *httptest.Server {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/esp32-smart-plug":
			var req struct {
				Input     string `json:"input"`
				Prehashed bool   `json:"prehashed"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			digest, _ := base64.StdEncoding.DecodeString(req.Input)
			sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"signature":   "vault:v1:" + base64.StdEncoding.EncodeToString(sig),
					"key_version": 1,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/esp32-smart-plug":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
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
}

func TestReleaseIngestOpenBaoSigningMCUbootAndDetached(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	bao := newMockOpenBao(t, "bao-tok", priv)
	defer bao.Close()

	var uploadedToHawkbit []byte
	var archivedPaths []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/v1/softwaremodules":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`[{"id":42}]`))
		case "/rest/v1/softwaremodules/42/artifacts":
			mr, err := r.MultipartReader()
			if err == nil {
				if p, err := mr.NextPart(); err == nil {
					var b bytes.Buffer
					_, _ = b.ReadFrom(p)
					uploadedToHawkbit = b.Bytes()
				}
			}
			w.WriteHeader(201)
		case "/rest/v1/distributionsets":
			w.WriteHeader(201)
		default:
			if r.Method == http.MethodPut {
				archivedPaths = append(archivedPaths, r.URL.Path)
			}
			w.WriteHeader(200)
		}
	}))
	defer backend.Close()

	srv := newTestServer(t, Config{
		IngestToken:     "tok-sign",
		HawkbitURL:      backend.URL,
		HawkbitUser:     "admin",
		HawkbitPassword: "pw",
		S3Endpoint:      backend.URL,
		S3AccessKey:     "ak",
		S3SecretKey:     "sk",
		OpenBaoURL:      bao.URL,
		OpenBaoToken:    "bao-tok",
	})
	defer srv.Close()

	postRelease := func(signFormat string, fwBytes []byte) *http.Response {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("product", "esp32-smart-plug")
		_ = mw.WriteField("version", "1.2.2")
		_ = mw.WriteField("hawkbit_type", "app")
		if signFormat != "" {
			_ = mw.WriteField("sign_format", signFormat)
		}
		fw, _ := mw.CreateFormFile("firmware", "zephyr.bin")
		_, _ = fw.Write(fwBytes)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer tok-sign")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		return resp
	}

	// 1. Invalid sign_format rejected with 400
	if resp := postRelease("bogus", []byte("FW")); resp.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid sign_format, got %d", resp.StatusCode)
	}

	// 2. MCUboot signing via OpenBao Transit produces verifiable signed binary sent to hawkBit
	payload := []byte("ESP32-S3-UNSIGNED-FIRMWARE-BYTES")
	rawBin := append(make([]byte, 32), payload...)
	resp := postRelease("mcuboot", rawBin)
	if resp.StatusCode != 201 {
		t.Fatalf("expected 201 for mcuboot sign, got %d", resp.StatusCode)
	}
	if len(uploadedToHawkbit) <= 32+len(payload) {
		t.Fatalf("expected signed binary uploaded to hawkBit, got %d bytes", len(uploadedToHawkbit))
	}
	if magic := binary.LittleEndian.Uint32(uploadedToHawkbit[:4]); magic != mcubootMagic {
		t.Fatalf("expected MCUboot magic, got %#x", magic)
	}
	// Verify ECDSA signature embedded in TLV
	tlvOff := 32 + len(payload)
	wantDigest := sha256.Sum256(uploadedToHawkbit[:tlvOff])
	pos := tlvOff + 4
	var gotSig []byte
	for pos < len(uploadedToHawkbit) {
		typ := binary.LittleEndian.Uint16(uploadedToHawkbit[pos : pos+2])
		l := int(binary.LittleEndian.Uint16(uploadedToHawkbit[pos+2 : pos+4]))
		if typ == mcubootTLVECDSA256 {
			gotSig = uploadedToHawkbit[pos+4 : pos+4+l]
		}
		pos += 4 + l
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, wantDigest[:], gotSig) {
		t.Fatalf("OpenBao-signed MCUboot ECDSA signature did not verify")
	}

	// 3. Detached signing archives .sig.json alongside firmware in SeaweedFS
	archivedPaths = nil
	respDet := postRelease("detached", []byte("GENERIC-TARBALL"))
	if respDet.StatusCode != 201 {
		t.Fatalf("expected 201 for detached sign, got %d", respDet.StatusCode)
	}
	foundSig := false
	for _, p := range archivedPaths {
		if p == "/cra-evidence/esp32-smart-plug/v1.2.2/zephyr.bin.sig.json" {
			foundSig = true
		}
	}
	if !foundSig {
		t.Fatalf("expected detached .sig.json archived to SeaweedFS, got %v", archivedPaths)
	}
}
