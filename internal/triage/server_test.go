package triage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testSecret = []byte("super-secret-webhook-key-123456")

func sign(body []byte, secret []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func normEvent(overrides map[string]any) map[string]any {
	ev := map[string]any{
		"event_id":    "evt-00000001",
		"nonce":       "nonce-0000000000000001",
		"signature":   "sig-0000000000000001",
		"cve":         "CVE-2025-12345",
		"purl":        "pkg:deb/debian/openssl@3.0.13-1",
		"product":     "camera-fw",
		"version":     "1.2.3",
		"kev":         false,
		"detected_at": "2026-01-10T12:00:00Z",
	}
	for k, v := range overrides {
		ev[k] = v
	}
	return ev
}

func newTestServer(t *testing.T, cfg Config) *httptest.Server {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(NewHandler(cfg, store))
}

func TestHealthAndAuth(t *testing.T) {
	srv := newTestServer(t, Config{WebhookSecret: testSecret})
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health failed: %v %v", resp, err)
	}

	body, _ := json.Marshal(normEvent(nil))
	resp, _ = http.Post(srv.URL+"/webhook/dtrack", "application/json", bytes.NewReader(body))
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 missing hmac, got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req.Header.Set("X-Signature-256", sign(body, []byte("wrong")))
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 bad hmac, got %d", resp.StatusCode)
	}
}

func TestWebhookLifecycleReplayAndDeadlines(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	body, _ := json.Marshal(normEvent(map[string]any{"event_id": "evt-kev-1", "nonce": "nonce-kev-000000001", "kev": true}))
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req.Header.Set("X-Signature-256", sign(body, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["draft_created"] != true {
		t.Fatalf("expected draft_created=true, got %v", out)
	}

	// Duplicate replay -> 409
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req2.Header.Set("X-Signature-256", sign(body, testSecret))
	resp2, _ := http.DefaultClient.Do(req2)
	if resp2.StatusCode != 409 {
		t.Fatalf("expected 409 on replay, got %d", resp2.StatusCode)
	}

	// Deadlines unauthorized -> 401, authorized -> 200 with 1 incident
	resp3, _ := http.Get(srv.URL + "/deadlines")
	if resp3.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp3.StatusCode)
	}
	req4, _ := http.NewRequest(http.MethodGet, srv.URL+"/deadlines", nil)
	req4.Header.Set("X-Triage-Token", string(testSecret))
	resp4, _ := http.DefaultClient.Do(req4)
	if resp4.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp4.StatusCode)
	}
	var dl map[string]any
	_ = json.NewDecoder(resp4.Body).Decode(&dl)
	if inc, ok := dl["incidents"].([]any); !ok || len(inc) != 1 {
		t.Fatalf("expected 1 incident, got %v", dl)
	}

	// Verify draft file has auto_submit=false
	draftBytes, err := os.ReadFile(dir + "/drafts/evt-kev-1.json")
	if err != nil {
		t.Fatal(err)
	}
	var draft map[string]any
	_ = json.Unmarshal(draftBytes, &draft)
	if draft["auto_submit"] != false {
		t.Fatalf("expected auto_submit=false, got %v", draft["auto_submit"])
	}
}

func TestDTrackNormalizationAndUnknownField(t *testing.T) {
	srv := newTestServer(t, Config{WebhookSecret: testSecret})
	defer srv.Close()

	bad, _ := json.Marshal(normEvent(map[string]any{"extra_field": "nope"}))
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(bad))
	req.Header.Set("X-Signature-256", sign(bad, testSecret))
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 unknown field, got %d", resp.StatusCode)
	}

	dtPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "NEW_VULNERABILITY",
			"timestamp": "2026-01-10T12:00:00Z",
			"subject": map[string]any{
				"component":        map[string]any{"name": "openssl", "version": "3.0.13", "purl": "pkg:deb/debian/openssl@3.0.13-1"},
				"vulnerability":    map[string]any{"vulnId": "CVE-2025-99999", "cvssV3BaseScore": 9.8, "kev": true},
				"affectedProjects": []any{map[string]any{"name": "my-device", "version": "2.0.0"}},
			},
		},
	})
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(dtPayload))
	req2.Header.Set("X-Signature-256", sign(dtPayload, testSecret))
	resp2, _ := http.DefaultClient.Do(req2)
	if resp2.StatusCode != 201 {
		t.Fatalf("expected 201 DT webhook, got %d", resp2.StatusCode)
	}
}

func TestOscratAdapterAndReleaseIngest(t *testing.T) {
	var createdVuln bool
	mockOscrat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			writeJSON(w, 200, map[string]string{"csrfToken": "tok-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "sess", Path: "/"})
			writeJSON(w, 200, map[string]string{"url": "/"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "prod_rpi_zero2w_gw", "name": "RPi Zero 2 W Gateway"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/prod_rpi_zero2w_gw/versions":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "ver_100", "version": "1.0.0"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/prod_rpi_zero2w_gw/versions":
			writeJSON(w, 201, map[string]any{"data": map[string]string{"id": "ver_104", "version": "1.0.4"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/prod_rpi_zero2w_gw/versions/ver_104/vulnerabilities":
			if createdVuln {
				writeJSON(w, 409, map[string]string{"error": "conflict"})
				return
			}
			createdVuln = true
			writeJSON(w, 201, map[string]any{"data": map[string]string{"id": "v1"}})
		default:
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	}))
	defer mockOscrat.Close()

	cfg := Config{
		OscratAPIURL:       mockOscrat.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	}
	cvss := 9.8
	ev := &StoredEvent{EventID: "e1", CVE: "CVE-2025-12345", PURL: "pkg:deb/debian/openssl@3", Product: "rpi-zero2w-gw", Version: "1.0.4", CVSS: &cvss, KEV: true, DetectedAt: "2026-01-10T12:00:00Z"}
	if got := ForwardToOscrat(cfg, ev); got != "oscrat_created" {
		t.Fatalf("expected oscrat_created, got %s", got)
	}
	if got := ForwardToOscrat(cfg, ev); got != "oscrat_exists" {
		t.Fatalf("expected oscrat_exists, got %s", got)
	}

	// Test /v1/release fanout
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/rest/v1/softwaremodules" {
			writeJSON(w, 201, []map[string]int64{{"id": 42}})
			return
		}
		writeJSON(w, 201, map[string]bool{"ok": true})
	}))
	defer backend.Close()

	srv := newTestServer(t, Config{
		WebhookSecret:   testSecret,
		IngestToken:     "tok-xyz",
		DTrackURL:       backend.URL,
		DTrackAPIKey:    "dt-k",
		S3Endpoint:      backend.URL,
		S3AccessKey:     "ak",
		S3SecretKey:     "sk",
		HawkbitURL:      backend.URL,
		HawkbitUser:     "admin",
		HawkbitPassword: "pw",
	})
	defer srv.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("product", "demo-gw")
	_ = mw.WriteField("version", "1.2.0")
	fw1, _ := mw.CreateFormFile("sbom", "demo.cdx.json")
	_, _ = fw1.Write([]byte(`{"bomFormat":"CycloneDX"}`))
	fw2, _ := mw.CreateFormFile("firmware", "demo.raucb")
	_, _ = fw2.Write([]byte("FW"))
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
	req2.Header.Set("Content-Type", mw.FormDataContentType())
	req2.Header.Set("Authorization", "Bearer tok-xyz")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp2, err)
	}
	var res map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&res)
	r := res["results"].(map[string]any)
	if r["dtrack"] != "http_201" || r["hawkbit"] != "created" {
		t.Fatalf("unexpected fanout results: %v", r)
	}
}

func TestReleaseIngestHawkbitAppType(t *testing.T) {
	var gotSMType, gotDSType string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/v1/softwaremodules":
			var body []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body) > 0 {
				gotSMType, _ = body[0]["type"].(string)
			}
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`[{"id":7}]`))
		case "/rest/v1/softwaremodules/7/artifacts":
			w.WriteHeader(201)
		case "/rest/v1/distributionsets":
			var body []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body) > 0 {
				gotDSType, _ = body[0]["type"].(string)
			}
			w.WriteHeader(201)
		default:
			w.WriteHeader(200)
		}
	}))
	defer backend.Close()

	srv := newTestServer(t, Config{
		IngestToken:     "tok-app",
		HawkbitURL:      backend.URL,
		HawkbitUser:     "admin",
		HawkbitPassword: "pw",
	})
	defer srv.Close()

	post := func(hbType string) *http.Response {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("product", "esp32-smart-plug")
		_ = mw.WriteField("version", "1.2.0")
		if hbType != "" {
			_ = mw.WriteField("hawkbit_type", hbType)
		}
		fw, _ := mw.CreateFormFile("firmware", "zephyr.signed.bin")
		_, _ = fw.Write([]byte("BIN"))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer tok-app")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post failed: %v", err)
		}
		return resp
	}

	if resp := post("bogus"); resp.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid hawkbit_type, got %d", resp.StatusCode)
	}
	if resp := post("app"); resp.StatusCode != 201 {
		t.Fatalf("expected 201 for hawkbit_type=app, got %d", resp.StatusCode)
	}
	if gotSMType != "application" || gotDSType != "app" {
		t.Fatalf("expected application/app, got %q/%q", gotSMType, gotDSType)
	}
}

func TestDTrackWebhookTokenAuthAndFallbackPURL(t *testing.T) {
	srv := newTestServer(t, Config{WebhookSecret: testSecret})
	defer srv.Close()

	body := []byte(`{"notification":{"group":"NEW_VULNERABILITY","timestamp":"2026-12-26T08:00:00Z","subject":{"vulnerability":{"vulnId":"CVE-2026-9999","cvssV3BaseScore":7.5},"component":{"name":"zephyr","version":"4.1.0"},"affectedProjects":[{"name":"esp32-smart-plug","version":"1.1.3"}]}}}`)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Triage-Token", string(testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201 with X-Triage-Token, got %v %v", resp, err)
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func buildReleaseMultipart(product, version, sbomName string, sbomData []byte, fwName string, fwData []byte) ([]byte, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if product != "" {
		_ = mw.WriteField("product", product)
	}
	if version != "" {
		_ = mw.WriteField("version", version)
	}
	if sbomName != "" {
		fw, _ := mw.CreateFormFile("sbom", sbomName)
		_, _ = fw.Write(sbomData)
	}
	if fwName != "" {
		fw, _ := mw.CreateFormFile("firmware", fwName)
		_, _ = fw.Write(fwData)
	}
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func TestReleaseStreamingLargeUploadAndLimit413(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	sbomData := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	fwData := bytes.Repeat([]byte("CRAKIT-STREAM-FW-BLOCK-0123456789"), 70000) // ~2.3 MiB
	if len(fwData) <= 2<<20 {
		t.Fatalf("expected >2 MiB firmware test payload, got %d", len(fwData))
	}
	wantSBOMHash := sha256Hex(sbomData)
	wantFWHash := sha256Hex(fwData)

	var (
		mu             sync.Mutex
		dtrackBOMHash  string
		dtrackLen      int64
		hawkbitFWHash  string
		hawkbitLen     int64
		s3Hashes       = map[string]string{}
		s3Lengths      = map[string]int64{}
		s3HeaderHashes = map[string]string{}
	)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/project":
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, map[string]bool{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/bom":
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("dtrack multipart error: %v", err)
				w.WriteHeader(400)
				return
			}
			var gotHash string
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("dtrack part error: %v", err)
					w.WriteHeader(400)
					return
				}
				if p.FormName() == "bom" {
					h := sha256.New()
					_, _ = io.Copy(h, p)
					gotHash = hex.EncodeToString(h.Sum(nil))
				} else {
					_, _ = io.Copy(io.Discard, p)
				}
				p.Close()
			}
			mu.Lock()
			dtrackBOMHash = gotHash
			dtrackLen = r.ContentLength
			mu.Unlock()
			writeJSON(w, 200, map[string]bool{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/v1/softwaremodules":
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, []map[string]int64{{"id": 42}})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/v1/softwaremodules/42/artifacts":
			mr, err := r.MultipartReader()
			if err != nil {
				t.Errorf("hawkbit multipart error: %v", err)
				w.WriteHeader(400)
				return
			}
			var gotHash string
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Errorf("hawkbit part error: %v", err)
					w.WriteHeader(400)
					return
				}
				if p.FormName() == "file" {
					h := sha256.New()
					_, _ = io.Copy(h, p)
					gotHash = hex.EncodeToString(h.Sum(nil))
				} else {
					_, _ = io.Copy(io.Discard, p)
				}
				p.Close()
			}
			mu.Lock()
			hawkbitFWHash = gotHash
			hawkbitLen = r.ContentLength
			mu.Unlock()
			writeJSON(w, 201, map[string]bool{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/rest/v1/distributionsets":
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, map[string]bool{"ok": true})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/cra-evidence/"):
			h := sha256.New()
			n, _ := io.Copy(h, r.Body)
			name := filepath.Base(r.URL.Path)
			mu.Lock()
			s3Hashes[name] = hex.EncodeToString(h.Sum(nil))
			s3Lengths[name] = r.ContentLength
			s3HeaderHashes[name] = r.Header.Get("x-amz-content-sha256")
			mu.Unlock()
			if n != r.ContentLength {
				t.Errorf("s3 %s body len %d != ContentLength %d", name, n, r.ContentLength)
			}
			w.WriteHeader(200)
		default:
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(404)
		}
	}))
	defer backend.Close()

	srv := newTestServer(t, Config{
		WebhookSecret:   testSecret,
		IngestToken:     "tok-stream",
		DTrackURL:       backend.URL,
		DTrackAPIKey:    "dt-k",
		S3Endpoint:      backend.URL,
		S3AccessKey:     "ak",
		S3SecretKey:     "sk",
		HawkbitURL:      backend.URL,
		HawkbitUser:     "admin",
		HawkbitPassword: "pw",
	})
	defer srv.Close()

	body, ctype := buildReleaseMultipart("cam-pro", "2.1.0", "cam.cdx.json", sbomData, "cam.raucb", fwData)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Authorization", "Bearer tok-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	shaMap, ok := out["sha256"].(map[string]any)
	if !ok {
		t.Fatalf("missing sha256 map in response: %v", out)
	}
	if shaMap["cam.cdx.json"] != wantSBOMHash || shaMap["cam.raucb"] != wantFWHash {
		t.Fatalf("unexpected sha256 map: got %v, want sbom=%s fw=%s", shaMap, wantSBOMHash, wantFWHash)
	}

	mu.Lock()
	defer mu.Unlock()
	if dtrackLen <= 0 || dtrackBOMHash != wantSBOMHash {
		t.Fatalf("dtrack mismatch: len=%d hash=%s want=%s", dtrackLen, dtrackBOMHash, wantSBOMHash)
	}
	if hawkbitLen <= 0 || hawkbitFWHash != wantFWHash {
		t.Fatalf("hawkbit mismatch: len=%d hash=%s want=%s", hawkbitLen, hawkbitFWHash, wantFWHash)
	}
	if s3Hashes["cam.raucb"] != wantFWHash || s3HeaderHashes["cam.raucb"] != wantFWHash || s3Lengths["cam.raucb"] != int64(len(fwData)) {
		t.Fatalf("s3 firmware mismatch: hash=%s hdr=%s len=%d", s3Hashes["cam.raucb"], s3HeaderHashes["cam.raucb"], s3Lengths["cam.raucb"])
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 leftover temp files, found %d", len(entries))
	}

	// Test 413 over MaxIngestBytes (both known Content-Length and chunked/unknown Content-Length)
	smallCapSrv := newTestServer(t, Config{
		WebhookSecret:  testSecret,
		IngestToken:    "tok-cap",
		MaxIngestBytes: 4096,
	})
	defer smallCapSrv.Close()

	overBody, overCT := buildReleaseMultipart("cam-pro", "2.1.0", "", nil, "big.bin", bytes.Repeat([]byte("A"), 8192))

	reqFixed, _ := http.NewRequest(http.MethodPost, smallCapSrv.URL+"/v1/release", bytes.NewReader(overBody))
	reqFixed.Header.Set("Content-Type", overCT)
	reqFixed.Header.Set("Authorization", "Bearer tok-cap")
	respFixed, err := http.DefaultClient.Do(reqFixed)
	if err != nil {
		t.Fatal(err)
	}
	respFixed.Body.Close()
	if respFixed.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for fixed over-limit body, got %d", respFixed.StatusCode)
	}

	reqChunked, _ := http.NewRequest(http.MethodPost, smallCapSrv.URL+"/v1/release", io.NopCloser(bytes.NewReader(overBody)))
	reqChunked.ContentLength = -1
	reqChunked.Header.Set("Content-Type", overCT)
	reqChunked.Header.Set("Authorization", "Bearer tok-cap")
	respChunked, err := http.DefaultClient.Do(reqChunked)
	if err != nil {
		t.Fatal(err)
	}
	respChunked.Body.Close()
	if respChunked.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunked over-limit body, got %d", respChunked.StatusCode)
	}

	entriesAfter413, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entriesAfter413) != 0 {
		t.Fatalf("expected 0 leftover temp files after 413, found %d", len(entriesAfter413))
	}
}

func TestDTrackMultiAffectedProjectsAndFallback(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	payload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "NEW_VULNERABILITY",
			"timestamp": "2026-02-01T10:00:00Z",
			"subject": map[string]any{
				"component":     map[string]any{"name": "openssl", "version": "3.0.13", "purl": "pkg:deb/debian/openssl@3.0.13-1"},
				"vulnerability": map[string]any{"vulnId": "CVE-2026-10001", "cvssV3BaseScore": 9.8, "kev": true},
				"affectedProjects": []any{
					map[string]any{"name": "gw-alpha", "version": "1.0.0"},
					map[string]any{"name": "gw-beta", "version": "2.3.4"},
					map[string]any{"name": "gw-gamma", "version": "3.1.0"},
				},
			},
		},
	})

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	req.Header.Set("X-Signature-256", sign(payload, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	if out["accepted_count"] != float64(3) || out["duplicate_count"] != float64(0) {
		t.Fatalf("expected 3 accepted / 0 duplicate, got %v", out)
	}
	evs, ok := out["events"].([]any)
	if !ok || len(evs) != 3 {
		t.Fatalf("expected 3 events in response, got %v", out["events"])
	}
	seenIDs := map[string]bool{}
	seenProds := map[string]bool{}
	for _, item := range evs {
		m := item.(map[string]any)
		id := m["event_id"].(string)
		prod := m["product"].(string)
		if seenIDs[id] {
			t.Fatalf("duplicate event_id %s across affectedProjects", id)
		}
		seenIDs[id] = true
		seenProds[prod] = true
		if _, err := os.Stat(filepath.Join(dir, "drafts", id+".json")); err != nil {
			t.Fatalf("expected draft for %s: %v", id, err)
		}
	}
	if !seenProds["gw-alpha"] || !seenProds["gw-beta"] || !seenProds["gw-gamma"] {
		t.Fatalf("missing affected products: %v", seenProds)
	}
	if len(store.ListDeadlines()) != 3 {
		t.Fatalf("expected 3 stored deadline incidents, got %d", len(store.ListDeadlines()))
	}

	// Replaying the exact same multi-project webhook returns 409
	reqDup, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	reqDup.Header.Set("X-Signature-256", sign(payload, testSecret))
	respDup, _ := http.DefaultClient.Do(reqDup)
	respDup.Body.Close()
	if respDup.StatusCode != 409 {
		t.Fatalf("expected 409 on replay, got %d", respDup.StatusCode)
	}

	// Empty affectedProjects falls back to component name/version
	fallbackPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "NEW_VULNERABILITY",
			"timestamp": "2026-02-01T11:00:00Z",
			"subject": map[string]any{
				"component":        map[string]any{"name": "busybox", "version": "1.36.1", "purl": "pkg:generic/busybox@1.36.1"},
				"vulnerability":    map[string]any{"vulnId": "CVE-2026-10002", "cvssV3BaseScore": 7.5},
				"affectedProjects": []any{},
			},
		},
	})
	reqFB, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(fallbackPayload))
	reqFB.Header.Set("X-Signature-256", sign(fallbackPayload, testSecret))
	respFB, err := http.DefaultClient.Do(reqFB)
	if err != nil || respFB.StatusCode != 201 {
		t.Fatalf("expected 201 for empty affectedProjects fallback, got %v %v", respFB, err)
	}
	var fbOut map[string]any
	_ = json.NewDecoder(respFB.Body).Decode(&fbOut)
	respFB.Body.Close()
	ev, found := store.Get(fbOut["event_id"].(string))
	if !found || ev.Product != "busybox" || ev.Version != "1.36.1" {
		t.Fatalf("unexpected fallback event: found=%v ev=%+v", found, ev)
	}
}

func TestDTrackNonCVEAdvisories(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	for _, id := range []string{"GHSA-1234-abcd-5678", "OSV-2026-42", "RUSTSEC-2025-0001", "PYSEC-2026-99"} {
		payload, _ := json.Marshal(map[string]any{
			"notification": map[string]any{
				"group":     "NEW_VULNERABILITY",
				"timestamp": "2026-02-02T12:00:00Z",
				"subject": map[string]any{
					"component":        map[string]any{"name": "crate", "version": "1.0.0", "purl": "pkg:cargo/crate@1.0.0"},
					"vulnerability":    map[string]any{"vulnId": id, "cvssV3BaseScore": 8.1},
					"affectedProjects": []any{map[string]any{"name": "edge-gw", "version": "1.0.0"}},
				},
			},
		})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
		req.Header.Set("X-Signature-256", sign(payload, testSecret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 201 {
			t.Fatalf("expected 201 for %s, got %v %v", id, resp, err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		ev, ok := store.Get(out["event_id"].(string))
		if !ok || ev.CVE != id {
			t.Fatalf("expected stored advisory %s, got %+v", id, ev)
		}
	}

	// Reject invalid vulnId in DT webhook
	badDT, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "NEW_VULNERABILITY",
			"timestamp": "2026-02-02T12:00:00Z",
			"subject": map[string]any{
				"component":     map[string]any{"name": "crate", "version": "1.0.0", "purl": "pkg:cargo/crate@1.0.0"},
				"vulnerability": map[string]any{"vulnId": "INVALID-123"},
			},
		},
	})
	reqBad, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(badDT))
	reqBad.Header.Set("X-Signature-256", sign(badDT, testSecret))
	respBad, _ := http.DefaultClient.Do(reqBad)
	respBad.Body.Close()
	if respBad.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid vulnId, got %d", respBad.StatusCode)
	}

	// Normalized event rejects invalid advisory_id
	badNorm, _ := json.Marshal(normEvent(map[string]any{"event_id": "evt-adv-bad", "nonce": "nonce-adv-00000001", "advisory_id": "BAD-1"}))
	reqNormBad, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(badNorm))
	reqNormBad.Header.Set("X-Signature-256", sign(badNorm, testSecret))
	respNormBad, _ := http.DefaultClient.Do(reqNormBad)
	respNormBad.Body.Close()
	if respNormBad.StatusCode != 400 {
		t.Fatalf("expected 400 for invalid advisory_id, got %d", respNormBad.StatusCode)
	}
}

func TestOscratSessionReuseAndReauthOn401(t *testing.T) {
	var csrfCalls atomic.Int32
	var loginCalls atomic.Int32
	var activeSess atomic.Int32

	mockOscrat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			csrfCalls.Add(1)
			writeJSON(w, 200, map[string]string{"csrfToken": "csrf-tok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			n := loginCalls.Add(1)
			activeSess.Store(n)
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "sess-" + string(rune('0'+n)), Path: "/"})
			writeJSON(w, 200, map[string]string{"url": "/"})
		default:
			c, err := r.Cookie("next-auth.session-token")
			want := "sess-" + string(rune('0'+activeSess.Load()))
			if err != nil || c.Value != want {
				writeJSON(w, 401, map[string]string{"error": "unauthorized"})
				return
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
				writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "prod_gw", "name": "GW"}}})
			case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/prod_gw/versions":
				writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "ver_1", "version": "1.0.0"}}})
			case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/prod_gw/versions/ver_1/vulnerabilities":
				writeJSON(w, 201, map[string]any{"data": map[string]string{"id": "v1"}})
			default:
				writeJSON(w, 404, map[string]string{"error": "not_found"})
			}
		}
	}))
	defer mockOscrat.Close()

	client := NewOscratClient(Config{
		OscratAPIURL:       mockOscrat.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	ev := &StoredEvent{EventID: "e1", CVE: "CVE-2026-0001", PURL: "pkg:deb/debian/openssl@3", Product: "gw", Version: "1.0.0", DetectedAt: "2026-02-01T00:00:00Z"}

	if got := client.Forward(ev); got != "oscrat_created" {
		t.Fatalf("call 1: expected oscrat_created, got %s", got)
	}
	if got := client.Forward(ev); got != "oscrat_created" {
		t.Fatalf("call 2: expected oscrat_created, got %s", got)
	}
	if csrfCalls.Load() != 1 || loginCalls.Load() != 1 {
		t.Fatalf("expected 1 csrf/login across two calls, got csrf=%d login=%d", csrfCalls.Load(), loginCalls.Load())
	}

	// Expire active session on server -> client should see 401, re-login once, and succeed
	activeSess.Store(9)
	if got := client.Forward(ev); got != "oscrat_created" {
		t.Fatalf("call 3 after 401: expected oscrat_created, got %s", got)
	}
	if csrfCalls.Load() != 2 || loginCalls.Load() != 2 {
		t.Fatalf("expected 2 csrf/login after 401 reauth, got csrf=%d login=%d", csrfCalls.Load(), loginCalls.Load())
	}

	// Next call reuses the newly refreshed session without re-logging in
	if got := client.Forward(ev); got != "oscrat_created" {
		t.Fatalf("call 4: expected oscrat_created, got %s", got)
	}
	if csrfCalls.Load() != 2 || loginCalls.Load() != 2 {
		t.Fatalf("expected csrf/login to stay 2, got csrf=%d login=%d", csrfCalls.Load(), loginCalls.Load())
	}
}

func TestOscratTransientRetryAndNonTransient(t *testing.T) {
	var mode atomic.Int32 // 0 = 503 transient, 1 = 201 ok, 2 = 404 product_not_found
	mockOscrat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			if mode.Load() == 0 {
				writeJSON(w, 503, map[string]string{"error": "unavailable"})
				return
			}
			writeJSON(w, 200, map[string]string{"csrfToken": "tok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "sess", Path: "/"})
			writeJSON(w, 200, map[string]string{"url": "/"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
			if mode.Load() == 2 {
				writeJSON(w, 200, map[string]any{"data": []any{}})
				return
			}
			writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "prod_camera_fw", "name": "camera-fw"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/prod_camera_fw/versions":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]string{"id": "ver_1", "version": "1.2.3"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/prod_camera_fw/versions/ver_1/vulnerabilities":
			writeJSON(w, 201, map[string]any{"data": map[string]string{"id": "v1"}})
		default:
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	}))
	defer mockOscrat.Close()

	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		WebhookSecret:      testSecret,
		OscratAPIURL:       mockOscrat.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	}
	client := NewOscratClient(cfg)
	srv := httptest.NewServer(newHandlerWithClient(cfg, store, client))
	defer srv.Close()

	// 1. Transient failure -> stored as pending_retry with retry_count=1 and next_retry_at
	body, _ := json.Marshal(normEvent(map[string]any{"event_id": "evt-retry-1", "nonce": "nonce-retry-00000001"}))
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req.Header.Set("X-Signature-256", sign(body, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out["forward_status"] != "pending_retry" {
		t.Fatalf("expected pending_retry, got %v", out["forward_status"])
	}

	// Verify durability across Store reload from state.json
	reloaded, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ev, ok := reloaded.Get("evt-retry-1")
	if !ok || ev.ForwardStatus != "pending_retry" || ev.RetryCount != 1 || ev.NextRetryAt == "" {
		t.Fatalf("unexpected reloaded retry state: %+v", ev)
	}

	// Backoff prevents immediate retry
	if n := RetryPendingOnce(store, client, time.Now().UTC()); n != 0 {
		t.Fatalf("expected 0 due before backoff elapses, got %d", n)
	}

	// Recover OSCRAT and advance clock -> RetryPendingOnce succeeds and persists
	mode.Store(1)
	if n := RetryPendingOnce(store, client, time.Now().UTC().Add(time.Minute)); n != 1 {
		t.Fatalf("expected 1 retried event, got %d", n)
	}
	reloaded2, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ev, _ = reloaded2.Get("evt-retry-1")
	if ev.ForwardStatus != "oscrat_created" || ev.NextRetryAt != "" {
		t.Fatalf("expected oscrat_created after retry, got %+v", ev)
	}

	// 2. Non-transient error (oscrat_product_not_found) is not queued for retry
	mode.Store(2)
	body2, _ := json.Marshal(normEvent(map[string]any{"event_id": "evt-notfound", "nonce": "nonce-notfound-00001"}))
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body2))
	req2.Header.Set("X-Signature-256", sign(body2, testSecret))
	resp2, _ := http.DefaultClient.Do(req2)
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	resp2.Body.Close()
	if out2["forward_status"] != "oscrat_product_not_found" {
		t.Fatalf("expected oscrat_product_not_found, got %v", out2["forward_status"])
	}
	evNF, _ := store.Get("evt-notfound")
	if evNF.RetryCount != 0 || evNF.NextRetryAt != "" {
		t.Fatalf("expected non-transient event to have no retry state, got %+v", evNF)
	}
	if n := RetryPendingOnce(store, client, time.Now().UTC().Add(time.Hour)); n != 0 {
		t.Fatalf("expected non-transient error not to retry, got %d", n)
	}

	// 3. Exhaustion after 20 transient attempts marks retry_exhausted
	exStore, _ := NewStore(t.TempDir())
	exEv := &StoredEvent{EventID: "evt-ex", Nonce: "nonce-exhaust-000001", CVE: "CVE-2026-0009", PURL: "pkg:generic/a@1", Product: "a", Version: "1", DetectedAt: "2026-02-01T00:00:00Z"}
	_, _, _, _, _ = exStore.Record(exEv, time.Now().UTC())
	now := time.Now().UTC()
	for i := 1; i <= retryMaxAttempts; i++ {
		got := exStore.RecordForwardResult("evt-ex", "unreachable", now)
		if i < retryMaxAttempts && got != "pending_retry" {
			t.Fatalf("attempt %d: expected pending_retry, got %s", i, got)
		}
		if i == retryMaxAttempts && got != "retry_exhausted" {
			t.Fatalf("attempt %d: expected retry_exhausted, got %s", i, got)
		}
	}

	// 4. Background loop stops cleanly on context cancellation
	ctx, cancel := context.WithCancel(context.Background())
	done := startBackgroundLoop(ctx, cfg, exStore, client, 5*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("background loop did not stop on context cancellation")
	}
}

func TestIngestTokensFileAndPerProductScoping(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "webhook_secret")
	if err := os.WriteFile(secretPath, []byte("secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokensPath := filepath.Join(dir, "ingest_tokens")
	if err := os.WriteFile(tokensPath, []byte("# per-product tokens\n\ncam-a = tok-a\ncam-b=tok-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TRIAGE_WEBHOOK_SECRET_FILE", secretPath)
	t.Setenv("INGEST_TOKENS_FILE", tokensPath)
	t.Setenv("ALERT_WEBHOOK_URL", "https://alerts.example.internal/hook")

	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv failed: %v", err)
	}
	if cfg.IngestTokens["cam-a"] != "tok-a" || cfg.IngestTokens["cam-b"] != "tok-b" {
		t.Fatalf("unexpected IngestTokens: %v", cfg.IngestTokens)
	}
	if cfg.AlertWebhookURL != "https://alerts.example.internal/hook" {
		t.Fatalf("unexpected AlertWebhookURL: %s", cfg.AlertWebhookURL)
	}

	// Malformed INGEST_TOKENS_FILE fails loudly
	badPath := filepath.Join(dir, "bad_tokens")
	_ = os.WriteFile(badPath, []byte("not-a-kv-line\n"), 0o600)
	t.Setenv("INGEST_TOKENS_FILE", badPath)
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("expected error for malformed INGEST_TOKENS_FILE")
	}

	// Invalid ALERT_WEBHOOK_URL fails loudly
	t.Setenv("INGEST_TOKENS_FILE", "")
	t.Setenv("ALERT_WEBHOOK_URL", "ftp://bad-scheme")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("expected error for invalid ALERT_WEBHOOK_URL")
	}

	// Test runtime scoping in /v1/release
	srv := newTestServer(t, Config{
		WebhookSecret: testSecret,
		IngestToken:   "tok-global",
		IngestTokens: map[string]string{
			"cam-a": "tok-a",
			"cam-b": "tok-b",
		},
	})
	defer srv.Close()

	send := func(product, token string) int {
		body, ctype := buildReleaseMultipart(product, "1.0.0", "a.cdx.json", []byte(`{}`), "", nil)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(body))
		req.Header.Set("Content-Type", ctype)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := send("cam-a", "tok-a"); got != 201 {
		t.Fatalf("cam-a with own token: expected 201, got %d", got)
	}
	if got := send("cam-a", "tok-b"); got != 401 {
		t.Fatalf("cam-a with cam-b token: expected 401, got %d", got)
	}
	if got := send("cam-a", "tok-global"); got != 401 {
		t.Fatalf("cam-a with global token while scoped token exists: expected 401, got %d", got)
	}
	if got := send("cam-unscoped", "tok-global"); got != 201 {
		t.Fatalf("unscoped product with global token: expected 201, got %d", got)
	}
	if got := send("cam-unscoped", "tok-a"); got != 401 {
		t.Fatalf("unscoped product with cam-a token: expected 401, got %d", got)
	}

	// Unconfigured ingest returns 503
	unconfSrv := newTestServer(t, Config{WebhookSecret: testSecret})
	defer unconfSrv.Close()
	body, ctype := buildReleaseMultipart("cam-a", "1.0.0", "a.cdx.json", []byte(`{}`), "", nil)
	req503, _ := http.NewRequest(http.MethodPost, unconfSrv.URL+"/v1/release", bytes.NewReader(body))
	req503.Header.Set("Content-Type", ctype)
	resp503, _ := http.DefaultClient.Do(req503)
	resp503.Body.Close()
	if resp503.StatusCode != 503 {
		t.Fatalf("expected 503 when no ingest tokens configured, got %d", resp503.StatusCode)
	}
}

func TestAlertWebhookDetectedAndDeadlines(t *testing.T) {
	var (
		mu       sync.Mutex
		received []map[string]any
		failMode atomic.Bool
	)
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			w.WriteHeader(500)
			return
		}
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		received = append(received, payload)
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer alertSrv.Close()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		WebhookSecret:   testSecret,
		AlertWebhookURL: alertSrv.URL,
	}
	srv := httptest.NewServer(NewHandler(cfg, store))
	defer srv.Close()

	detectedAt := "2026-03-01T00:00:00Z"
	baseTime, _ := time.Parse(time.RFC3339, detectedAt)

	body, _ := json.Marshal(normEvent(map[string]any{
		"event_id":    "evt-alert-1",
		"nonce":       "nonce-alert-00000001",
		"kev":         true,
		"detected_at": detectedAt,
	}))
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	req.Header.Set("X-Signature-256", sign(body, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	resp.Body.Close()

	mu.Lock()
	if len(received) != 1 {
		t.Fatalf("expected 1 detected alert, got %d", len(received))
	}
	if received[0]["stage"] != "detected" || received[0]["auto_submit"] != false || received[0]["event_id"] != "evt-alert-1" {
		t.Fatalf("unexpected detected alert payload: %v", received[0])
	}
	mu.Unlock()

	// Replay and duplicate sendAlertIfNeeded do not duplicate
	reqDup, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body))
	reqDup.Header.Set("X-Signature-256", sign(body, testSecret))
	respDup, _ := http.DefaultClient.Do(reqDup)
	respDup.Body.Close()
	ev, _ := store.Get("evt-alert-1")
	if sendAlertIfNeeded(cfg, store, ev, "detected") {
		t.Fatal("expected duplicate detected alert to be suppressed")
	}

	// Before any deadline threshold -> 0 alerts
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(2*time.Hour)); sent != 0 {
		t.Fatalf("expected 0 alerts at +2h, got %d", sent)
	}
	// <=6h left on 24h -> early_warning_due once
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(19*time.Hour)); sent != 1 {
		t.Fatalf("expected 1 alert at +19h, got %d", sent)
	}
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(20*time.Hour)); sent != 0 {
		t.Fatalf("expected 0 duplicate early_warning_due alerts at +20h, got %d", sent)
	}
	// <=12h left on 72h -> notification_due once
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(61*time.Hour)); sent != 1 {
		t.Fatalf("expected 1 alert at +61h, got %d", sent)
	}
	// <=24h left on 14d -> final_report_due once
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(13*24*time.Hour+12*time.Hour)); sent != 1 {
		t.Fatalf("expected 1 alert at +13d12h, got %d", sent)
	}
	if sent := CheckDeadlineAlertsOnce(cfg, store, baseTime.Add(15*24*time.Hour)); sent != 0 {
		t.Fatalf("expected 0 duplicate alerts at +15d, got %d", sent)
	}

	mu.Lock()
	if len(received) != 4 {
		t.Fatalf("expected 4 total stage alerts, got %d", len(received))
	}
	wantStages := []string{"detected", "early_warning_due", "notification_due", "final_report_due"}
	for i, want := range wantStages {
		if received[i]["stage"] != want || received[i]["auto_submit"] != false {
			t.Fatalf("alert %d: got stage=%v auto_submit=%v, want %s/false", i, received[i]["stage"], received[i]["auto_submit"], want)
		}
	}
	mu.Unlock()

	// Alert webhook failure is non-fatal and does not block webhook ack
	failMode.Store(true)
	body2, _ := json.Marshal(normEvent(map[string]any{
		"event_id":    "evt-alert-fail",
		"nonce":       "nonce-alert-fail-001",
		"kev":         true,
		"detected_at": detectedAt,
	}))
	reqFail, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(body2))
	reqFail.Header.Set("X-Signature-256", sign(body2, testSecret))
	respFail, err := http.DefaultClient.Do(reqFail)
	if err != nil || respFail.StatusCode != 201 {
		t.Fatalf("expected 201 even when alert webhook returns 500, got %v %v", respFail, err)
	}
	respFail.Body.Close()
}

func TestDTrackV5GroupNewVulnerabilityAndWebhookSignature(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	// DT v5 GROUP_NEW_VULNERABILITY with subject.project, cvssv3, isKev, RFC3339 ms timestamp, and X-Webhook-Signature.
	payload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"level":     "INFORMATIONAL",
			"scope":     "PORTFOLIO",
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-03-15T14:22:33.456Z",
			"subject": map[string]any{
				"project":   map[string]any{"name": "gateway-v5", "version": "3.2.1"},
				"component": map[string]any{"name": "openssl", "version": "3.0.14", "purl": "pkg:deb/debian/openssl@3.0.14"},
				"vulnerability": map[string]any{
					"vulnId": "CVE-2026-50001",
					"cvssv3": 9.1,
					"isKev":  true,
				},
			},
		},
	})

	// Reject bad X-Webhook-Signature
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	badReq.Header.Set("X-Webhook-Signature", sign(payload, []byte("wrong-secret")))
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad X-Webhook-Signature, got %d", badResp.StatusCode)
	}

	// Accept valid X-Webhook-Signature
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	req.Header.Set("X-Webhook-Signature", sign(payload, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for DT v5 webhook, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	sum := sha256.Sum256(payload)
	wantDigest := hex.EncodeToString(sum[:])
	wantEventID := "dt-" + wantDigest[:24]
	if out["event_id"] != wantEventID || out["accepted_count"] != float64(1) || out["draft_created"] != true {
		t.Fatalf("unexpected response: %#v", out)
	}
	ev, ok := store.Get(wantEventID)
	if !ok {
		t.Fatalf("expected stored event %s", wantEventID)
	}
	if ev.Nonce != wantDigest ||
		ev.CVE != "CVE-2026-50001" ||
		ev.Product != "gateway-v5" ||
		ev.Version != "3.2.1" ||
		ev.CVSS == nil || *ev.CVSS != 9.1 ||
		!ev.KEV ||
		ev.DetectedAt != "2026-03-15T14:22:33Z" {
		t.Fatalf("unexpected stored v5 event: %+v", ev)
	}

	// Also accept epoch-millisecond numeric timestamp in DT v5 payload.
	epochMs := time.Date(2026, 4, 1, 9, 30, 0, 789_000_000, time.UTC).UnixMilli()
	epochPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": epochMs,
			"subject": map[string]any{
				"project":       map[string]any{"name": "gateway-v5", "version": "3.2.2"},
				"component":     map[string]any{"name": "openssl", "version": "3.0.14", "purl": "pkg:deb/debian/openssl@3.0.14"},
				"vulnerability": map[string]any{"vulnId": "CVE-2026-50002", "cvssv3": 7.8},
			},
		},
	})
	reqEpoch, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(epochPayload))
	reqEpoch.Header.Set("X-Webhook-Signature", sign(epochPayload, testSecret))
	respEpoch, err := http.DefaultClient.Do(reqEpoch)
	if err != nil || respEpoch.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for epoch-ms payload, got %v %v", respEpoch, err)
	}
	var outEpoch map[string]any
	_ = json.NewDecoder(respEpoch.Body).Decode(&outEpoch)
	respEpoch.Body.Close()
	evEpoch, ok := store.Get(outEpoch["event_id"].(string))
	if !ok || evEpoch.DetectedAt != "2026-04-01T09:30:00Z" || evEpoch.CVSS == nil || *evEpoch.CVSS != 7.8 {
		t.Fatalf("unexpected epoch-ms event: ok=%v ev=%+v", ok, evEpoch)
	}
}

func TestDTrackV5GroupNewVulnerableDependencyMultiCVE(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	payload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABLE_DEPENDENCY",
			"timestamp": "2026-03-20T08:15:00.250Z",
			"subject": map[string]any{
				"project":   map[string]any{"name": "sensor-node", "version": "2.0.0"},
				"component": map[string]any{"name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"},
				"vulnerabilities": []any{
					map[string]any{"vulnId": "CVE-2026-50010", "cvssv3": 8.8, "isKev": true},
					map[string]any{"vulnId": "CVE-2026-50011", "cvssv3": 5.3, "isKev": false},
				},
			},
		},
	})

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	req.Header.Set("X-Webhook-Signature", sign(payload, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for GROUP_NEW_VULNERABLE_DEPENDENCY, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	if out["accepted_count"] != float64(2) || out["duplicate_count"] != float64(0) {
		t.Fatalf("expected 2 accepted / 0 duplicate, got %#v", out)
	}
	evs, ok := out["events"].([]any)
	if !ok || len(evs) != 2 {
		t.Fatalf("expected 2 events in response, got %#v", out["events"])
	}

	rawSum := sha256.Sum256(payload)
	digest := hex.EncodeToString(rawSum[:])
	wantByCVE := map[string]struct {
		cvss float64
		kev  bool
	}{
		"CVE-2026-50010": {cvss: 8.8, kev: true},
		"CVE-2026-50011": {cvss: 5.3, kev: false},
	}
	seenIDs := map[string]bool{}
	seenCVEs := map[string]bool{}
	for _, rawItem := range evs {
		item := rawItem.(map[string]any)
		id := item["event_id"].(string)
		if seenIDs[id] {
			t.Fatalf("colliding event_id %s across multi-CVE payload", id)
		}
		seenIDs[id] = true
		ev, found := store.Get(id)
		if !found {
			t.Fatalf("stored event %s not found", id)
		}
		want, known := wantByCVE[ev.CVE]
		if !known {
			t.Fatalf("unexpected CVE %s", ev.CVE)
		}
		seenCVEs[ev.CVE] = true
		perSum := sha256.Sum256([]byte(digest + "\x00" + ev.CVE + "\x00sensor-node\x002.0.0"))
		wantPerDigest := hex.EncodeToString(perSum[:])
		if ev.EventID != "dt-"+wantPerDigest[:24] || ev.Nonce != wantPerDigest {
			t.Fatalf("non-deterministic id/nonce for %s: got id=%s nonce=%s", ev.CVE, ev.EventID, ev.Nonce)
		}
		if ev.Product != "sensor-node" || ev.Version != "2.0.0" || ev.CVSS == nil || *ev.CVSS != want.cvss || ev.KEV != want.kev {
			t.Fatalf("unexpected event fields for %s: %+v", ev.CVE, ev)
		}
	}
	if len(seenCVEs) != 2 {
		t.Fatalf("expected both CVEs stored, got %v", seenCVEs)
	}

	// Replay returns 409
	reqDup, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payload))
	reqDup.Header.Set("X-Webhook-Signature", sign(payload, testSecret))
	respDup, _ := http.DefaultClient.Do(reqDup)
	respDup.Body.Close()
	if respDup.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on replay, got %d", respDup.StatusCode)
	}

	// Internal / unknown vulnId format (e.g. INT-001) is strictly rejected with 400
	badPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABLE_DEPENDENCY",
			"timestamp": "2026-03-20T08:16:00Z",
			"subject": map[string]any{
				"project":         map[string]any{"name": "sensor-node", "version": "2.0.0"},
				"component":       map[string]any{"name": "zlib", "version": "1.2.11", "purl": "pkg:generic/zlib@1.2.11"},
				"vulnerabilities": []any{map[string]any{"vulnId": "INT-001", "cvssv3": 6.5}},
			},
		},
	})
	reqBad, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(badPayload))
	reqBad.Header.Set("X-Webhook-Signature", sign(badPayload, testSecret))
	respBad, _ := http.DefaultClient.Do(reqBad)
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for INT-001 vulnId, got %d", respBad.StatusCode)
	}
}

func TestDTrackV5ProjectDeduplicationWithAffectedProjects(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewHandler(Config{WebhookSecret: testSecret}, store))
	defer srv.Close()

	// 1. subject.project matches subject.affectedProjects[0] -> deduplicated to 1 event with single-event EventID/Nonce.
	payloadSingle, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-03-25T10:00:00.100Z",
			"subject": map[string]any{
				"project":          map[string]any{"name": "cam-edge", "version": "4.0.0"},
				"affectedProjects": []any{map[string]any{"name": "cam-edge", "version": "4.0.0"}},
				"component":        map[string]any{"name": "curl", "version": "8.5.0", "purl": "pkg:deb/debian/curl@8.5.0"},
				"vulnerability":    map[string]any{"vulnId": "CVE-2026-50020", "cvssv3": 7.5},
			},
		},
	})
	req1, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payloadSingle))
	req1.Header.Set("X-Webhook-Signature", sign(payloadSingle, testSecret))
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %v %v", resp1, err)
	}
	var out1 map[string]any
	_ = json.NewDecoder(resp1.Body).Decode(&out1)
	resp1.Body.Close()

	sum1 := sha256.Sum256(payloadSingle)
	digest1 := hex.EncodeToString(sum1[:])
	if out1["accepted_count"] != float64(1) || out1["event_id"] != "dt-"+digest1[:24] {
		t.Fatalf("expected deduplicated single event with dt-%s, got %#v", digest1[:24], out1)
	}
	ev1, ok := store.Get("dt-" + digest1[:24])
	if !ok || ev1.Nonce != digest1 || ev1.Product != "cam-edge" || ev1.Version != "4.0.0" {
		t.Fatalf("unexpected deduplicated single event: ok=%v ev=%+v", ok, ev1)
	}

	// 2. subject.project matches affectedProjects[0], plus an extra distinct project -> emits 2 unique events.
	payloadTwo, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-03-25T10:05:00.200Z",
			"subject": map[string]any{
				"project": map[string]any{"name": "cam-edge", "version": "4.0.0"},
				"affectedProjects": []any{
					map[string]any{"name": "cam-edge", "version": "4.0.0"},
					map[string]any{"name": "cam-pro", "version": "4.1.0"},
				},
				"component":     map[string]any{"name": "curl", "version": "8.5.0", "purl": "pkg:deb/debian/curl@8.5.0"},
				"vulnerability": map[string]any{"vulnId": "CVE-2026-50021", "cvssv3": 8.2},
			},
		},
	})
	req2, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook/dtrack", bytes.NewReader(payloadTwo))
	req2.Header.Set("X-Webhook-Signature", sign(payloadTwo, testSecret))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %v %v", resp2, err)
	}
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	resp2.Body.Close()

	if out2["accepted_count"] != float64(2) {
		t.Fatalf("expected 2 deduplicated events, got %#v", out2)
	}
	evs2, _ := out2["events"].([]any)
	prods := map[string]int{}
	for _, rawItem := range evs2 {
		item := rawItem.(map[string]any)
		prods[item["product"].(string)]++
	}
	if prods["cam-edge"] != 1 || prods["cam-pro"] != 1 || len(prods) != 2 {
		t.Fatalf("expected cam-edge=1 and cam-pro=1, got %v", prods)
	}
}

func TestOscratSecureCookiesOverHTTPAndAcronymMatch(t *testing.T) {
	var sawCSRFOnLogin bool
	var sawSessionOnAPI bool
	var sawDeletedCookie bool

	mockOscrat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			http.SetCookie(w, &http.Cookie{
				Name:     "__Host-next-auth.csrf-token",
				Value:    "csrf-cookie-123",
				Path:     "/",
				Secure:   true,
				HttpOnly: true,
			})
			http.SetCookie(w, &http.Cookie{
				Name:   "ephemeral",
				Value:  "drop-me",
				Path:   "/",
				Secure: true,
			})
			writeJSON(w, 200, map[string]string{"csrfToken": "csrf-tok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			ck, err := r.Cookie("__Host-next-auth.csrf-token")
			if err != nil || ck.Value != "csrf-cookie-123" {
				writeJSON(w, 403, map[string]string{"error": "missing_csrf_cookie"})
				return
			}
			sawCSRFOnLogin = true
			http.SetCookie(w, &http.Cookie{
				Name:     "__Secure-next-auth.session-token",
				Value:    "sess-cookie-456",
				Path:     "/",
				Secure:   true,
				HttpOnly: true,
			})
			http.SetCookie(w, &http.Cookie{
				Name:   "ephemeral",
				Value:  "",
				Path:   "/",
				MaxAge: -1,
			})
			writeJSON(w, 200, map[string]string{"url": "/"})
		default:
			sess, err := r.Cookie("__Secure-next-auth.session-token")
			if err != nil || sess.Value != "sess-cookie-456" {
				writeJSON(w, 401, map[string]string{"error": "unauthorized"})
				return
			}
			if _, err := r.Cookie("ephemeral"); err == nil {
				sawDeletedCookie = true
			}
			sawSessionOnAPI = true
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
				writeJSON(w, 200, map[string]any{"data": []any{
					map[string]string{
						"id":      "prod_opaque_cuid_99",
						"name":    "Smart Doorbell Display Name",
						"acronym": "CAM-E2E",
					},
				}})
			case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/prod_opaque_cuid_99/versions":
				writeJSON(w, 200, map[string]any{"data": []any{
					map[string]string{"id": "ver_1", "version": "1.0.0"},
				}})
			case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/prod_opaque_cuid_99/versions/ver_1/vulnerabilities":
				writeJSON(w, 201, map[string]any{"data": map[string]string{"id": "vuln_1"}})
			default:
				writeJSON(w, 404, map[string]string{"error": "not_found"})
			}
		}
	}))
	defer mockOscrat.Close()

	if !strings.HasPrefix(mockOscrat.URL, "http://") {
		t.Fatalf("expected plain HTTP httptest server, got %s", mockOscrat.URL)
	}

	client := NewOscratClient(Config{
		OscratAPIURL:       mockOscrat.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	ev := &StoredEvent{
		EventID:    "e-secure-cookie",
		CVE:        "CVE-2026-42424",
		PURL:       "pkg:deb/debian/openssl@3.0.13",
		Product:    "cam-e2e",
		Version:    "1.0.0",
		DetectedAt: "2026-04-01T00:00:00Z",
	}

	if got := client.Forward(ev); got != "oscrat_created" {
		t.Fatalf("expected oscrat_created, got %s", got)
	}
	if !sawCSRFOnLogin {
		t.Fatal("expected __Host-next-auth.csrf-token Secure cookie on credentials POST over plain HTTP")
	}
	if !sawSessionOnAPI {
		t.Fatal("expected __Secure-next-auth.session-token Secure cookie on API requests over plain HTTP")
	}
	if sawDeletedCookie {
		t.Fatal("expected cookie expired with MaxAge < 0 not to be sent on subsequent requests")
	}
}

func TestReleaseRejectsDotSlugs(t *testing.T) {
	cfg := Config{
		StateDir:      t.TempDir(),
		WebhookSecret: []byte("test-secret"),
		IngestToken:   "tok-123",
	}
	store, err := NewStore(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(cfg, store)

	for _, tc := range []struct {
		product string
		version string
	}{
		{".", "1.0.0"},
		{"..", "1.0.0"},
		{"demo-gw", "."},
		{"demo-gw", ".."},
	} {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("product", tc.product)
		_ = mw.WriteField("version", tc.version)
		fw, _ := mw.CreateFormFile("sbom", "bom.cdx.json")
		_, _ = fw.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5"}`))
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/v1/release", &body)
		req.Header.Set("Authorization", "Bearer tok-123")
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("product=%q version=%q: expected 400, got %d (%s)", tc.product, tc.version, rr.Code, rr.Body.String())
		}
	}
}
