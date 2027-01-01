package triage

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/arifbalik/crakit/internal/compliance"
)

func TestTriagePopulatesNativeComplianceEndToEnd(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		IngestToken:   "ing-tok",
	}, store)

	// 1. Ingest a release with a CycloneDX 1.6 SBOM.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("product", "esp32-smart-plug")
	_ = mw.WriteField("version", "1.2.12")
	_ = mw.WriteField("product_name", "ESP32 Smart Plug")
	_ = mw.WriteField("product_type", "SMART_HOME_DEVICE")
	_ = mw.WriteField("product_category", "IMPORTANT_CLASS_I")
	_ = mw.WriteField("support_end_date", "2031-12-31")
	p, _ := mw.CreateFormFile("sbom", "esp32-smart-plug.cdx.json")
	_, _ = p.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-12-31T00:00:00Z","component":{"name":"esp32-smart-plug","version":"1.2.12"}},"components":[{"type":"library","name":"mbedtls","version":"3.6.2","purl":"pkg:generic/mbedtls@3.6.2"}]}`))
	_ = mw.Close()

	relReq := httptest.NewRequest(http.MethodPost, "/v1/release", &body)
	relReq.Header.Set("Authorization", "Bearer ing-tok")
	relReq.Header.Set("Content-Type", mw.FormDataContentType())
	relRec := httptest.NewRecorder()
	h.ServeHTTP(relRec, relReq)
	if relRec.Code != http.StatusCreated {
		t.Fatalf("release ingest = %d, want 201; body=%s", relRec.Code, relRec.Body.String())
	}

	// 2. Send a KEV vulnerability webhook.
	whPayload, _ := json.Marshal(normEvent(map[string]any{
		"event_id":           "evt-native-1",
		"cve":                "CVE-2026-55555",
		"purl":               "pkg:generic/mbedtls@3.6.2",
		"product":            "esp32-smart-plug",
		"version":            "1.2.12",
		"cvss":               9.1,
		"kev":                true,
		"actively_exploited": true,
	}))
	whReq := httptest.NewRequest(http.MethodPost, "/webhook/dtrack", bytes.NewReader(whPayload))
	whReq.Header.Set("X-Triage-Token", "wh-secret")
	whRec := httptest.NewRecorder()
	h.ServeHTTP(whRec, whReq)
	if whRec.Code != http.StatusCreated {
		t.Fatalf("webhook = %d, want 201; body=%s", whRec.Code, whRec.Body.String())
	}

	// 3. Fetch ENISA SRP draft JSON directly from native compliance API (no OSCRAT needed!).
	srpReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/incidents/evt-native-1/srp.json", nil)
	srpReq.Header.Set("X-Triage-Token", "wh-secret")
	srpRec := httptest.NewRecorder()
	h.ServeHTTP(srpRec, srpReq)
	if srpRec.Code != http.StatusOK {
		t.Fatalf("srp.json = %d, want 200; body=%s", srpRec.Code, srpRec.Body.String())
	}
	var draft compliance.SRPDraft
	if err := json.Unmarshal(srpRec.Body.Bytes(), &draft); err != nil {
		t.Fatalf("decode srp draft: %v", err)
	}
	if draft.AutoSubmit || draft.EarlyWarning24h.CVE != "CVE-2026-55555" {
		t.Fatalf("unexpected SRP draft: %+v", draft)
	}

	// 4. Download draft Annex VII dossier ZIP and verify offline!
	dosReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/products/esp32-smart-plug/versions/1.2.12/dossier.zip", nil)
	dosReq.Header.Set("X-Triage-Token", "wh-secret")
	dosRec := httptest.NewRecorder()
	h.ServeHTTP(dosRec, dosReq)
	if dosRec.Code != http.StatusOK {
		t.Fatalf("dossier.zip = %d, want 200; body=%s", dosRec.Code, dosRec.Body.String())
	}
	vr := compliance.VerifyDossier(dosRec.Body.Bytes(), nil)
	if !vr.Valid || vr.FilesChecked < 8 {
		t.Fatalf("dossier verify failed: %+v", vr)
	}

	// 5. Spoofed Remote-User header must be rejected when SSO_ENABLED is not true.
	t.Setenv("SSO_ENABLED", "false")
	spoofReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/state", nil)
	spoofReq.Header.Set("Remote-User", "admin")
	spoofRec := httptest.NewRecorder()
	h.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed Remote-User with SSO_ENABLED=false = %d, want 401", spoofRec.Code)
	}

	// 6. Remote-User succeeds when SSO_ENABLED=true.
	t.Setenv("SSO_ENABLED", "true")
	ssoReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/state", nil)
	ssoReq.Header.Set("Remote-User", "admin")
	ssoRec := httptest.NewRecorder()
	h.ServeHTTP(ssoRec, ssoReq)
	if ssoRec.Code != http.StatusOK {
		t.Fatalf("Remote-User with SSO_ENABLED=true = %d, want 200", ssoRec.Code)
	}
}
