package triage

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReleaseConvertsSPDXFolderToCycloneDX(t *testing.T) {
	var uploadedBOM []byte
	dtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/project":
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/bom":
			mr, err := r.MultipartReader()
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for {
				p, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if p.FormName() == "bom" {
					uploadedBOM, _ = io.ReadAll(p)
				}
				_ = p.Close()
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"token":"abc"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(dtSrv.Close)

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(Config{
		WebhookSecret: []byte("wh-secret"),
		IngestToken:   "ing-tok",
		DTrackURL:     dtSrv.URL,
		DTrackAPIKey:  "dt-key",
	}, store)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("product", "esp32-smart-plug")
	_ = mw.WriteField("version", "1.2.4")

	p1, _ := mw.CreateFormFile("sbom", "zephyr.spdx")
	_, _ = p1.Write([]byte("SPDXVersion: SPDX-2.2\nPackageName: zephyr-sources\nPackageVersion: 4.5.99\nPackageLicenseConcluded: Apache-2.0\n"))

	p2, _ := mw.CreateFormFile("sbom", "modules-deps.spdx")
	_, _ = p2.Write([]byte("SPDXVersion: SPDX-2.2\nPackageName: mbedtls\nPackageVersion: 3.6.2\nPackageLicenseConcluded: (Apache-2.0 OR GPL-2.0-or-later)\n"))

	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/v1/release", &buf)
	req.Header.Set("Authorization", "Bearer ing-tok")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	if len(uploadedBOM) == 0 {
		t.Fatal("expected converted CycloneDX BOM to be uploaded to Dependency-Track")
	}
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name     string       `json:"name"`
			Version  string       `json:"version"`
			Type     string       `json:"type"`
			Licenses []cdxLicense `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(uploadedBOM, &bom); err != nil {
		t.Fatalf("decode converted BOM: %v", err)
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected BOM header: %+v", bom)
	}
	if len(bom.Components) != 2 {
		t.Fatalf("expected 2 merged components, got %d: %s", len(bom.Components), string(uploadedBOM))
	}
	if bom.Components[0].Name != "zephyr" || bom.Components[0].Type != "operating-system" {
		t.Fatalf("unexpected component 0: %+v", bom.Components[0])
	}
	if bom.Components[1].Name != "mbedtls" || len(bom.Components[1].Licenses) != 1 || !strings.Contains(bom.Components[1].Licenses[0].Expression, "Apache-2.0 OR") {
		t.Fatalf("expected SPDX expression license on compound license, got %+v", bom.Components[1])
	}
}
