package compliance

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func extractPDFText(t *testing.T, pdfBytes []byte) string {
	t.Helper()
	if !bytes.HasPrefix(pdfBytes, []byte("%PDF-1.4")) {
		t.Fatalf("expected PDF-1.4 header, got %q", string(pdfBytes[:min(16, len(pdfBytes))]))
	}
	if !bytes.Contains(pdfBytes, []byte("%%EOF")) {
		t.Fatal("missing EOF trailer in generated PDF")
	}
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("pdftotext not installed; skipping text extraction assertions")
	}
	tmp := filepath.Join(t.TempDir(), "out.pdf")
	if err := os.WriteFile(tmp, pdfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("pdftotext", tmp, "-")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pdftotext failed: %v; output=%s", err, string(out))
	}
	return string(out)
}

func sampleValidDoC() DoCRecord {
	return DoCRecord{
		ReferenceNumber:          "DOC-ESP32PLUG-1.2.11-2026",
		ProductName:              "ESP32 Smart Plug",
		ModelTypeNumber:          "ESP32-S3-PLUG-V1",
		ProductVersion:           "1.2.11",
		UniqueIdentification:     "SKU-ESP32PLUG-001",
		ManufacturerName:         "Acme Embedded GmbH",
		ManufacturerAddress:      "Musterstraße 42, 10115 Berlin, Germany",
		ObjectDescription:        "Connected smart power plug with MCUboot signed OTA firmware.",
		ProductImageRef:          "photos/esp32-plug-front.jpg",
		HarmonisationLegislation: []string{"Regulation (EU) 2024/2847 (Cyber Resilience Act)", "Directive 2014/53/EU (RED)"},
		StandardsAndSpecs:        []string{"EN 303 645:2020"},
		AdditionalInfo:           "Firmware SHA-256 archived in crakit SeaweedFS.",
		SignedForOnBehalfOf:      "Acme Embedded GmbH",
		PlaceOfIssue:             "Berlin, Germany",
		DateOfIssue:              "2026-12-31",
		SignatoryName:            "Jane Doe",
		SignatoryFunction:        "Managing Director",
		FullDoCURL:               "https://compliance.acme.example/doc/esp32-smart-plug/1.2.11/eu-doc.pdf",
	}
}

func TestEmbeddedCatalogsLoadedAndResolved(t *testing.T) {
	cats, err := Catalogs()
	if err != nil {
		t.Fatalf("Catalogs() error: %v", err)
	}
	if len(cats) != 3 {
		t.Fatalf("got %d catalogs, want 3", len(cats))
	}
	wantCounts := map[string]int{
		"org_manufacturer":     16,
		"version_manufacturer": 18,
		"annex_vii_tech_doc":   41,
	}
	for _, c := range cats {
		if got := c.RequirementCount(); got != wantCounts[c.ID] {
			t.Errorf("catalog %s: got %d requirements, want %d", c.ID, got, wantCounts[c.ID])
		}
		for _, a := range c.Areas {
			if strings.HasPrefix(a.Name, "area-") {
				t.Errorf("catalog %s has unresolved area key %q", c.ID, a.Name)
			}
			for _, r := range a.Requirements {
				if r.ID == "" || r.Requirement == "" || strings.HasPrefix(r.Requirement, "area-") {
					t.Errorf("catalog %s req %q has invalid text %q", c.ID, r.ID, r.Requirement)
				}
			}
		}
	}
}

func TestDoCFailClosedAndGoldenPDFAssertions(t *testing.T) {
	// Incomplete DoC must fail closed when final=true.
	incomplete := DoCRecord{
		ProductName:      "ESP32 Smart Plug",
		ProductVersion:   "1.2.11",
		ManufacturerName: "Acme Embedded GmbH",
		FullDoCURL:       "https://europa.eu/youreurope/business/product-requirements/compliance/signing-declaration-conformity/index_en.htm",
	}
	if _, issues, err := RenderFullDoCPDF(incomplete, "IMPORTANT_CLASS_II", true); err == nil {
		t.Fatal("expected final Annex V render to fail closed on incomplete DoC")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) || len(issues) < 6 {
			t.Fatalf("expected *ValidationError with statutory issues, got %v (%d issues)", err, len(issues))
		}
	}
	if _, _, err := RenderSimplifiedDoCPDF(incomplete, true); err == nil {
		t.Fatal("expected Annex VI to reject europa.eu guidance URL")
	}

	// Draft mode succeeds with explicit DRAFT watermark and missing-fields listing.
	draftPDF, issues, err := RenderFullDoCPDF(incomplete, "DEFAULT", false)
	if err != nil || len(issues) == 0 {
		t.Fatalf("expected draft PDF with issues, got err=%v issues=%d", err, len(issues))
	}
	draftTxt := extractPDFText(t, draftPDF)
	if !strings.Contains(draftTxt, "DRAFT - NOT FOR MARKET PLACEMENT") {
		t.Fatalf("expected DRAFT watermark in draft PDF text:\n%s", draftTxt)
	}

	// Complete DoC passes final mode with zero placeholders and verbatim statutory clauses.
	valid := sampleValidDoC()
	finalPDF, issues, err := RenderFullDoCPDF(valid, "DEFAULT", true)
	if err != nil || len(issues) != 0 {
		t.Fatalf("expected final Annex V PDF to succeed, got err=%v issues=%+v", err, issues)
	}
	fullTxt := extractPDFText(t, finalPDF)
	fullNorm := strings.Join(strings.Fields(fullTxt), " ")
	for _, want := range []string{
		"EU DECLARATION OF CONFORMITY",
		"DOC-ESP32PLUG-1.2.11-2026",
		"This EU declaration of conformity is issued under the sole responsibility of the manufacturer.",
		"The object of the declaration described above is in conformity with the relevant Union harmonisation legislation:",
		"Regulation (EU) 2024/2847 (Cyber Resilience Act)",
		"EN 303 645:2020",
		"Musterstraße 42, 10115 Berlin, Germany",
		"Jane Doe",
		"Managing Director",
	} {
		if !strings.Contains(fullNorm, want) {
			t.Errorf("final Annex V PDF missing %q\n--- PDF TEXT ---\n%s", want, fullTxt)
		}
	}
	for _, forbidden := range []string{"Not provided", "DRAFT - NOT FOR MARKET PLACEMENT", "TODO", "TBD"} {
		if strings.Contains(fullNorm, forbidden) {
			t.Errorf("final Annex V PDF contains forbidden string %q", forbidden)
		}
	}

	// Simplified Annex VI DoC must contain verbatim wording + real manufacturer URL.
	simplePDF, simpleIssues, err := RenderSimplifiedDoCPDF(valid, true)
	if err != nil || len(simpleIssues) != 0 {
		t.Fatalf("expected final Annex VI PDF to succeed, got err=%v issues=%+v", err, simpleIssues)
	}
	simpleTxt := extractPDFText(t, simplePDF)
	simpleNorm := strings.Join(strings.Fields(simpleTxt), " ")
	for _, want := range []string{
		"SIMPLIFIED EU DECLARATION OF CONFORMITY",
		"Hereby, Acme Embedded GmbH declares that the product with digital elements type",
		"is in compliance with Regulation (EU) 2024/2847.",
		"https://compliance.acme.example/doc/esp32-smart-plug/1.2.11/eu-doc.pdf",
	} {
		if !strings.Contains(simpleNorm, want) {
			t.Errorf("final Annex VI PDF missing %q\n--- PDF TEXT ---\n%s", want, simpleTxt)
		}
	}
}

func TestSBOMValidationBSITR03183(t *testing.T) {
	good := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"metadata": {"timestamp": "2026-12-31T00:00:00Z", "component": {"name": "esp32-smart-plug", "version": "1.2.11"}},
		"components": [{"type": "library", "name": "mbedtls", "version": "3.6.2", "purl": "pkg:generic/mbedtls@3.6.2", "licenses": [{"license": {"id": "Apache-2.0"}}], "hashes": [{"alg": "SHA-256", "content": "deadbeef"}]}],
		"dependencies": [{"ref": "pkg:generic/esp32-smart-plug@1.2.11", "dependsOn": ["pkg:generic/mbedtls@3.6.2"]}]
	}`
	rep := ValidateSBOMJSON([]byte(good))
	if !rep.BSICompliant || len(rep.Errors) != 0 {
		t.Fatalf("expected compliant CycloneDX 1.6 SBOM, got %+v", rep)
	}

	// SBOM with embedded vulnerabilities violates BSI TR-03183-2.
	bad := `{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {"timestamp": "2026-12-31T00:00:00Z", "component": {"name": "app", "version": "1.0"}},
		"components": [{"type": "library", "name": "foo", "version": "1.0"}],
		"vulnerabilities": [{"id": "CVE-2026-0001"}]
	}`
	repBad := ValidateSBOMJSON([]byte(bad))
	if repBad.BSICompliant || len(repBad.Errors) == 0 {
		t.Fatalf("expected non-compliant SBOM with embedded vulns error, got %+v", repBad)
	}
}

func TestSignedDossierBuildVerifyAndTamperDetection(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateOrg(OrgProfile{
		Name:              "Acme Embedded GmbH",
		Slug:              "acme",
		Role:              "MANUFACTURER",
		PostalAddress:     "Musterstraße 42, 10115 Berlin, Germany",
		ContactEmail:      "security@acme.example",
		CoordinatingCSIRT: "BSI / CERT-Bund",
		FullDoCBaseURL:    "https://compliance.acme.example/doc",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordRelease(ReleaseInput{
		Product:          "esp32-smart-plug",
		DisplayName:      "ESP32 Smart Plug",
		ProductType:      "SMART_HOME_DEVICE",
		ProductCategory:  "IMPORTANT_CLASS_I",
		Version:          "1.2.11",
		SupportEndDate:   "2031-12-31T00:00:00Z",
		SupportRationale: "5-year security support matching expected product lifetime under CRA Art. 13(8).",
		Artifacts: []ArtifactRecord{
			{Name: "firmware.bin", Role: "firmware", SizeBytes: 1024, SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.SaveVersionFile("esp32-smart-plug", "1.2.11", "sbom", "esp32-smart-plug.cdx.json", []byte(`{
		"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"timestamp":"2026-12-31T00:00:00Z","component":{"name":"esp32-smart-plug","version":"1.2.11"}},
		"components":[{"type":"library","name":"mbedtls","version":"3.6.2","purl":"pkg:generic/mbedtls@3.6.2"}]
	}`)); err != nil {
		t.Fatal(err)
	}
	cvss := 9.8
	if err := store.RecordVulnerability("esp32-smart-plug", "1.2.11", VulnRecord{
		ID:                "CVE-2026-99001",
		PURL:              "pkg:generic/mbedtls@3.6.2",
		CVSS:              &cvss,
		KEV:               true,
		ActivelyExploited: true,
		VEXState:          "not_affected",
		VEXJustification:  "code_not_reachable",
		VEXDetails:        "Affected TLS module disabled in prj.conf.",
	}, "evt-kev-1", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordSRPSubmission("evt-kev-1", SRPSubmission{
		Stage:       "24h",
		SubmittedBy: "Jane Doe",
		ReferenceID: "ENISA-SRP-2026-0042",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertDoC("esp32-smart-plug", "1.2.11", sampleValidDoC()); err != nil {
		t.Fatal(err)
	}

	// Generate Ed25519 signing key pair for offline verification test.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	signer := func(manifestBytes []byte) (DossierSignature, error) {
		sum := sha256.Sum256(manifestBytes)
		sig := ed25519.Sign(priv, manifestBytes)
		return DossierSignature{
			Algorithm:      "ed25519",
			KeyID:          "test-root:v1",
			ManifestSHA256: hex.EncodeToString(sum[:]),
			SignatureB64:   base64.StdEncoding.EncodeToString(sig),
			PublicKeyPEM:   string(pubPEM),
		}, nil
	}

	zipBytes, manifest, err := BuildDossier(store, "esp32-smart-plug", "1.2.11", DossierOptions{
		Final:  true,
		Signer: signer,
	})
	if err != nil {
		t.Fatalf("BuildDossier failed: %v", err)
	}
	if !manifest.Final || len(manifest.Files) < 8 {
		t.Fatalf("unexpected manifest: final=%t files=%d", manifest.Final, len(manifest.Files))
	}

	// Verify cleanly with explicit public key.
	vr := VerifyDossier(zipBytes, pubPEM)
	if !vr.Valid || !vr.SignaturePresent || !vr.SignatureVerified {
		t.Fatalf("expected valid signed dossier, got %+v", vr)
	}

	// Tamper with one file inside the ZIP and ensure offline verifier catches it.
	tampered := tamperZipEntry(t, zipBytes, "README.md", []byte("# tampered\n"))
	tvr := VerifyDossier(tampered, pubPEM)
	if tvr.Valid || len(tvr.Errors) == 0 {
		t.Fatalf("expected tampered dossier to fail verification, got %+v", tvr)
	}
}

func tamperZipEntry(t *testing.T, orig []byte, target string, replacement []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(orig), int64(len(orig)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		w, err := zw.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == target {
			_, _ = w.Write(replacement)
		} else {
			_, _ = w.Write(buf.Bytes())
		}
	}
	_ = zw.Close()
	return out.Bytes()
}

func TestComplianceHTTPRoutesAndAuth(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.RecordRelease(ReleaseInput{Product: "demo-gw", Version: "1.0.0"})

	mux := http.NewServeMux()
	RegisterRoutes(mux, HTTPConfig{
		Store: store,
		RequireAuth: func(r *http.Request) bool {
			return r.Header.Get("X-Triage-Token") == "secret" || r.Header.Get("Remote-User") != ""
		},
	})

	// Embedded UI loads cleanly.
	uiRec := httptest.NewRecorder()
	mux.ServeHTTP(uiRec, httptest.NewRequest(http.MethodGet, "/compliance/", nil))
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "crakit CRA Compliance") {
		t.Fatalf("GET /compliance/ = %d", uiRec.Code)
	}

	// API rejects unauthenticated request.
	unauthRec := httptest.NewRecorder()
	mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/compliance/state", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated state = %d, want 401", unauthRec.Code)
	}

	// API accepts Remote-User (Authelia ForwardAuth) and returns state.
	okReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/state", nil)
	okReq.Header.Set("Remote-User", "admin")
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("authenticated state = %d, want 200", okRec.Code)
	}

	// Fail-closed final DoC returns 422 JSON with statutory issues.
	docReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/products/demo-gw/versions/1.0.0/doc/full.pdf?final=true", nil)
	docReq.Header.Set("X-Triage-Token", "secret")
	docRec := httptest.NewRecorder()
	mux.ServeHTTP(docRec, docReq)
	if docRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("incomplete final DoC = %d, want 422; body=%s", docRec.Code, docRec.Body.String())
	}
	var ve ValidationError
	if err := json.Unmarshal(docRec.Body.Bytes(), &ve); err != nil || len(ve.Issues) == 0 {
		t.Fatalf("expected structured validation error JSON, got %s", docRec.Body.String())
	}
}
