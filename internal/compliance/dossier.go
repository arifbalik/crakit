package compliance

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
)

// DossierManifest records every bundled Annex VII file and its SHA-256 digest.
type DossierManifest struct {
	Schema              string               `json:"schema"`
	Regulation          string               `json:"regulation"`
	GeneratedAt         string               `json:"generated_at"`
	Product             string               `json:"product"`
	ProductName         string               `json:"product_name"`
	ProductType         string               `json:"product_type"`
	ProductCategory     string               `json:"product_category"`
	Version             string               `json:"version"`
	ReleaseDate         string               `json:"release_date,omitempty"`
	SupportEndDate      string               `json:"support_end_date,omitempty"`
	SupportRationale    string               `json:"support_rationale,omitempty"`
	Final               bool                 `json:"final"`
	DoCValidationIssues []ValidationIssue    `json:"doc_validation_issues,omitempty"`
	SBOMValidations     []SBOMValidationItem `json:"sbom_validations,omitempty"`
	Files               []DossierFileEntry   `json:"files"`
}

// SBOMValidationItem pairs a bundled SBOM filename with its BSI TR-03183-2 report.
type SBOMValidationItem struct {
	Path   string               `json:"path"`
	Report SBOMValidationReport `json:"report"`
}

// DossierFileEntry maps one archive path to its SHA-256 digest and Annex VII clause.
type DossierFileEntry struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	AnnexVII   string `json:"annex_vii_clause"`
}

// DossierSignature wraps an offline-verifiable cryptographic signature over manifest.json.
type DossierSignature struct {
	Schema         string `json:"schema"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id,omitempty"`
	KeyHashSHA256  string `json:"key_hash_sha256,omitempty"`
	ManifestSHA256 string `json:"manifest_sha256"`
	SignatureB64   string `json:"signature_b64"`
	PublicKeyPEM   string `json:"public_key_pem,omitempty"`
	SignedAt       string `json:"signed_at"`
}

// DossierSigner signs the canonical manifest.json bytes (e.g. via OpenBao Transit or a local key).
type DossierSigner func(manifestBytes []byte) (DossierSignature, error)

// DossierOptions configures Annex VII dossier creation.
type DossierOptions struct {
	Final  bool          // Fail closed if Annex V/VI DoC has validation errors.
	Signer DossierSigner // Optional cryptographic signer for manifest.json.
}

// BuildDossier assembles an Annex VII Technical Documentation ZIP covering points (1) to (8).
func BuildDossier(store *Store, product, version string, opts DossierOptions) ([]byte, *DossierManifest, error) {
	org, prod, ver, err := store.GetVersion(product, version)
	if err != nil {
		return nil, nil, err
	}
	snap := store.Snapshot()

	doc := buildEffectiveDoC(org, prod, ver)
	fullDoCPDF, fullIssues, err := RenderFullDoCPDF(doc, prod.Category, opts.Final)
	if err != nil {
		return nil, nil, err
	}
	simpleDoCPDF, simpleIssues, err := RenderSimplifiedDoCPDF(doc, opts.Final)
	if err != nil {
		return nil, nil, err
	}
	allIssues := append(append([]ValidationIssue(nil), fullIssues...), simpleIssues...)

	orgCat, err := GetCatalog("org_manufacturer")
	if err != nil {
		return nil, nil, err
	}
	verCat, err := GetCatalog("version_manufacturer")
	if err != nil {
		return nil, nil, err
	}
	tdCat, err := GetCatalog("annex_vii_tech_doc")
	if err != nil {
		return nil, nil, err
	}

	orgAssessmentPDF := RenderAssessmentPDF("CRA Organization Compliance Assessment", org.Name, "Organization ("+org.Role+")", []*Catalog{orgCat}, snap.OrgAssessments)
	verAssessmentPDF := RenderAssessmentPDF("CRA Product & Annex VII Compliance Assessment", org.Name, prod.Name+" "+ver.Version, []*Catalog{verCat, tdCat}, ver.Assessments)

	openVEX, err := BuildOpenVEX(org, prod, ver)
	if err != nil {
		return nil, nil, err
	}

	type bundleItem struct {
		name   string
		clause string
		data   []byte
	}
	var items []bundleItem
	add := func(name, clause string, data []byte) {
		items = append(items, bundleItem{name: path.Clean(name), clause: clause, data: data})
	}

	// Annex VII(1)-(4): release, support period, build provenance, signing & OTA metadata.
	releaseMeta, _ := json.MarshalIndent(map[string]any{
		"organization": org,
		"product": map[string]any{
			"slug":        prod.Slug,
			"name":        prod.Name,
			"acronym":     prod.Acronym,
			"description": prod.Description,
			"type":        prod.Type,
			"category":    prod.Category,
		},
		"version": map[string]any{
			"version":           ver.Version,
			"status":            ver.Status,
			"vendor":            ver.Vendor,
			"release_date":      ver.ReleaseDate,
			"support_end_date":  ver.SupportEndDate,
			"support_rationale": ver.SupportRationale,
			"repository_url":    ver.RepositoryURL,
			"git_ref":           ver.GitRef,
			"commit_sha":        ver.CommitSHA,
			"ci_workflow":       ver.CIWorkflow,
			"ci_run_url":        ver.CIRunURL,
			"dtrack_status":     ver.DTrackStatus,
			"hawkbit_status":    ver.HawkbitStatus,
			"signing":           ver.Signing,
			"artifacts":         ver.Artifacts,
		},
		"last_backup": snap.LastBackup,
	}, "", "  ")
	add("01-product-and-release/release-evidence.json", "Annex VII(1)-(4)", append(releaseMeta, '\n'))

	// Annex VII(2)-(6): assessments & checklists.
	add("02-assessments/org-compliance-report.pdf", "Annex VII(2),(3),(5),(6)", orgAssessmentPDF)
	add("02-assessments/product-and-annex-vii-report.pdf", "Annex VII(1)-(6)", verAssessmentPDF)
	if rawAssess, err := json.MarshalIndent(map[string]any{
		"org_assessments":     snap.OrgAssessments,
		"version_assessments": ver.Assessments,
	}, "", "  "); err == nil {
		add("02-assessments/assessments.json", "Annex VII(1)-(6)", append(rawAssess, '\n'))
	}

	// Annex VII(7): Full & Simplified EU DoC.
	add("03-declaration-of-conformity/eu-doc-annex-v.pdf", "Annex VII(7) / Annex V", fullDoCPDF)
	add("03-declaration-of-conformity/simplified-doc-annex-vi.pdf", "Annex VII(7) / Annex VI", simpleDoCPDF)
	add("03-declaration-of-conformity/simplified-doc-annex-vi.txt", "Annex VII(7) / Annex VI", []byte(SimplifiedDoCText(doc)+"\n"))
	if docJSON, err := json.MarshalIndent(doc, "", "  "); err == nil {
		add("03-declaration-of-conformity/doc.json", "Annex VII(7)", append(docJSON, '\n'))
	}

	// Annex VII(8): SBOMs + standalone OpenVEX + BSI TR-03183-2 validations.
	var sbomVals []SBOMValidationItem
	for _, fn := range ver.SBOMFiles {
		raw, rerr := store.ReadVersionFile(product, version, "sbom", fn)
		if rerr != nil {
			continue
		}
		zipPath := "04-sbom/" + fn
		add(zipPath, "Annex VII(8)", raw)
		if strings.HasSuffix(strings.ToLower(fn), ".json") {
			sbomVals = append(sbomVals, SBOMValidationItem{
				Path:   zipPath,
				Report: ValidateSBOMJSON(raw),
			})
		}
	}
	add("05-vex/openvex.json", "Annex VII(2)(b),(8) / BSI TR-03183-2", openVEX)
	for _, fn := range ver.VEXFiles {
		if raw, rerr := store.ReadVersionFile(product, version, "vex", fn); rerr == nil {
			add("05-vex/"+fn, "Annex VII(2)(b),(8)", raw)
		}
	}

	// Annex VII(6): test / config scan / evidence files.
	for _, fn := range ver.ConfigScanFiles {
		if raw, rerr := store.ReadVersionFile(product, version, "config_scan", fn); rerr == nil {
			add("06-test-and-evidence/config-scans/"+fn, "Annex VII(6)", raw)
		}
	}
	for _, fn := range ver.EvidenceFiles {
		if raw, rerr := store.ReadVersionFile(product, version, "evidence", fn); rerr == nil {
			add("06-test-and-evidence/files/"+fn, "Annex VII(1)-(6)", raw)
		}
	}

	// Article 14 ENISA SRP drafts for any incidents on this product/version.
	for _, inc := range store.ListIncidents() {
		if inc.Product != product || inc.Version != version {
			continue
		}
		draft := BuildSRPDraft(org, prod, inc)
		if dj, err := json.MarshalIndent(draft, "", "  "); err == nil {
			add("07-article-14-incidents/"+inc.ID+".srp.json", "Article 14", append(dj, '\n'))
		}
		add("07-article-14-incidents/"+inc.ID+".srp.md", "Article 14", []byte(RenderSRPMarkdown(draft)))
		add("07-article-14-incidents/"+inc.ID+".srp.pdf", "Article 14", RenderSRPPDF(draft))
	}

	// Index README.
	add("README.md", "Annex VII index", []byte(renderDossierReadme(org, prod, ver, opts.Final, allIssues)))

	sort.Slice(items, func(i, j int) bool { return items[i].name < items[j].name })

	manifest := &DossierManifest{
		Schema:              "crakit.annex-vii-dossier.v1",
		Regulation:          "Regulation (EU) 2024/2847",
		GeneratedAt:         time.Now().UTC().Format(time.RFC3339),
		Product:             prod.Slug,
		ProductName:         prod.Name,
		ProductType:         prod.Type,
		ProductCategory:     prod.Category,
		Version:             ver.Version,
		ReleaseDate:         ver.ReleaseDate,
		SupportEndDate:      ver.SupportEndDate,
		SupportRationale:    ver.SupportRationale,
		Final:               opts.Final && len(allIssues) == 0,
		DoCValidationIssues: allIssues,
		SBOMValidations:     sbomVals,
		Files:               make([]DossierFileEntry, 0, len(items)),
	}

	for _, it := range items {
		sum := sha256.Sum256(it.data)
		manifest.Files = append(manifest.Files, DossierFileEntry{
			Path:      it.name,
			SHA256:    hex.EncodeToString(sum[:]),
			SizeBytes: int64(len(it.data)),
			AnnexVII:  it.clause,
		})
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	var sigBytes []byte
	if opts.Signer != nil {
		sig, serr := opts.Signer(manifestBytes)
		if serr != nil {
			return nil, nil, fmt.Errorf("sign dossier manifest: %w", serr)
		}
		if sig.Schema == "" {
			sig.Schema = "crakit.dossier-signature.v1"
		}
		if sig.ManifestSHA256 == "" {
			sum := sha256.Sum256(manifestBytes)
			sig.ManifestSHA256 = hex.EncodeToString(sum[:])
		}
		if sig.SignedAt == "" {
			sig.SignedAt = time.Now().UTC().Format(time.RFC3339)
		}
		sigBytes, err = json.MarshalIndent(sig, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		sigBytes = append(sigBytes, '\n')
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeZipFile := func(name string, data []byte) error {
		fh := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}

	for _, it := range items {
		if err := writeZipFile(it.name, it.data); err != nil {
			return nil, nil, err
		}
	}
	if err := writeZipFile("manifest.json", manifestBytes); err != nil {
		return nil, nil, err
	}
	if len(sigBytes) > 0 {
		if err := writeZipFile("manifest.sig.json", sigBytes); err != nil {
			return nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), manifest, nil
}

func buildEffectiveDoC(org OrgProfile, prod *Product, ver *ProductVersion) DoCRecord {
	var doc DoCRecord
	if ver.DoC != nil {
		doc = *ver.DoC
	}
	if doc.ProductName == "" {
		doc.ProductName = prod.Name
	}
	if doc.ProductVersion == "" {
		doc.ProductVersion = ver.Version
	}
	if doc.ManufacturerName == "" {
		doc.ManufacturerName = org.Name
	}
	if doc.ManufacturerAddress == "" {
		doc.ManufacturerAddress = org.PostalAddress
	}
	if doc.AuthorizedRepName == "" {
		doc.AuthorizedRepName = org.AuthorizedRepName
	}
	if doc.AuthorizedRepAddress == "" {
		doc.AuthorizedRepAddress = org.AuthorizedRepAddress
	}
	if doc.SignedForOnBehalfOf == "" {
		doc.SignedForOnBehalfOf = doc.ManufacturerName
	}
	if doc.ObjectDescription == "" {
		doc.ObjectDescription = prod.Description
	}
	if doc.FullDoCURL == "" && org.FullDoCBaseURL != "" {
		doc.FullDoCURL = fmt.Sprintf("%s/%s/%s/eu-doc.pdf", strings.TrimRight(org.FullDoCBaseURL, "/"), prod.Slug, ver.Version)
	}
	return doc
}

func renderDossierReadme(org OrgProfile, prod *Product, ver *ProductVersion, final bool, issues []ValidationIssue) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CRA Annex VII Technical Documentation Dossier: %s %s\n\n", prod.Name, ver.Version)
	fmt.Fprintf(&b, "- Manufacturer: %s (%s)\n", org.Name, org.PostalAddress)
	fmt.Fprintf(&b, "- Product slug: `%s` (type `%s`, category `%s`)\n", prod.Slug, prod.Type, prod.Category)
	fmt.Fprintf(&b, "- Version: `%s` (released `%s`, support end `%s`)\n", ver.Version, ver.ReleaseDate, ver.SupportEndDate)
	if final && len(issues) == 0 {
		b.WriteString("- Status: `FINAL` (all mandatory Annex V and VI fields validated)\n")
	} else {
		fmt.Fprintf(&b, "- Status: `DRAFT` (%d statutory validation gaps remaining)\n", len(issues))
	}
	b.WriteString("\nVerify archive integrity offline with `crakit dossier verify <dossier.zip> [--pubkey pub.pem]`.\n")
	return b.String()
}

// VerifyResult reports offline integrity and signature verification results for a dossier ZIP.
type VerifyResult struct {
	Valid             bool     `json:"valid"`
	Product           string   `json:"product"`
	Version           string   `json:"version"`
	FilesChecked      int      `json:"files_checked"`
	SignaturePresent  bool     `json:"signature_present"`
	SignatureVerified bool     `json:"signature_verified"`
	Algorithm         string   `json:"algorithm,omitempty"`
	Errors            []string `json:"errors,omitempty"`
}

// VerifyDossier verifies every file SHA-256 against manifest.json, rejects unlisted files,
// and verifies manifest.sig.json against pubKeyPEM (if provided or embedded).
func VerifyDossier(zipBytes []byte, pubKeyPEM []byte) VerifyResult {
	res := VerifyResult{}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		res.Errors = append(res.Errors, "invalid zip archive: "+err.Error())
		return res
	}

	entries := make(map[string][]byte, len(zr.File))
	for _, f := range zr.File {
		if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") {
			res.Errors = append(res.Errors, fmt.Sprintf("unsafe path in archive: %q", f.Name))
			continue
		}
		rc, err := f.Open()
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("open %s: %v", f.Name, err))
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		_ = rc.Close()
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("read %s: %v", f.Name, err))
			continue
		}
		entries[f.Name] = raw
	}

	manifestRaw, ok := entries["manifest.json"]
	if !ok {
		res.Errors = append(res.Errors, "missing manifest.json")
		return res
	}
	var manifest DossierManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		res.Errors = append(res.Errors, "invalid manifest.json: "+err.Error())
		return res
	}
	res.Product = manifest.Product
	res.Version = manifest.Version

	listed := map[string]bool{"manifest.json": true, "manifest.sig.json": true}
	for _, fe := range manifest.Files {
		listed[fe.Path] = true
		data, exists := entries[fe.Path]
		if !exists {
			res.Errors = append(res.Errors, fmt.Sprintf("missing file listed in manifest: %s", fe.Path))
			continue
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, fe.SHA256) {
			res.Errors = append(res.Errors, fmt.Sprintf("sha256 mismatch for %s: got %s want %s", fe.Path, got, fe.SHA256))
			continue
		}
		res.FilesChecked++
	}
	for name := range entries {
		if !listed[name] {
			res.Errors = append(res.Errors, fmt.Sprintf("unlisted file in archive: %s", name))
		}
	}

	if sigRaw, hasSig := entries["manifest.sig.json"]; hasSig {
		res.SignaturePresent = true
		var sig DossierSignature
		if err := json.Unmarshal(sigRaw, &sig); err != nil {
			res.Errors = append(res.Errors, "invalid manifest.sig.json: "+err.Error())
		} else {
			res.Algorithm = sig.Algorithm
			keyPEM := pubKeyPEM
			if len(keyPEM) == 0 && strings.TrimSpace(sig.PublicKeyPEM) != "" {
				keyPEM = []byte(sig.PublicKeyPEM)
			}
			if len(keyPEM) == 0 {
				res.Errors = append(res.Errors, "signature present but no public key supplied or embedded")
			} else if err := verifyManifestSignature(manifestRaw, sig, keyPEM); err != nil {
				res.Errors = append(res.Errors, "signature verification failed: "+err.Error())
			} else {
				res.SignatureVerified = true
			}
		}
	} else if len(pubKeyPEM) > 0 {
		res.Errors = append(res.Errors, "public key provided for verification, but archive has no manifest.sig.json")
	}

	res.Valid = len(res.Errors) == 0
	return res
}

func verifyManifestSignature(manifestRaw []byte, sig DossierSignature, pubKeyPEM []byte) error {
	sum := sha256.Sum256(manifestRaw)
	gotHex := hex.EncodeToString(sum[:])
	if sig.ManifestSHA256 != "" && !strings.EqualFold(gotHex, sig.ManifestSHA256) {
		return fmt.Errorf("manifest_sha256 mismatch: got %s want %s", gotHex, sig.ManifestSHA256)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig.SignatureB64))
	if err != nil {
		return fmt.Errorf("invalid base64 signature: %w", err)
	}
	block, _ := pem.Decode(pubKeyPEM)
	if block == nil {
		return errors.New("invalid PEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}

	switch k := pub.(type) {
	case ed25519.PublicKey:
		if ed25519.Verify(k, manifestRaw, sigBytes) {
			return nil
		}
		if ed25519.Verify(k, sum[:], sigBytes) {
			return nil
		}
		return errors.New("ed25519 signature mismatch")
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, sum[:], sigBytes) {
			return nil
		}
		return errors.New("ecdsa signature mismatch")
	case *rsa.PublicKey:
		if err := rsa.VerifyPSS(k, crypto.SHA256, sum[:], sigBytes, nil); err == nil {
			return nil
		}
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sigBytes); err == nil {
			return nil
		}
		return errors.New("rsa signature mismatch")
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}
