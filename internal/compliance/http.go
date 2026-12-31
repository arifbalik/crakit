package compliance

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

//go:embed ui/index.html ui/app.css ui/app.js
var uiFS embed.FS

// HTTPConfig configures the embedded compliance web UI and REST API handlers.
type HTTPConfig struct {
	Store       *Store
	RequireAuth func(r *http.Request) bool // Returns true when request is authorized.
	Signer      DossierSigner              // Optional OpenBao or local key signer for dossier.zip.
	DTrackUIURL string                     // Optional deep-link URL to Dependency-Track UI.
	HawkbitUI   string                     // Optional deep-link URL to hawkBit UI.
}

const maxUploadBytes = 25 << 20 // 25 MiB cap for uploaded evidence files.

// RegisterRoutes attaches the embedded compliance UI (/compliance/) and API (/api/v1/compliance/*) to mux.
func RegisterRoutes(mux *http.ServeMux, cfg HTTPConfig) {
	if cfg.Store == nil {
		return
	}

	authorized := func(r *http.Request) bool {
		if cfg.RequireAuth == nil {
			return true
		}
		return cfg.RequireAuth(r)
	}

	serveUI := func(w http.ResponseWriter, r *http.Request, name, contentType string) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		raw, err := uiFS.ReadFile("ui/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(raw)
		}
	}

	mux.HandleFunc("/compliance", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/compliance/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/compliance/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/compliance/":
			serveUI(w, r, "index.html", "text/html; charset=utf-8")
		case "/compliance/app.css":
			serveUI(w, r, "app.css", "text/css; charset=utf-8")
		case "/compliance/app.js":
			serveUI(w, r, "app.js", "application/javascript; charset=utf-8")
		default:
			http.NotFound(w, r)
		}
	})

	mux.HandleFunc("/api/v1/compliance/", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			writeJSONResp(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		sub := strings.TrimPrefix(r.URL.Path, "/api/v1/compliance/")
		sub = strings.Trim(sub, "/")

		switch {
		case sub == "state" && r.Method == http.MethodGet:
			handleState(w, cfg)
		case sub == "catalogs" && r.Method == http.MethodGet:
			cats, err := Catalogs()
			if err != nil {
				writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSONResp(w, http.StatusOK, map[string]any{"catalogs": cats})
		case sub == "org" && r.Method == http.MethodPut:
			var org OrgProfile
			if err := decodeStrictJSON(r.Body, &org, 64<<10); err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if err := cfg.Store.UpdateOrg(org); err != nil {
				writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSONResp(w, http.StatusOK, map[string]any{"status": "saved", "org": cfg.Store.Snapshot().Org})
		case sub == "reports/org.pdf" && r.Method == http.MethodGet:
			orgCat, err := GetCatalog("org_manufacturer")
			if err != nil {
				writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			snap := cfg.Store.Snapshot()
			pdf := RenderAssessmentPDF("CRA Organization Compliance Assessment", snap.Org.Name, "Organization ("+snap.Org.Role+")", []*Catalog{orgCat}, snap.OrgAssessments)
			writeBinaryResp(w, "application/pdf", "cra-org-compliance-assessment.pdf", pdf)
		case strings.HasPrefix(sub, "assessments/org/") && r.Method == http.MethodPut:
			reqID := strings.TrimPrefix(sub, "assessments/org/")
			var body RequirementResponse
			if err := decodeStrictJSON(r.Body, &body, 64<<10); err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			body.RequirementID = reqID
			if err := cfg.Store.UpsertOrgAssessment(body); err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSONResp(w, http.StatusOK, map[string]string{"status": "saved"})
		case sub == "products" && r.Method == http.MethodPost:
			var req struct {
				Slug        string `json:"slug"`
				Name        string `json:"name"`
				Acronym     string `json:"acronym"`
				Description string `json:"description"`
				Type        string `json:"type"`
				Category    string `json:"category"`
			}
			if err := decodeStrictJSON(r.Body, &req, 64<<10); err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			prod, err := cfg.Store.UpsertProduct(req.Slug, req.Name, req.Acronym, req.Description, req.Type, req.Category)
			if err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSONResp(w, http.StatusCreated, prod)
		case strings.HasPrefix(sub, "products/"):
			handleProductRoutes(w, r, cfg, strings.TrimPrefix(sub, "products/"))
		case strings.HasPrefix(sub, "incidents/"):
			handleIncidentRoutes(w, r, cfg, strings.TrimPrefix(sub, "incidents/"))
		default:
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		}
	})
}

func handleState(w http.ResponseWriter, cfg HTTPConfig) {
	snap := cfg.Store.Snapshot()
	orgCat, _ := GetCatalog("org_manufacturer")
	verCat, _ := GetCatalog("version_manufacturer")
	tdCat, _ := GetCatalog("annex_vii_tech_doc")

	var orgSummary AssessmentSummary
	if orgCat != nil {
		orgSummary = SummarizeAssessments([]*Catalog{orgCat}, snap.OrgAssessments)
	}
	verSummaries := map[string]AssessmentSummary{}
	if verCat != nil && tdCat != nil {
		for slug, p := range snap.Products {
			for ver, v := range p.Versions {
				verSummaries[slug+"/"+ver] = SummarizeAssessments([]*Catalog{verCat, tdCat}, v.Assessments)
			}
		}
	}
	writeJSONResp(w, http.StatusOK, map[string]any{
		"org":               snap.Org,
		"org_assessments":   snap.OrgAssessments,
		"org_summary":       orgSummary,
		"products":          snap.Products,
		"version_summaries": verSummaries,
		"incidents":         cfg.Store.ListIncidents(),
		"last_backup":       snap.LastBackup,
		"links": map[string]string{
			"dtrack":  cfg.DTrackUIURL,
			"hawkbit": cfg.HawkbitUI,
		},
	})
}

func handleProductRoutes(w http.ResponseWriter, r *http.Request, cfg HTTPConfig, rest string) {
	// Expected: <product>/versions/<version>/<action...>
	parts := strings.Split(rest, "/")
	if len(parts) < 4 || parts[1] != "versions" {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	product, version := parts[0], parts[2]
	action := strings.Join(parts[3:], "/")
	finalMode := strings.EqualFold(r.URL.Query().Get("final"), "true") || r.URL.Query().Get("final") == "1"

	switch {
	case strings.HasPrefix(action, "assessments/") && r.Method == http.MethodPut:
		reqID := strings.TrimPrefix(action, "assessments/")
		var body RequirementResponse
		if err := decodeStrictJSON(r.Body, &body, 64<<10); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		body.RequirementID = reqID
		if err := cfg.Store.UpsertVersionAssessment(product, version, body); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, map[string]string{"status": "saved"})

	case action == "doc" && r.Method == http.MethodPut:
		var doc DoCRecord
		if err := decodeStrictJSON(r.Body, &doc, 64<<10); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		saved, err := cfg.Store.UpsertDoC(product, version, doc)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_, prod, _, _ := cfg.Store.GetVersion(product, version)
		cat := "DEFAULT"
		if prod != nil {
			cat = prod.Category
		}
		writeJSONResp(w, http.StatusOK, map[string]any{
			"doc":               saved,
			"full_issues":       ValidateFullDoC(*saved, cat),
			"simplified_issues": ValidateSimplifiedDoC(*saved),
			"simplified_text":   SimplifiedDoCText(*saved),
		})

	case action == "doc/full.pdf" && r.Method == http.MethodGet:
		org, prod, ver, err := cfg.Store.GetVersion(product, version)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		doc := buildEffectiveDoC(org, prod, ver)
		pdf, issues, err := RenderFullDoCPDF(doc, prod.Category, finalMode)
		if err != nil {
			var ve *ValidationError
			if errors.As(err, &ve) {
				writeJSONResp(w, http.StatusUnprocessableEntity, ve)
				return
			}
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("X-CRA-Validation-Issues", fmt.Sprintf("%d", len(issues)))
		writeBinaryResp(w, "application/pdf", fmt.Sprintf("EU-DoC-%s-%s.pdf", product, version), pdf)

	case action == "doc/simplified.pdf" && r.Method == http.MethodGet:
		org, prod, ver, err := cfg.Store.GetVersion(product, version)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		doc := buildEffectiveDoC(org, prod, ver)
		pdf, issues, err := RenderSimplifiedDoCPDF(doc, finalMode)
		if err != nil {
			var ve *ValidationError
			if errors.As(err, &ve) {
				writeJSONResp(w, http.StatusUnprocessableEntity, ve)
				return
			}
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("X-CRA-Validation-Issues", fmt.Sprintf("%d", len(issues)))
		writeBinaryResp(w, "application/pdf", fmt.Sprintf("Simplified-DoC-%s-%s.pdf", product, version), pdf)

	case action == "assessment.pdf" && r.Method == http.MethodGet:
		org, prod, ver, err := cfg.Store.GetVersion(product, version)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		verCat, err := GetCatalog("version_manufacturer")
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		tdCat, err := GetCatalog("annex_vii_tech_doc")
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		pdf := RenderAssessmentPDF("CRA Product & Annex VII Compliance Assessment", org.Name, prod.Name+" "+ver.Version, []*Catalog{verCat, tdCat}, ver.Assessments)
		writeBinaryResp(w, "application/pdf", fmt.Sprintf("CRA-Assessment-%s-%s.pdf", product, version), pdf)

	case action == "vex.json" && r.Method == http.MethodGet:
		org, prod, ver, err := cfg.Store.GetVersion(product, version)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		raw, err := BuildOpenVEX(org, prod, ver)
		if err != nil {
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeBinaryResp(w, "application/json", fmt.Sprintf("%s-%s.openvex.json", product, version), raw)

	case action == "dossier.zip" && r.Method == http.MethodGet:
		zipBytes, _, err := BuildDossier(cfg.Store, product, version, DossierOptions{
			Final:  finalMode,
			Signer: cfg.Signer,
		})
		if err != nil {
			var ve *ValidationError
			if errors.As(err, &ve) {
				writeJSONResp(w, http.StatusUnprocessableEntity, ve)
				return
			}
			if strings.Contains(err.Error(), "not found") {
				writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSONResp(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeBinaryResp(w, "application/zip", fmt.Sprintf("cra-annex-vii-dossier-%s-%s.zip", product, version), zipBytes)

	case action == "evidence" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "multipart upload required"})
			return
		}
		var saved []map[string]any
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			fn := part.FileName()
			if fn == "" {
				_ = part.Close()
				continue
			}
			data, rerr := io.ReadAll(io.LimitReader(part, maxUploadBytes))
			_ = part.Close()
			if rerr != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": rerr.Error()})
				return
			}
			_, digest, serr := cfg.Store.SaveVersionFile(product, version, "evidence", fn, data)
			if serr != nil {
				writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": serr.Error()})
				return
			}
			saved = append(saved, map[string]any{"name": fn, "sha256": digest, "size_bytes": len(data)})
		}
		if len(saved) == 0 {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": "no evidence file uploaded"})
			return
		}
		writeJSONResp(w, http.StatusCreated, map[string]any{"files": saved})

	default:
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

func handleIncidentRoutes(w http.ResponseWriter, r *http.Request, cfg HTTPConfig, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	incID := parts[0]
	action := ""
	if len(parts) > 1 {
		action = strings.Join(parts[1:], "/")
	}

	switch {
	case action == "" && r.Method == http.MethodPut:
		var upd IncidentRecord
		if err := decodeStrictJSON(r.Body, &upd, 64<<10); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		saved, err := cfg.Store.UpdateIncident(incID, upd)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusOK, saved)

	case action == "submissions" && r.Method == http.MethodPost:
		var sub SRPSubmission
		if err := decodeStrictJSON(r.Body, &sub, 16<<10); err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		saved, err := cfg.Store.RecordSRPSubmission(incID, sub)
		if err != nil {
			writeJSONResp(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSONResp(w, http.StatusCreated, saved)

	case (action == "srp.json" || action == "srp.md" || action == "srp.pdf") && r.Method == http.MethodGet:
		inc, err := cfg.Store.GetIncident(incID)
		if err != nil {
			writeJSONResp(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		snap := cfg.Store.Snapshot()
		draft := BuildSRPDraft(snap.Org, snap.Products[inc.Product], inc)
		switch action {
		case "srp.json":
			writeJSONResp(w, http.StatusOK, draft)
		case "srp.md":
			writeBinaryResp(w, "text/markdown; charset=utf-8", fmt.Sprintf("enisa-srp-%s.md", incID), []byte(RenderSRPMarkdown(draft)))
		case "srp.pdf":
			writeBinaryResp(w, "application/pdf", fmt.Sprintf("enisa-srp-%s.pdf", incID), RenderSRPPDF(draft))
		}

	default:
		writeJSONResp(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	}
}

func decodeStrictJSON(body io.Reader, dst any, maxBytes int64) error {
	raw, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxBytes {
		return errors.New("request body too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSONResp(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeBinaryResp(w http.ResponseWriter, contentType, filename string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(filename, `"`, "")))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
