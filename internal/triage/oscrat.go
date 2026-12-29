package triage

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxOscratAttachmentBytes = 10 << 20 // OSCRAT enforces a 10 MiB attachment limit.

var (
	oscratCVERe          = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$`)
	oscratTitleStripRe   = regexp.MustCompile(`[^a-zA-Z0-9\s\-_.,()']`)
	oscratDescStripRe    = regexp.MustCompile(`[^a-zA-Z0-9\s\-_.,()':;@#&+/\\!?\n\r]`)
	oscratAcronymStripRe = regexp.MustCompile(`[^A-Za-z0-9\-_]`)
	oscratSpaceRe        = regexp.MustCompile(`\s+`)
)

// ProductMeta holds optional product metadata supplied by CI ingest or CLI onboarding.
type ProductMeta struct {
	DisplayName string
	Acronym     string
	Description string
	Type        string
	Category    string
}

// ReleaseEvidence carries release artifacts and downstream sync results for OSCRAT population.
type ReleaseEvidence struct {
	Product           string
	ProductMeta       ProductMeta
	Version           string
	Vendor            string
	HawkbitType       string
	ReleaseDate       string
	RepositoryURL     string
	CommitSHA         string
	SigningKey        string
	SigningKeyType    string
	SigningKeyVersion int
	SigningKeyHash    string
	SigningAlgorithm  string
	PublicKeyPEM      string
	Files             []uploadedFile
	SBOMFiles         []uploadedFile
	DTrackStatus      string
	HawkbitStatus     string
	SeaweedResults    map[string]string
	S3Bucket          string
}

// BackupSyncPayload represents sanitized backup verification metadata sent to OSCRAT.
type BackupSyncPayload struct {
	Timestamp        string   `json:"timestamp"`
	Status           string   `json:"status"`
	RepositoryScheme string   `json:"repository_scheme"`
	CheckVerified    bool     `json:"check_verified"`
	Databases        []string `json:"databases,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// SyncSummary summarizes an on-demand or periodic OSCRAT synchronization pass.
type SyncSummary struct {
	DTrackProjects     int    `json:"dtrack_projects"`
	DTrackFindings     int    `json:"dtrack_findings"`
	DTrackSynced       int    `json:"dtrack_synced"`
	DTrackStatus       string `json:"dtrack_status"`
	HawkbitProducts    int    `json:"hawkbit_products"`
	HawkbitDistSets    int    `json:"hawkbit_distribution_sets"`
	HawkbitRollouts    int    `json:"hawkbit_rollouts"`
	HawkbitStatus      string `json:"hawkbit_status"`
	BootstrapAttempted bool   `json:"bootstrap_attempted"`
}

type OscratClient struct {
	cfg       Config
	mu        sync.Mutex
	client    *http.Client
	cookies   map[string]string
	loggedIn  bool
	userID    string
	teamReady bool
}

func NewOscratClient(cfg Config) *OscratClient {
	return NewOscratClientWithHTTP(cfg, nil)
}

func NewOscratClientWithHTTP(cfg Config, httpClient *http.Client) *OscratClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &OscratClient{
		cfg:     cfg,
		client:  httpClient,
		cookies: map[string]string{},
	}
}

func (c *OscratClient) appConfigured() bool {
	return c.cfg.OscratAPIURL != "" &&
		c.cfg.OscratTeamSlug != "" &&
		c.cfg.OscratAuthEmail != "" &&
		c.cfg.OscratAuthPassword != ""
}

func oscratSanitizeTitle(raw string, maxLen int) string {
	s := oscratTitleStripRe.ReplaceAllString(raw, " ")
	s = strings.TrimSpace(oscratSpaceRe.ReplaceAllString(s, " "))
	if maxLen > 0 && len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func oscratSanitizeVersion(raw string) string {
	// OSCRAT versionNameSchema rejects '+' (common in semver build metadata) and caps length at 20.
	s := strings.ReplaceAll(strings.TrimSpace(raw), "+", "-")
	s = oscratTitleStripRe.ReplaceAllString(s, "-")
	s = strings.TrimSpace(oscratSpaceRe.ReplaceAllString(s, "-"))
	if len(s) > 20 {
		s = strings.TrimRight(s[:20], "-._ ")
	}
	if s == "" {
		return "0.0.0"
	}
	return s
}

func oscratSanitizeDescription(raw string, maxLen int) string {
	s := oscratDescStripRe.ReplaceAllString(raw, " ")
	s = strings.TrimSpace(s)
	if maxLen > 0 && len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func OscratDefaultAcronym(slug string) string {
	acr := strings.ToUpper(oscratAcronymStripRe.ReplaceAllString(strings.TrimSpace(slug), ""))
	if len(acr) > 10 {
		acr = acr[:10]
	}
	if len(acr) < 2 {
		return "PRD"
	}
	return acr
}

func isOscratCVEFormat(id string) bool {
	return oscratCVERe.MatchString(strings.TrimSpace(id))
}

func extractPURLVendor(purl string) string {
	s := strings.TrimSpace(purl)
	if !strings.HasPrefix(s, "pkg:") {
		return ""
	}
	s = strings.TrimPrefix(s, "pkg:")
	if idx := strings.IndexAny(s, "?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, "/")
	if len(parts) >= 3 && parts[1] != "" {
		return oscratSanitizeTitle(parts[1], 60)
	}
	if len(parts) >= 2 && parts[1] != "" {
		return oscratSanitizeTitle(parts[1], 60)
	}
	return ""
}

func mapOscratSeverity(ev *StoredEvent) string {
	if ev.KEV || ev.ActivelyExploited {
		return "CRITICAL"
	}
	if ev.CVSS != nil {
		switch {
		case *ev.CVSS >= 9.0:
			return "CRITICAL"
		case *ev.CVSS >= 7.0:
			return "HIGH"
		case *ev.CVSS >= 4.0:
			return "MEDIUM"
		default:
			return "LOW"
		}
	}
	return "MEDIUM"
}

func mapVEXToOscratStatus(vexState string, suppressed bool) string {
	if suppressed {
		return "POST_RELEASE"
	}
	switch strings.ToLower(strings.TrimSpace(vexState)) {
	case "resolved_with_pedigree", "not_affected", "false_positive":
		return "POST_RELEASE"
	case "resolved", "fixed":
		return "RELEASE"
	case "exploitable", "affected":
		return "REMEDIATION_DEVELOPMENT"
	case "in_triage", "under_investigation":
		return "VERIFICATION"
	default:
		return "RECEIPT"
	}
}

func (c *OscratClient) sameOscratOrigin(u *url.URL) bool {
	if u == nil || c.cfg.OscratAPIURL == "" {
		return false
	}
	base, err := url.Parse(c.cfg.OscratAPIURL)
	if err != nil {
		return false
	}
	return u.Scheme == base.Scheme && u.Host == base.Host
}

func (c *OscratClient) applyCookiesLocked(req *http.Request) {
	if len(c.cookies) == 0 || !c.sameOscratOrigin(req.URL) {
		return
	}
	names := make([]string, 0, len(c.cookies))
	for name := range c.cookies {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, name+"="+c.cookies[name])
	}
	req.Header.Set("Cookie", strings.Join(parts, "; "))
}

func (c *OscratClient) storeCookiesLocked(resp *http.Response) {
	if resp == nil {
		return
	}
	if resp.Request != nil && !c.sameOscratOrigin(resp.Request.URL) {
		return
	}
	if c.cookies == nil {
		c.cookies = map[string]string{}
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "" {
			continue
		}
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.cookies, ck.Name)
			continue
		}
		c.cookies[ck.Name] = ck.Value
	}
}

func (c *OscratClient) jsonReqLocked(base, method, path string, payload any) (int, map[string]any, error) {
	var r io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.applyCookiesLocked(req)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	c.storeCookiesLocked(resp)
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}

func (c *OscratClient) uploadAttachmentLocked(base, path, filename, contentType, description, incidentID, vulnID string, data []byte) (int, map[string]any, error) {
	if len(data) == 0 || int64(len(data)) > maxOscratAttachmentBytes {
		return 0, nil, errors.New("attachment empty or exceeds 10 MiB limit")
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if description != "" {
		_ = mw.WriteField("description", oscratSanitizeDescription(description, 200))
	}
	if incidentID != "" {
		_ = mw.WriteField("incidentId", incidentID)
	}
	if vulnID != "" {
		_ = mw.WriteField("vulnerabilityId", vulnID)
	}
	h := make(textproto.MIMEHeader)
	safeName := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, strings.ReplaceAll(safeName, `"`, "")))
	if contentType == "" {
		contentType = mimeTypeForFilename(safeName)
	}
	h.Set("Content-Type", contentType)
	part, err := mw.CreatePart(h)
	if err != nil {
		return 0, nil, err
	}
	if _, err := part.Write(data); err != nil {
		return 0, nil, err
	}
	if err := mw.Close(); err != nil {
		return 0, nil, err
	}

	req, err := http.NewRequest(http.MethodPost, base+path, &body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	c.applyCookiesLocked(req)
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	c.storeCookiesLocked(resp)
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, nil
}

func mimeTypeForFilename(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml"
	case ".yml", ".yaml":
		return "text/yaml"
	case ".pdf":
		return "application/pdf"
	case ".txt", ".spdx", ".md", ".pem":
		return "text/plain"
	case ".gz", ".tgz":
		return "application/gzip"
	case ".zip":
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}

func (c *OscratClient) loginLocked(base string) string {
	c.cookies = map[string]string{}
	c.loggedIn = false
	c.userID = ""

	code, csrf, err := c.jsonReqLocked(base, http.MethodGet, "/api/auth/csrf", nil)
	if err != nil {
		return "unreachable"
	}
	csrfTok, _ := csrf["csrfToken"].(string)
	if code != 200 || csrfTok == "" {
		return fmt.Sprintf("oscrat_csrf_%d", code)
	}

	form := url.Values{
		"csrfToken": {csrfTok},
		"email":     {c.cfg.OscratAuthEmail},
		"password":  {c.cfg.OscratAuthPassword},
		"json":      {"true"},
	}
	lreq, err := http.NewRequest(http.MethodPost, base+"/api/auth/callback/credentials", strings.NewReader(form.Encode()))
	if err != nil {
		return "unreachable"
	}
	lreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lreq.Header.Set("Accept", "application/json")
	c.applyCookiesLocked(lreq)
	lresp, err := c.client.Do(lreq)
	if err != nil {
		return "unreachable"
	}
	c.storeCookiesLocked(lresp)
	rawBody, _ := io.ReadAll(io.LimitReader(lresp.Body, 1<<20))
	lresp.Body.Close()
	if lresp.StatusCode >= 400 {
		return fmt.Sprintf("oscrat_auth_%d", lresp.StatusCode)
	}
	bodyStr := string(rawBody)
	if strings.Contains(bodyStr, "error=") {
		return "oscrat_auth_401"
	}
	c.loggedIn = true
	return ""
}

func (c *OscratClient) loginWithAutoJoinLocked(base string) string {
	errStatus := c.loginLocked(base)
	if errStatus == "" {
		return ""
	}
	if errStatus != "oscrat_auth_401" && errStatus != "oscrat_auth_400" && errStatus != "oscrat_auth_403" {
		return errStatus
	}
	// Attempt initial admin user signup on a freshly migrated OSCRAT instance.
	joinCode, _, joinErr := c.jsonReqLocked(base, http.MethodPost, "/api/auth/join", map[string]any{
		"firstName": "CRA",
		"lastName":  "Admin",
		"email":     c.cfg.OscratAuthEmail,
		"password":  c.cfg.OscratAuthPassword,
	})
	if joinErr != nil {
		return "unreachable"
	}
	if joinCode >= 500 {
		return fmt.Sprintf("oscrat_join_%d", joinCode)
	}
	if joinCode != http.StatusCreated && joinCode != http.StatusOK && joinCode != http.StatusBadRequest && joinCode != http.StatusConflict {
		return errStatus
	}
	return c.loginLocked(base)
}

func (c *OscratClient) authedJSONLocked(base, method, path string, payload any) (int, map[string]any, string) {
	reusedSession := c.loggedIn
	if !reusedSession {
		if errStatus := c.loginWithAutoJoinLocked(base); errStatus != "" {
			return 0, nil, errStatus
		}
	}
	code, out, err := c.jsonReqLocked(base, method, path, payload)
	if err != nil {
		return 0, nil, "unreachable"
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		if !reusedSession {
			c.loggedIn = false
			return code, out, ""
		}
		if errStatus := c.loginWithAutoJoinLocked(base); errStatus != "" {
			return 0, nil, errStatus
		}
		code, out, err = c.jsonReqLocked(base, method, path, payload)
		if err != nil {
			return 0, nil, "unreachable"
		}
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			c.loggedIn = false
		}
	}
	return code, out, ""
}

func (c *OscratClient) ensureSessionUserLocked(base string) {
	if c.userID != "" {
		return
	}
	code, out, errStatus := c.authedJSONLocked(base, http.MethodGet, "/api/auth/session", nil)
	if errStatus != "" || code != http.StatusOK || out == nil {
		return
	}
	if u, ok := out["user"].(map[string]any); ok {
		c.userID = asString(u["id"])
	}
}

func (c *OscratClient) ensureTeamLocked(base string) string {
	if c.teamReady {
		return ""
	}
	code, teamsResp, errStatus := c.authedJSONLocked(base, http.MethodGet, "/api/teams", nil)
	if errStatus != "" {
		return errStatus
	}
	if code == http.StatusNotFound {
		// Minimal mock servers in unit tests may only implement /api/teams/<slug>/products.
		c.teamReady = true
		return ""
	}
	if code >= 500 {
		return fmt.Sprintf("oscrat_team_%d", code)
	}
	if code != http.StatusOK {
		return fmt.Sprintf("oscrat_team_%d", code)
	}
	if arr, ok := teamsResp["data"].([]any); ok {
		for _, item := range arr {
			t, _ := item.(map[string]any)
			if strings.EqualFold(asString(t["slug"]), c.cfg.OscratTeamSlug) {
				c.teamReady = true
				return ""
			}
		}
	}

	orgAddr := strings.TrimSpace(c.cfg.OscratOrgAddress)
	if orgAddr == "" {
		orgAddr = "Managed by crakit"
	}
	createCode, _, createErr := c.authedJSONLocked(base, http.MethodPost, "/api/teams", map[string]any{
		"name":          c.cfg.OscratTeamSlug,
		"type":          "LIMITED_LIABILITY_COMPANY",
		"size":          "SMALL_ENTERPRISE",
		"orgRole":       "MANUFACTURER",
		"postalAddress": oscratSanitizeDescription(orgAddr, 200),
		"contactEmail":  c.cfg.OscratAuthEmail,
	})
	if createErr != "" {
		return createErr
	}
	if createCode == http.StatusOK || createCode == http.StatusCreated || createCode == http.StatusBadRequest || createCode == http.StatusConflict {
		c.teamReady = true
		return ""
	}
	return fmt.Sprintf("oscrat_team_%d", createCode)
}

// Bootstrap ensures the initial OSCRAT admin account and default organization/team exist.
func (c *OscratClient) Bootstrap() error {
	if !c.appConfigured() {
		return errors.New("OSCRAT API URL, team slug, auth email, and auth password are required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	base := strings.TrimRight(c.cfg.OscratAPIURL, "/")
	if errStatus := c.loginWithAutoJoinLocked(base); errStatus != "" {
		return fmt.Errorf("OSCRAT auth failed: %s", errStatus)
	}
	c.ensureSessionUserLocked(base)
	if errStatus := c.ensureTeamLocked(base); errStatus != "" {
		return fmt.Errorf("OSCRAT team bootstrap failed: %s", errStatus)
	}
	return nil
}

// EnsureProduct creates or finds an OSCRAT product under the configured team.
func (c *OscratClient) EnsureProduct(productSlug string, meta ProductMeta) (string, bool, error) {
	if !c.appConfigured() {
		return "", false, errors.New("OSCRAT not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	base := strings.TrimRight(c.cfg.OscratAPIURL, "/")
	if errStatus := c.ensureTeamLocked(base); errStatus != "" {
		return "", false, fmt.Errorf("OSCRAT team bootstrap failed: %s", errStatus)
	}
	id, created, errStatus := c.ensureProductLocked(base, url.PathEscape(c.cfg.OscratTeamSlug), productSlug, meta)
	if errStatus != "" {
		return "", false, fmt.Errorf("OSCRAT product ensure failed: %s", errStatus)
	}
	return id, created, nil
}

func (c *OscratClient) findProductLocked(base, slug, productSlug string, meta ProductMeta) (string, string) {
	code, prodResp, errStatus := c.authedJSONLocked(base, http.MethodGet, "/api/teams/"+slug+"/products", nil)
	if errStatus != "" {
		return "", errStatus
	}
	if code != http.StatusOK {
		return "", fmt.Sprintf("oscrat_products_%d", code)
	}
	targetKeys := []string{normKey(productSlug)}
	if meta.DisplayName != "" {
		targetKeys = append(targetKeys, normKey(meta.DisplayName))
	}
	if meta.Acronym != "" {
		targetKeys = append(targetKeys, normKey(meta.Acronym))
	}
	if arr, ok := prodResp["data"].([]any); ok {
		for _, item := range arr {
			p, _ := item.(map[string]any)
			pid := asString(p["id"])
			pname := asString(p["name"])
			pacronym := asString(p["acronym"])
			pidStripped := strings.TrimPrefix(pid, "prod_")
			for _, tk := range targetKeys {
				if tk != "" && (tk == normKey(pname) || tk == normKey(pacronym) || tk == normKey(pid) || tk == normKey(pidStripped)) {
					return pid, ""
				}
			}
		}
	}
	return "", ""
}

func (c *OscratClient) ensureProductLocked(base, slug, productSlug string, meta ProductMeta) (string, bool, string) {
	pid, errStatus := c.findProductLocked(base, slug, productSlug, meta)
	if errStatus != "" {
		return "", false, errStatus
	}
	if pid != "" {
		return pid, false, ""
	}

	displayName := oscratSanitizeTitle(meta.DisplayName, 60)
	if displayName == "" {
		displayName = oscratSanitizeTitle(productSlug, 60)
	}
	if displayName == "" {
		displayName = "CRA Product"
	}
	acronym := strings.TrimSpace(meta.Acronym)
	if acronym == "" {
		acronym = OscratDefaultAcronym(productSlug)
	}
	desc := oscratSanitizeDescription(meta.Description, 500)
	if desc == "" {
		desc = oscratSanitizeDescription("CRA product "+productSlug+" managed by crakit", 500)
	}
	prodType := strings.TrimSpace(meta.Type)
	if prodType == "" {
		prodType = "CONNECTED_DEVICE"
	}
	category := strings.TrimSpace(meta.Category)
	if category == "" {
		category = "DEFAULT"
	}

	code, created, errStatus := c.authedJSONLocked(base, http.MethodPost, "/api/teams/"+slug+"/products", map[string]any{
		"name":            displayName,
		"acronym":         acronym,
		"description":     desc,
		"type":            prodType,
		"productCategory": category,
	})
	if errStatus != "" {
		return "", false, errStatus
	}
	if (code == http.StatusOK || code == http.StatusCreated) && created != nil {
		if d, ok := created["data"].(map[string]any); ok {
			if id := asString(d["id"]); id != "" {
				return id, true, ""
			}
		}
	}
	if code == http.StatusConflict || code == http.StatusBadRequest {
		if existingID, ferr := c.findProductLocked(base, slug, productSlug, meta); ferr == "" && existingID != "" {
			return existingID, false, ""
		}
	}
	if code == http.StatusNotFound {
		return "", false, "oscrat_product_not_found"
	}
	return "", false, fmt.Sprintf("oscrat_product_create_%d", code)
}

func (c *OscratClient) ensureVersionLocked(base, slug, productID, rawVersion, releaseDate string) (string, string) {
	pEsc := url.PathEscape(productID)
	sanVer := oscratSanitizeVersion(rawVersion)

	code, verResp, errStatus := c.authedJSONLocked(base, http.MethodGet, "/api/teams/"+slug+"/products/"+pEsc+"/versions", nil)
	if errStatus != "" {
		return "", errStatus
	}
	if code != http.StatusOK {
		return "", fmt.Sprintf("oscrat_versions_%d", code)
	}
	if arr, ok := verResp["data"].([]any); ok {
		for _, item := range arr {
			v, _ := item.(map[string]any)
			vv := asString(v["version"])
			if vv == rawVersion || vv == sanVer {
				return asString(v["id"]), ""
			}
		}
	}

	payload := map[string]any{
		"version": sanVer,
		"status":  "ACTIVE",
	}
	if releaseDate != "" {
		payload["releaseDate"] = releaseDate
	}
	code, created, errStatus := c.authedJSONLocked(base, http.MethodPost, "/api/teams/"+slug+"/products/"+pEsc+"/versions", payload)
	if errStatus != "" {
		return "", errStatus
	}
	if (code == http.StatusOK || code == http.StatusCreated) && created != nil {
		if d, ok := created["data"].(map[string]any); ok {
			if id := asString(d["id"]); id != "" {
				return id, ""
			}
		}
	}
	return "", fmt.Sprintf("oscrat_version_create_%d", code)
}

func (c *OscratClient) existingVersionAttachmentsLocked(base, slug, productID, versionID string) map[string]bool {
	names := map[string]bool{}
	path := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments",
		slug, url.PathEscape(productID), url.PathEscape(versionID))
	code, resp, errStatus := c.authedJSONLocked(base, http.MethodGet, path, nil)
	if errStatus != "" || code != http.StatusOK || resp == nil {
		return names
	}
	if arr, ok := resp["data"].([]any); ok {
		for _, item := range arr {
			m, _ := item.(map[string]any)
			if n := asString(m["name"]); n != "" {
				names[n] = true
			}
		}
	}
	return names
}

func (c *OscratClient) upsertDocumentationLocked(base, slug, title, content, productID, versionID string) string {
	cleanTitle := oscratSanitizeTitle(title, 100)
	if cleanTitle == "" {
		return "invalid_doc_title"
	}
	q := url.Values{}
	if productID != "" {
		q.Set("productId", productID)
	}
	if versionID != "" {
		q.Set("versionId", versionID)
	}
	listPath := "/api/teams/" + slug + "/documentation"
	if enc := q.Encode(); enc != "" {
		listPath += "?" + enc
	}
	code, listResp, errStatus := c.authedJSONLocked(base, http.MethodGet, listPath, nil)
	if errStatus != "" {
		return errStatus
	}
	var existingID string
	if code == http.StatusOK && listResp != nil {
		if arr, ok := listResp["data"].([]any); ok {
			for _, item := range arr {
				d, _ := item.(map[string]any)
				if strings.EqualFold(asString(d["title"]), cleanTitle) &&
					asString(d["productId"]) == productID &&
					asString(d["versionId"]) == versionID {
					existingID = asString(d["id"])
					break
				}
			}
		}
	}

	if existingID != "" {
		uCode, _, uErr := c.authedJSONLocked(base, http.MethodPut, "/api/teams/"+slug+"/documentation/"+url.PathEscape(existingID), map[string]any{
			"title":   cleanTitle,
			"content": content,
			"status":  "PUBLISHED",
		})
		if uErr != "" {
			return uErr
		}
		if uCode == http.StatusOK || uCode == http.StatusCreated {
			return "updated"
		}
		return fmt.Sprintf("doc_update_%d", uCode)
	}

	body := map[string]any{
		"title":      cleanTitle,
		"content":    content,
		"visibility": "PRIVATE",
		"status":     "PUBLISHED",
	}
	if productID != "" {
		body["productId"] = productID
	}
	if versionID != "" {
		body["versionId"] = versionID
	}
	cCode, _, cErr := c.authedJSONLocked(base, http.MethodPost, "/api/teams/"+slug+"/documentation", body)
	if cErr != "" {
		return cErr
	}
	if cCode == http.StatusOK || cCode == http.StatusCreated {
		return "created"
	}
	return fmt.Sprintf("doc_create_%d", cCode)
}

func ForwardToOscrat(cfg Config, ev *StoredEvent) string {
	return NewOscratClient(cfg).Forward(ev)
}

func (c *OscratClient) Forward(ev *StoredEvent) string {
	if c.appConfigured() {
		return c.forwardApp(ev)
	}
	body, _ := json.Marshal(ev)
	req, err := http.NewRequest(http.MethodPost, c.cfg.OscratAPIURL, bytes.NewReader(body))
	if err != nil {
		return "unreachable"
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.OscratAPIToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.OscratAPIToken)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "unreachable"
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return fmt.Sprintf("http_%d", resp.StatusCode)
}

func buildVulnDescription(ev *StoredEvent) string {
	src := ev.Source
	if src == "" {
		src = "dependency-track"
	}
	parts := []string{
		fmt.Sprintf("Detected by %s in %s %s (%s).", src, ev.Product, ev.Version, ev.PURL),
	}
	if ev.CVSS != nil {
		parts = append(parts, fmt.Sprintf("CVSS: %.1f.", *ev.CVSS))
	}
	if ev.KEV || ev.ActivelyExploited {
		parts = append(parts, "KEV or actively exploited (Art. 14 deadlines tracked, human submission required).")
	}
	if ev.ExistingVEXStatus != "" {
		vexLine := "VEX: " + ev.ExistingVEXStatus
		if ev.VEXJustification != "" {
			vexLine += " (" + ev.VEXJustification + ")"
		}
		if ev.VEXDetails != "" {
			vexLine += " - " + ev.VEXDetails
		}
		parts = append(parts, vexLine+".")
	}
	if ev.EventID != "" {
		parts = append(parts, "Event: "+ev.EventID+".")
	}
	return oscratSanitizeDescription(strings.Join(parts, " "), 500)
}

func (c *OscratClient) forwardApp(ev *StoredEvent) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	base := strings.TrimRight(c.cfg.OscratAPIURL, "/")
	slug := url.PathEscape(c.cfg.OscratTeamSlug)

	if errStatus := c.ensureTeamLocked(base); errStatus != "" {
		return errStatus
	}

	productID, _, errStatus := c.ensureProductLocked(base, slug, ev.Product, ProductMeta{})
	if errStatus != "" {
		return errStatus
	}

	versionID, errStatus := c.ensureVersionLocked(base, slug, productID, ev.Version, "")
	if errStatus != "" {
		return errStatus
	}

	pEsc := url.PathEscape(productID)
	vEsc := url.PathEscape(versionID)
	disc := ev.DetectedAt
	if len(disc) >= 10 {
		disc = disc[:10]
	}

	vulnName := oscratSanitizeTitle(ev.CVE, 100)
	vulnStatus := mapVEXToOscratStatus(ev.ExistingVEXStatus, ev.Suppressed)
	vulnSeverity := mapOscratSeverity(ev)
	vulnDesc := buildVulnDescription(ev)

	payload := map[string]any{
		"name":                 vulnName,
		"description":          vulnDesc,
		"severity":             vulnSeverity,
		"status":               vulnStatus,
		"dateOfDiscovery":      disc,
		"affectedMemberStates": []string{},
	}
	if isOscratCVEFormat(ev.CVE) {
		payload["cve"] = ev.CVE
	}
	if ev.AdvisoryID != "" {
		payload["advisoryId"] = ev.AdvisoryID
	} else if !isOscratCVEFormat(ev.CVE) {
		payload["advisoryId"] = ev.CVE
	}
	if vendor := extractPURLVendor(ev.PURL); vendor != "" {
		payload["affectedVendor"] = vendor
	}
	if len(ev.References) > 0 {
		payload["references"] = ev.References
	}

	vulnPath := "/api/teams/" + slug + "/products/" + pEsc + "/versions/" + vEsc + "/vulnerabilities"
	code, _, errStatus := c.authedJSONLocked(base, http.MethodPost, vulnPath, payload)
	if errStatus != "" {
		return errStatus
	}

	result := ""
	switch {
	case code == http.StatusOK || code == http.StatusCreated:
		result = "oscrat_created"
	case code == http.StatusConflict:
		result = c.maybeUpdateExistingVulnLocked(base, vulnPath, vulnName, ev, vulnStatus, vulnSeverity, vulnDesc)
	default:
		return fmt.Sprintf("oscrat_http_%d", code)
	}

	if ev.KEV || ev.ActivelyExploited {
		c.syncIncidentAndDeadlinesLocked(base, slug, productID, versionID, ev)
	}
	return result
}

func (c *OscratClient) maybeUpdateExistingVulnLocked(base, vulnPath, vulnName string, ev *StoredEvent, wantStatus, wantSeverity, wantDesc string) string {
	// Only fetch and update when we carry a VEX/triage status update or KEV escalation.
	if ev.ExistingVEXStatus == "" && !ev.Suppressed && !ev.KEV && !ev.ActivelyExploited {
		return "oscrat_exists"
	}
	code, listResp, errStatus := c.authedJSONLocked(base, http.MethodGet, vulnPath, nil)
	if errStatus != "" || code != http.StatusOK || listResp == nil {
		return "oscrat_exists"
	}
	arr, ok := listResp["data"].([]any)
	if !ok {
		return "oscrat_exists"
	}
	for _, item := range arr {
		v, _ := item.(map[string]any)
		if !strings.EqualFold(asString(v["name"]), vulnName) && !strings.EqualFold(asString(v["cve"]), ev.CVE) {
			continue
		}
		vid := asString(v["id"])
		if vid == "" {
			return "oscrat_exists"
		}
		curStatus := asString(v["status"])
		curSeverity := asString(v["severity"])
		if curStatus == wantStatus && curSeverity == wantSeverity && ev.ExistingVEXStatus == "" {
			return "oscrat_exists"
		}
		uCode, _, uErr := c.authedJSONLocked(base, http.MethodPut, vulnPath+"/"+url.PathEscape(vid), map[string]any{
			"status":      wantStatus,
			"severity":    wantSeverity,
			"description": wantDesc,
		})
		if uErr == "" && (uCode == http.StatusOK || uCode == http.StatusCreated) {
			return "oscrat_updated"
		}
		return "oscrat_exists"
	}
	return "oscrat_exists"
}

func (c *OscratClient) syncIncidentAndDeadlinesLocked(base, slug, productID, versionID string, ev *StoredEvent) {
	c.ensureSessionUserLocked(base)

	pEsc := url.PathEscape(productID)
	vEsc := url.PathEscape(versionID)
	var incidentID string

	if c.userID != "" {
		detDate := ev.DetectedAt
		if len(detDate) >= 10 {
			detDate = detDate[:10]
		}
		incName := oscratSanitizeTitle("Art. 14 "+ev.CVE, 100)
		incDesc := oscratSanitizeDescription(fmt.Sprintf(
			"Actively exploited or KEV vulnerability %s in %s %s (%s). Deadlines: 24h early warning %s, 72h notification %s, 14d final report %s. Human review and ENISA submission required (auto_submit=false).",
			ev.CVE, ev.Product, ev.Version, ev.PURL, ev.EarlyWarning24h, ev.Notification72h, ev.FinalReport14d,
		), 500)
		incScope := oscratSanitizeDescription(fmt.Sprintf(
			"Product %s version %s component %s", ev.Product, ev.Version, ev.PURL,
		), 500)
		incPath := "/api/teams/" + slug + "/products/" + pEsc + "/versions/" + vEsc + "/incidents"
		code, resp, errStatus := c.authedJSONLocked(base, http.MethodPost, incPath, map[string]any{
			"name":            incName,
			"status":          "DECLARED",
			"classification":  "VULNERABILITIES",
			"attackType":      "OTHERS",
			"severity":        "CRITICAL",
			"reporterId":      c.userID,
			"dateOfDetection": detDate,
			"description":     incDesc,
			"scope":           incScope,
		})
		if errStatus == "" && (code == http.StatusOK || code == http.StatusCreated) && resp != nil {
			if d, ok := resp["data"].(map[string]any); ok {
				incidentID = asString(d["id"])
			}
		}
	}

	// Attach Art. 14 human-review draft JSON to the version/incident if present.
	if ev.DraftPath != "" {
		if rawDraft, err := os.ReadFile(ev.DraftPath); err == nil && len(rawDraft) > 0 {
			draftName := filepath.Base(ev.DraftPath)
			existing := c.existingVersionAttachmentsLocked(base, slug, productID, versionID)
			if !existing[draftName] {
				attPath := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments", slug, pEsc, vEsc)
				_, _, _ = c.uploadAttachmentLocked(base, attPath, draftName, "application/json",
					"CRA Art. 14 draft for "+ev.CVE+" (auto_submit=false)", incidentID, "", rawDraft)
			}
		}
	}

	// Create CRA Article 14 deadline tasks idempotently.
	existingTasks := map[string]bool{}
	tCode, tResp, tErr := c.authedJSONLocked(base, http.MethodGet, "/api/teams/"+slug+"/tasks", nil)
	if tErr == "" && tCode == http.StatusOK && tResp != nil {
		if arr, ok := tResp["data"].([]any); ok {
			for _, item := range arr {
				t, _ := item.(map[string]any)
				key := strings.ToLower(asString(t["title"])) + "|" + asString(t["versionId"])
				existingTasks[key] = true
			}
		}
	}
	deadlines := []struct {
		title string
		due   string
		desc  string
	}{
		{
			title: oscratSanitizeTitle("Art. 14 24h Early Warning "+ev.CVE, 100),
			due:   ev.EarlyWarning24h,
			desc:  oscratSanitizeDescription("CRA Art. 14(2)(a) 24-hour early warning for "+ev.CVE+" in "+ev.Product+" "+ev.Version+". Human submission required.", 500),
		},
		{
			title: oscratSanitizeTitle("Art. 14 72h Notification "+ev.CVE, 100),
			due:   ev.Notification72h,
			desc:  oscratSanitizeDescription("CRA Art. 14(2)(b) 72-hour vulnerability notification for "+ev.CVE+" in "+ev.Product+" "+ev.Version+". Human submission required.", 500),
		},
		{
			title: oscratSanitizeTitle("Art. 14 14d Final Report "+ev.CVE, 100),
			due:   ev.FinalReport14d,
			desc:  oscratSanitizeDescription("CRA Art. 14(2)(c) 14-day final report for "+ev.CVE+" in "+ev.Product+" "+ev.Version+". Human submission required.", 500),
		},
	}
	for _, dl := range deadlines {
		if dl.due == "" || dl.title == "" {
			continue
		}
		key := strings.ToLower(dl.title) + "|" + versionID
		if existingTasks[key] {
			continue
		}
		_, _, _ = c.authedJSONLocked(base, http.MethodPost, "/api/teams/"+slug+"/tasks", map[string]any{
			"title":       dl.title,
			"description": dl.desc,
			"status":      "TODO",
			"duedate":     dl.due,
			"productId":   productID,
			"versionId":   versionID,
			"originType":  "AUTOMATIC",
			"taskType":    "INCIDENT",
		})
	}
}

// SyncRelease populates OSCRAT product, version, SBOM attachments, and release/signing evidence documentation.
func (c *OscratClient) SyncRelease(rel ReleaseEvidence) string {
	if !c.appConfigured() {
		return "skipped_not_configured"
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	base := strings.TrimRight(c.cfg.OscratAPIURL, "/")
	slug := url.PathEscape(c.cfg.OscratTeamSlug)

	if errStatus := c.ensureTeamLocked(base); errStatus != "" {
		return errStatus
	}

	meta := rel.ProductMeta
	if meta.Type == "" {
		if rel.HawkbitType == "app" || rel.HawkbitType == "application" {
			meta.Type = "APPLICATION_SOFTWARE"
		} else {
			meta.Type = "CONNECTED_DEVICE"
		}
	}
	if meta.Description == "" && rel.Vendor != "" {
		meta.Description = fmt.Sprintf("CRA product %s by %s (auto-populated by crakit)", rel.Product, rel.Vendor)
	}

	productID, _, errStatus := c.ensureProductLocked(base, slug, rel.Product, meta)
	if errStatus != "" {
		return errStatus
	}

	relDate := strings.TrimSpace(rel.ReleaseDate)
	if relDate == "" {
		relDate = time.Now().UTC().Format(time.RFC3339)
	}
	versionID, errStatus := c.ensureVersionLocked(base, slug, productID, rel.Version, relDate)
	if errStatus != "" {
		return errStatus
	}

	pEsc := url.PathEscape(productID)
	vEsc := url.PathEscape(versionID)
	attPath := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments", slug, pEsc, vEsc)
	existingAtts := c.existingVersionAttachmentsLocked(base, slug, productID, versionID)

	// Upload SBOM attachments (CycloneDX JSON/XML or converted CycloneDX from SPDX).
	sbomCandidates := rel.SBOMFiles
	if len(sbomCandidates) == 0 {
		for _, f := range rel.Files {
			if f.field == "sbom" {
				sbomCandidates = append(sbomCandidates, f)
			}
		}
	}
	for _, sf := range sbomCandidates {
		if sf.size <= 0 || sf.size > maxOscratAttachmentBytes {
			continue
		}
		attName := filepath.Base(sf.name)
		ext := strings.ToLower(filepath.Ext(attName))
		if ext != ".json" && ext != ".xml" && ext != ".txt" && ext != ".spdx" {
			attName += ".txt"
		}
		if existingAtts[attName] {
			continue
		}
		raw, err := os.ReadFile(sf.path)
		if err != nil || len(raw) == 0 {
			continue
		}
		code, _, _ := c.uploadAttachmentLocked(base, attPath, attName, mimeTypeForFilename(attName),
			"SBOM ingested by crakit for "+rel.Product+" "+rel.Version, "", "", raw)
		if code == http.StatusOK || code == http.StatusCreated {
			existingAtts[attName] = true
		}
	}

	// Upload structured JSON release & signing evidence manifest as a version attachment.
	bucket := rel.S3Bucket
	if bucket == "" {
		bucket = "cra-evidence"
	}
	verPathSeg := "v" + strings.TrimPrefix(rel.Version, "v")
	artifacts := make([]map[string]any, 0, len(rel.Files))
	for _, f := range rel.Files {
		artifacts = append(artifacts, map[string]any{
			"name":            f.name,
			"role":            f.field,
			"size_bytes":      f.size,
			"sha256":          f.sha256,
			"archive_uri":     fmt.Sprintf("s3://%s/%s/%s/%s", bucket, rel.Product, verPathSeg, f.name),
			"seaweedfs_state": rel.SeaweedResults[f.name],
		})
	}
	manifest := map[string]any{
		"schema":         "crakit.release-evidence.v1",
		"product":        rel.Product,
		"version":        rel.Version,
		"vendor":         rel.Vendor,
		"release_date":   relDate,
		"repository_url": rel.RepositoryURL,
		"commit_sha":     rel.CommitSHA,
		"dtrack_status":  rel.DTrackStatus,
		"hawkbit_status": rel.HawkbitStatus,
		"artifacts":      artifacts,
	}
	if rel.SigningKey != "" || rel.SigningKeyHash != "" {
		manifest["signing"] = map[string]any{
			"key":             rel.SigningKey,
			"key_type":        rel.SigningKeyType,
			"key_version":     rel.SigningKeyVersion,
			"key_hash_sha256": rel.SigningKeyHash,
			"algorithm":       rel.SigningAlgorithm,
			"public_key_pem":  rel.PublicKeyPEM,
		}
	}
	manifestName := fmt.Sprintf("crakit-release-evidence-%s.json", oscratSanitizeVersion(rel.Version))
	if !existingAtts[manifestName] {
		if mBytes, err := json.MarshalIndent(manifest, "", "  "); err == nil {
			_, _, _ = c.uploadAttachmentLocked(base, attPath, manifestName, "application/json",
				"Release, SBOM, archive, and signing evidence manifest", "", "", append(mBytes, '\n'))
		}
	}

	// Upsert Annex VII Markdown release & signing evidence documentation for this version.
	docTitle := fmt.Sprintf("Release Evidence %s %s", rel.Product, oscratSanitizeVersion(rel.Version))
	docMD := renderReleaseEvidenceMarkdown(rel, relDate, bucket)
	_ = c.upsertDocumentationLocked(base, slug, docTitle, docMD, productID, versionID)

	return "synced"
}

func renderReleaseEvidenceMarkdown(rel ReleaseEvidence, relDate, bucket string) string {
	var b strings.Builder
	verSeg := "v" + strings.TrimPrefix(rel.Version, "v")
	fmt.Fprintf(&b, "# Release Evidence: %s %s\n\n", rel.Product, rel.Version)
	fmt.Fprintf(&b, "- Product: `%s`\n", rel.Product)
	fmt.Fprintf(&b, "- Version: `%s`\n", rel.Version)
	if rel.Vendor != "" {
		fmt.Fprintf(&b, "- Vendor: %s\n", rel.Vendor)
	}
	fmt.Fprintf(&b, "- Release timestamp (UTC): `%s`\n", relDate)
	if rel.RepositoryURL != "" {
		fmt.Fprintf(&b, "- Source repository: `%s`\n", rel.RepositoryURL)
	}
	if rel.CommitSHA != "" {
		fmt.Fprintf(&b, "- Commit SHA: `%s`\n", rel.CommitSHA)
	}
	if rel.DTrackStatus != "" {
		fmt.Fprintf(&b, "- Dependency-Track SBOM ingest: `%s`\n", rel.DTrackStatus)
	}
	if rel.HawkbitStatus != "" {
		fmt.Fprintf(&b, "- hawkBit OTA publication: `%s`\n", rel.HawkbitStatus)
	}

	b.WriteString("\n## Archived Artifacts and SHA-256 Digests\n\n")
	b.WriteString("| File | Role | Size (bytes) | SHA-256 | Archive URI |\n")
	b.WriteString("| :--- | :--- | ---: | :--- | :--- |\n")
	for _, f := range rel.Files {
		uri := fmt.Sprintf("s3://%s/%s/%s/%s", bucket, rel.Product, verSeg, f.name)
		fmt.Fprintf(&b, "| `%s` | %s | %d | `%s` | `%s` |\n", f.name, f.field, f.size, f.sha256, uri)
	}

	if rel.SigningKey != "" || rel.SigningKeyHash != "" || hasRole(rel.Files, "signature") {
		b.WriteString("\n## Cryptographic Signing and Verification Evidence\n\n")
		if rel.SigningKey != "" {
			fmt.Fprintf(&b, "- OpenBao Transit key: `%s`", rel.SigningKey)
			if rel.SigningKeyVersion > 0 {
				fmt.Fprintf(&b, " (v%d)", rel.SigningKeyVersion)
			}
			b.WriteByte('\n')
		}
		if rel.SigningKeyType != "" {
			fmt.Fprintf(&b, "- Key algorithm: `%s`\n", rel.SigningKeyType)
		}
		if rel.SigningAlgorithm != "" {
			fmt.Fprintf(&b, "- Signature hash algorithm: `%s`\n", rel.SigningAlgorithm)
		}
		if rel.SigningKeyHash != "" {
			fmt.Fprintf(&b, "- Public key SHA-256 fingerprint: `%s`\n", rel.SigningKeyHash)
		}
		for _, f := range rel.Files {
			if f.field == "signature" {
				fmt.Fprintf(&b, "- Detached signature artifact: `%s` (SHA-256 `%s`)\n", f.name, f.sha256)
			}
		}
		if strings.TrimSpace(rel.PublicKeyPEM) != "" {
			b.WriteString("\n```pem\n")
			b.WriteString(strings.TrimSpace(rel.PublicKeyPEM))
			b.WriteString("\n```\n")
		}
	}
	return b.String()
}

func hasRole(files []uploadedFile, role string) bool {
	for _, f := range files {
		if f.field == role {
			return true
		}
	}
	return false
}

// SyncBackupStatus records sanitized off-box backup verification metadata in OSCRAT.
func (c *OscratClient) SyncBackupStatus(p BackupSyncPayload) error {
	if !c.appConfigured() {
		return errors.New("OSCRAT not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	base := strings.TrimRight(c.cfg.OscratAPIURL, "/")
	slug := url.PathEscape(c.cfg.OscratTeamSlug)
	if errStatus := c.ensureTeamLocked(base); errStatus != "" {
		return fmt.Errorf("OSCRAT team bootstrap failed: %s", errStatus)
	}

	ts := strings.TrimSpace(p.Timestamp)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	status := strings.TrimSpace(p.Status)
	if status == "" {
		status = "ok"
	}
	scheme := strings.TrimSpace(p.RepositoryScheme)
	if scheme == "" {
		scheme = "off-box"
	}

	payload := map[string]any{
		"timestamp":         ts,
		"status":            status,
		"repository_scheme": scheme,
		"check_verified":    p.CheckVerified,
		"databases":         p.Databases,
		"detail":            p.Detail,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("OSCRAT backup payload marshal failed: %w", err)
	}
	tdCode, _, tdErr := c.authedJSONLocked(base, http.MethodPost, "/api/teams/"+slug+"/data", map[string]any{
		"dataKey": "crakit_backup_status",
		"payload": string(payloadJSON),
	})
	if tdErr != "" {
		return fmt.Errorf("OSCRAT backup teamData sync failed: %s", tdErr)
	}
	if tdCode != http.StatusOK && tdCode != http.StatusCreated {
		return fmt.Errorf("OSCRAT backup teamData sync failed: http_%d", tdCode)
	}

	var b strings.Builder
	b.WriteString("# Backup and Evidence Retention Status\n\n")
	fmt.Fprintf(&b, "- Last backup timestamp (UTC): `%s`\n", ts)
	fmt.Fprintf(&b, "- Status: `%s`\n", status)
	fmt.Fprintf(&b, "- Target transport: `%s` (credentials omitted)\n", scheme)
	fmt.Fprintf(&b, "- Integrity verification (`restic check --read-data-subset=5%%`): `%t`\n", p.CheckVerified)
	if len(p.Databases) > 0 {
		fmt.Fprintf(&b, "- Logical Postgres dumps included: %s\n", strings.Join(p.Databases, ", "))
	}
	if p.Detail != "" {
		fmt.Fprintf(&b, "- Notes: %s\n", p.Detail)
	}
	b.WriteString("- CRA retention policy: maintain encrypted off-box backups on append-only or Object Lock storage for at least 5 years.\n")

	docRes := c.upsertDocumentationLocked(base, slug, "Backup and Evidence Retention Status", b.String(), "", "")
	if docRes != "created" && docRes != "updated" {
		return fmt.Errorf("OSCRAT backup doc sync failed: %s", docRes)
	}
	return nil
}

// SyncDTrackFindings pulls current Dependency-Track projects, findings, and VEX analyses into OSCRAT.
func SyncDTrackFindings(cfg Config, oscrat *OscratClient) (projectsCount, findingsCount, syncedCount int, status string) {
	if oscrat == nil || !oscrat.appConfigured() {
		return 0, 0, 0, "skipped_oscrat_not_configured"
	}
	if cfg.DTrackURL == "" || cfg.DTrackAPIKey == "" {
		return 0, 0, 0, "skipped_dtrack_not_configured"
	}
	base := strings.TrimRight(cfg.DTrackURL, "/")
	client := &http.Client{Timeout: 30 * time.Second}

	getJSON := func(path string, dst any) error {
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("X-Api-Key", cfg.DTrackAPIKey)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("http_%d", resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(dst)
	}

	var projects []struct {
		UUID    string `json:"uuid"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := getJSON("/api/v1/project?pageSize=100", &projects); err != nil {
		return 0, 0, 0, "dtrack_error_" + err.Error()
	}

	for _, proj := range projects {
		if proj.UUID == "" || proj.Name == "" || proj.Version == "" {
			continue
		}
		projectsCount++
		var findings []struct {
			Component struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				PURL    string `json:"purl"`
			} `json:"component"`
			Vulnerability struct {
				VulnID          string  `json:"vulnId"`
				CVSSv3          float64 `json:"cvssV3BaseScore"`
				CVSSv3Alt       float64 `json:"cvssv3"`
				KEV             bool    `json:"kev"`
				IsKEV           bool    `json:"isKev"`
				ActivelyExploit bool    `json:"activelyExploited"`
			} `json:"vulnerability"`
			Analysis struct {
				State         string `json:"state"`
				Justification string `json:"justification"`
				Details       string `json:"details"`
				IsSuppressed  bool   `json:"isSuppressed"`
			} `json:"analysis"`
			Attribution struct {
				AttributedOn int64 `json:"attributedOn"`
			} `json:"attribution"`
		}
		if err := getJSON("/api/v1/finding/project/"+url.PathEscape(proj.UUID)+"?suppressed=true", &findings); err != nil {
			continue
		}
		for _, f := range findings {
			vid := strings.TrimSpace(f.Vulnerability.VulnID)
			if !cveRe.MatchString(vid) && !advisoryRe.MatchString(vid) {
				continue
			}
			findingsCount++
			purl := strings.TrimSpace(f.Component.PURL)
			if !purlRe.MatchString(purl) {
				cn := strings.Trim(sanitizeNameRe.ReplaceAllString(f.Component.Name, "-"), "-")
				if cn == "" {
					cn = "component"
				}
				cv := strings.Trim(sanitizeVerRe.ReplaceAllString(f.Component.Version, "-"), "-")
				if cv == "" {
					cv = "unknown"
				}
				purl = "pkg:generic/" + cn + "@" + cv
			}
			det := time.Now().UTC()
			if f.Attribution.AttributedOn > 0 {
				det = time.UnixMilli(f.Attribution.AttributedOn).UTC()
			}
			ev := &StoredEvent{
				EventID:           "sync-" + proj.UUID + "-" + vid,
				CVE:               vid,
				PURL:              purl,
				Product:           strings.Trim(sanitizeNameRe.ReplaceAllString(proj.Name, "-"), "-"),
				Version:           strings.Trim(sanitizeVerRe.ReplaceAllString(proj.Version, "-"), "-"),
				KEV:               f.Vulnerability.KEV || f.Vulnerability.IsKEV,
				ActivelyExploited: f.Vulnerability.ActivelyExploit,
				ExistingVEXStatus: f.Analysis.State,
				VEXJustification:  f.Analysis.Justification,
				VEXDetails:        f.Analysis.Details,
				Suppressed:        f.Analysis.IsSuppressed,
				Source:            "dependency-track-sync",
				DetectedAt:        det.Format(time.RFC3339),
			}
			cvss := f.Vulnerability.CVSSv3
			if cvss == 0 {
				cvss = f.Vulnerability.CVSSv3Alt
			}
			if cvss > 0 && cvss <= 10 {
				ev.CVSS = &cvss
			}
			if ev.KEV || ev.ActivelyExploited {
				ev.EarlyWarning24h = det.Add(24 * time.Hour).Format(time.RFC3339)
				ev.Notification72h = det.Add(72 * time.Hour).Format(time.RFC3339)
				ev.FinalReport14d = det.Add(14 * 24 * time.Hour).Format(time.RFC3339)
			}
			fs := oscrat.Forward(ev)
			if fs == "oscrat_created" || fs == "oscrat_updated" || fs == "oscrat_exists" {
				syncedCount++
			}
		}
	}
	return projectsCount, findingsCount, syncedCount, "ok"
}

func inferProductFromHawkbitName(name string) string {
	n := strings.TrimSpace(name)
	for _, suf := range []string{"-release", "-os", "-app"} {
		if strings.HasSuffix(n, suf) && len(n) > len(suf) {
			return strings.TrimSuffix(n, suf)
		}
	}
	return n
}

// SyncHawkbitToOscrat pulls hawkBit distribution sets and rollout history into per-product OSCRAT documentation.
func SyncHawkbitToOscrat(cfg Config, oscrat *OscratClient) (productsCount, distSetsCount, rolloutsCount int, status string) {
	if oscrat == nil || !oscrat.appConfigured() {
		return 0, 0, 0, "skipped_oscrat_not_configured"
	}
	if cfg.HawkbitURL == "" || cfg.HawkbitUser == "" || cfg.HawkbitPassword == "" {
		return 0, 0, 0, "skipped_hawkbit_not_configured"
	}
	base := strings.TrimRight(cfg.HawkbitURL, "/")
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.HawkbitUser+":"+cfg.HawkbitPassword))
	client := &http.Client{Timeout: 30 * time.Second}

	getJSON := func(path string, dst any) error {
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("http_%d", resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(dst)
	}

	type hbDistSet struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		Version     string `json:"version"`
		Type        string `json:"type"`
		Description string `json:"description"`
		CreatedAt   int64  `json:"createdAt"`
	}
	var dsResp struct {
		Content []hbDistSet `json:"content"`
	}
	if err := getJSON("/rest/v1/distributionsets?limit=100", &dsResp); err != nil {
		return 0, 0, 0, "hawkbit_error_" + err.Error()
	}

	type hbRollout struct {
		ID                  int64          `json:"id"`
		Name                string         `json:"name"`
		Status              string         `json:"status"`
		DistributionSetID   int64          `json:"distributionSetId"`
		TotalTargets        int            `json:"totalTargets"`
		TotalTargetsPerStat map[string]int `json:"totalTargetsPerStatus"`
		CreatedAt           int64          `json:"createdAt"`
		Description         string         `json:"description"`
	}
	var roResp struct {
		Content []hbRollout `json:"content"`
	}
	_ = getJSON("/rest/v1/rollouts?limit=100", &roResp)

	dsByID := map[int64]hbDistSet{}
	dsByProduct := map[string][]hbDistSet{}
	for _, ds := range dsResp.Content {
		dsByID[ds.ID] = ds
		prod := inferProductFromHawkbitName(ds.Name)
		if prod != "" {
			dsByProduct[prod] = append(dsByProduct[prod], ds)
			distSetsCount++
		}
	}

	roByProduct := map[string][]hbRollout{}
	for _, ro := range roResp.Content {
		prod := ""
		if ds, ok := dsByID[ro.DistributionSetID]; ok {
			prod = inferProductFromHawkbitName(ds.Name)
		}
		if prod == "" {
			prod = inferProductFromHawkbitName(ro.Name)
		}
		if prod != "" {
			roByProduct[prod] = append(roByProduct[prod], ro)
			rolloutsCount++
		}
	}

	productNames := map[string]bool{}
	for p := range dsByProduct {
		productNames[p] = true
	}
	for p := range roByProduct {
		productNames[p] = true
	}
	sortedProds := make([]string, 0, len(productNames))
	for p := range productNames {
		sortedProds = append(sortedProds, p)
	}
	sort.Strings(sortedProds)

	oscrat.mu.Lock()
	defer oscrat.mu.Unlock()
	oscratBase := strings.TrimRight(oscrat.cfg.OscratAPIURL, "/")
	slug := url.PathEscape(oscrat.cfg.OscratTeamSlug)
	if errStatus := oscrat.ensureTeamLocked(oscratBase); errStatus != "" {
		return 0, distSetsCount, rolloutsCount, errStatus
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	for _, prod := range sortedProds {
		pid, _, errStatus := oscrat.ensureProductLocked(oscratBase, slug, prod, ProductMeta{})
		if errStatus != "" {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# OTA Rollout and Patch History: %s\n\n", prod)
		fmt.Fprintf(&b, "Last synced from hawkBit (UTC): `%s`\n\n", nowStr)
		b.WriteString("## Distribution Sets\n\n")
		if len(dsByProduct[prod]) == 0 {
			b.WriteString("No distribution sets recorded.\n")
		} else {
			b.WriteString("| ID | Name | Version | Type | Created (UTC) | Description |\n")
			b.WriteString("| ---: | :--- | :--- | :--- | :--- | :--- |\n")
			for _, ds := range dsByProduct[prod] {
				ts := ""
				if ds.CreatedAt > 0 {
					ts = time.UnixMilli(ds.CreatedAt).UTC().Format(time.RFC3339)
				}
				fmt.Fprintf(&b, "| %d | `%s` | `%s` | `%s` | `%s` | %s |\n",
					ds.ID, ds.Name, ds.Version, ds.Type, ts, strings.ReplaceAll(ds.Description, "|", "/"))
			}
		}
		b.WriteString("\n## Fleet Rollouts\n\n")
		if len(roByProduct[prod]) == 0 {
			b.WriteString("No fleet rollouts started yet.\n")
		} else {
			b.WriteString("| ID | Rollout | Status | Targets | Finished | Errors | Created (UTC) |\n")
			b.WriteString("| ---: | :--- | :--- | ---: | ---: | ---: | :--- |\n")
			for _, ro := range roByProduct[prod] {
				ts := ""
				if ro.CreatedAt > 0 {
					ts = time.UnixMilli(ro.CreatedAt).UTC().Format(time.RFC3339)
				}
				finished := ro.TotalTargetsPerStat["finished"] + ro.TotalTargetsPerStat["FINISHED"]
				errCnt := ro.TotalTargetsPerStat["error"] + ro.TotalTargetsPerStat["ERROR"]
				fmt.Fprintf(&b, "| %d | `%s` | `%s` | %d | %d | %d | `%s` |\n",
					ro.ID, ro.Name, ro.Status, ro.TotalTargets, finished, errCnt, ts)
			}
		}
		docTitle := "OTA Rollout and Patch History " + prod
		res := oscrat.upsertDocumentationLocked(oscratBase, slug, docTitle, b.String(), pid, "")
		if res == "created" || res == "updated" {
			productsCount++
		}
	}
	return productsCount, distSetsCount, rolloutsCount, "ok"
}

// RunFullSync executes Dependency-Track and hawkBit sync passes into OSCRAT.
func RunFullSync(cfg Config, oscrat *OscratClient) SyncSummary {
	summary := SyncSummary{}
	if oscrat != nil && oscrat.appConfigured() {
		summary.BootstrapAttempted = true
		_ = oscrat.Bootstrap()
	}
	summary.DTrackProjects, summary.DTrackFindings, summary.DTrackSynced, summary.DTrackStatus = SyncDTrackFindings(cfg, oscrat)
	summary.HawkbitProducts, summary.HawkbitDistSets, summary.HawkbitRollouts, summary.HawkbitStatus = SyncHawkbitToOscrat(cfg, oscrat)
	return summary
}
