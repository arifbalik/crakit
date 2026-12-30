package triage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type dtrackProject struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type dtrackFinding struct {
	Component struct {
		UUID      string `json:"uuid"`
		Name      string `json:"name"`
		Group     string `json:"group"`
		Publisher string `json:"publisher"`
		Version   string `json:"version"`
		PURL      string `json:"purl"`
	} `json:"component"`
	Vulnerability struct {
		UUID            string  `json:"uuid"`
		VulnID          string  `json:"vulnId"`
		CVSSv3          float64 `json:"cvssV3BaseScore"`
		CVSSv3Alt       float64 `json:"cvssv3"`
		EPSSScore       float64 `json:"epssScore"`
		EPSSPercentile  float64 `json:"epssPercentile"`
		KEV             bool    `json:"kev"`
		IsKEV           bool    `json:"isKev"`
		ActivelyExploit bool    `json:"activelyExploited"`
		Recommendation  string  `json:"recommendation"`
		PatchedVersions string  `json:"patchedVersions"`
		References      any     `json:"references"`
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

type dtrackPolicyViolation struct {
	UUID      string `json:"uuid"`
	Type      string `json:"type"`
	Timestamp int64  `json:"timestamp"`
	Text      string `json:"text"`
	Component struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	} `json:"component"`
	PolicyCondition struct {
		Subject  string `json:"subject"`
		Operator string `json:"operator"`
		Value    string `json:"value"`
		Policy   struct {
			Name           string `json:"name"`
			ViolationState string `json:"violationState"`
		} `json:"policy"`
	} `json:"policyCondition"`
	Analysis struct {
		AnalysisState string `json:"analysisState"`
		Suppressed    bool   `json:"suppressed"`
	} `json:"analysis"`
}

type oscratAttachmentInfo struct {
	ID          string
	Name        string
	Description string
}

func oscratStatusRank(status string) int {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "VERIFICATION":
		return 1
	case "REMEDIATION_DEVELOPMENT":
		return 2
	case "RELEASE":
		return 3
	case "POST_RELEASE":
		return 4
	default:
		return 0
	}
}

func mapOscratStatusToDTVEX(status, description string) (state, justification string, suppressed bool, ok bool) {
	descLower := strings.ToLower(description)
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "VERIFICATION":
		return "IN_TRIAGE", "NOT_SET", false, true
	case "REMEDIATION_DEVELOPMENT":
		return "EXPLOITABLE", "NOT_SET", false, true
	case "RELEASE":
		return "RESOLVED", "NOT_SET", false, true
	case "POST_RELEASE":
		if strings.Contains(descLower, "false positive") || strings.Contains(descLower, "false_positive") {
			return "FALSE_POSITIVE", "NOT_SET", true, true
		}
		just := "NOT_SET"
		switch {
		case strings.Contains(descLower, "code not present") || strings.Contains(descLower, "code_not_present"):
			just = "CODE_NOT_PRESENT"
		case strings.Contains(descLower, "not reachable") || strings.Contains(descLower, "code_not_reachable"):
			just = "CODE_NOT_REACHABLE"
		case strings.Contains(descLower, "mitigating control") || strings.Contains(descLower, "protected_by_mitigating_control"):
			just = "PROTECTED_BY_MITIGATING_CONTROL"
		case strings.Contains(descLower, "requires configuration") || strings.Contains(descLower, "requires_configuration"):
			just = "REQUIRES_CONFIGURATION"
		}
		return "NOT_AFFECTED", just, true, true
	default:
		return "", "", false, false
	}
}

func extractVulnIDFromOscratRecord(v map[string]any) string {
	for _, field := range []string{"cve", "advisoryId"} {
		id := strings.TrimSpace(asString(v[field]))
		if cveRe.MatchString(id) || advisoryRe.MatchString(id) {
			return id
		}
	}
	name := strings.TrimSpace(asString(v["name"]))
	for _, tok := range strings.Fields(name) {
		tok = strings.Trim(tok, "()[]{},.;:")
		if cveRe.MatchString(tok) || advisoryRe.MatchString(tok) {
			return tok
		}
	}
	return ""
}

func dtrackHTTPGetJSON(client *http.Client, base, apiKey, path string, dst any) (int, error) {
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, fmt.Errorf("http_%d", resp.StatusCode)
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(dst)
}

func dtrackHTTPGetBytes(client *http.Client, base, apiKey, path string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Accept", "application/vnd.cyclonedx+json, application/json, */*")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, raw, fmt.Errorf("http_%d", resp.StatusCode)
	}
	return resp.StatusCode, raw, nil
}

func dtrackHTTPPutJSON(client *http.Client, base, apiKey, path string, payload any) (int, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPut, base+path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Api-Key", apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		return resp.StatusCode, fmt.Errorf("http_%d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (c *OscratClient) findVersionLocked(base, slug, productID, rawVersion string) string {
	verName := strings.TrimSpace(rawVersion)
	if verName == "" || productID == "" {
		return ""
	}
	path := "/api/teams/" + slug + "/products/" + url.PathEscape(productID) + "/versions"
	code, resp, errStatus := c.authedJSONLocked(base, http.MethodGet, path, nil)
	if errStatus != "" || code != http.StatusOK || resp == nil {
		return ""
	}
	if arr, ok := resp["data"].([]any); ok {
		for _, item := range arr {
			v, _ := item.(map[string]any)
			if strings.EqualFold(asString(v["version"]), verName) {
				return asString(v["id"])
			}
		}
	}
	return ""
}

func (c *OscratClient) versionAttachmentsInfoLocked(base, slug, productID, versionID string) map[string]oscratAttachmentInfo {
	out := map[string]oscratAttachmentInfo{}
	path := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments",
		slug, url.PathEscape(productID), url.PathEscape(versionID))
	code, resp, errStatus := c.authedJSONLocked(base, http.MethodGet, path, nil)
	if errStatus != "" || code != http.StatusOK || resp == nil {
		return out
	}
	if arr, ok := resp["data"].([]any); ok {
		for _, item := range arr {
			m, _ := item.(map[string]any)
			name := asString(m["name"])
			if name != "" {
				out[name] = oscratAttachmentInfo{
					ID:          asString(m["id"]),
					Name:        name,
					Description: asString(m["description"]),
				}
			}
		}
	}
	return out
}

func (c *OscratClient) hasDocumentationLocked(base, slug, title, productID, versionID string) bool {
	cleanTitle := oscratSanitizeTitle(title, 100)
	if cleanTitle == "" {
		return false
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
	if errStatus != "" || code != http.StatusOK || listResp == nil {
		return false
	}
	if arr, ok := listResp["data"].([]any); ok {
		for _, item := range arr {
			d, _ := item.(map[string]any)
			if strings.EqualFold(asString(d["title"]), cleanTitle) &&
				asString(d["productId"]) == productID &&
				asString(d["versionId"]) == versionID {
				return true
			}
		}
	}
	return false
}

// SyncOscratVEXToDTrack pushes advanced vulnerability triage states from OSCRAT back to Dependency-Track
// via PUT /api/v1/analysis so triaging inside OSCRAT updates/suppresses findings in DT without ping-pong.
func SyncOscratVEXToDTrack(cfg Config, oscrat *OscratClient) (syncedCount int, status string) {
	if oscrat == nil || !oscrat.appConfigured() {
		return 0, "skipped_oscrat_not_configured"
	}
	if cfg.DTrackURL == "" || cfg.DTrackAPIKey == "" {
		return 0, "skipped_dtrack_not_configured"
	}
	dtBase := strings.TrimRight(cfg.DTrackURL, "/")
	dtClient := &http.Client{Timeout: 30 * time.Second}

	var projects []dtrackProject
	if _, err := dtrackHTTPGetJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/project?pageSize=100", &projects); err != nil {
		return 0, "dtrack_error_" + err.Error()
	}

	oscrat.mu.Lock()
	defer oscrat.mu.Unlock()

	oscratBase := strings.TrimRight(oscrat.cfg.OscratAPIURL, "/")
	if !oscrat.loggedIn {
		if ls := oscrat.loginWithAutoJoinLocked(oscratBase); ls != "" {
			return 0, ls
		}
	}
	if ts := oscrat.ensureTeamLocked(oscratBase); ts != "" {
		return 0, ts
	}
	slug := url.PathEscape(oscrat.cfg.OscratTeamSlug)

	for _, proj := range projects {
		if proj.UUID == "" || proj.Name == "" || proj.Version == "" {
			continue
		}
		prodSlug := strings.Trim(sanitizeNameRe.ReplaceAllString(proj.Name, "-"), "-")
		verName := strings.Trim(sanitizeVerRe.ReplaceAllString(proj.Version, "-"), "-")
		pid, pErr := oscrat.findProductLocked(oscratBase, slug, prodSlug, ProductMeta{})
		if pErr != "" || pid == "" {
			continue
		}
		vid := oscrat.findVersionLocked(oscratBase, slug, pid, verName)
		if vid == "" {
			continue
		}

		vulnPath := "/api/teams/" + slug + "/products/" + url.PathEscape(pid) + "/versions/" + url.PathEscape(vid) + "/vulnerabilities"
		vCode, vResp, vErr := oscrat.authedJSONLocked(oscratBase, http.MethodGet, vulnPath, nil)
		if vErr != "" || vCode != http.StatusOK || vResp == nil {
			continue
		}
		type oscVuln struct {
			status string
			desc   string
		}
		byID := map[string]oscVuln{}
		if arr, ok := vResp["data"].([]any); ok {
			for _, item := range arr {
				m, _ := item.(map[string]any)
				id := extractVulnIDFromOscratRecord(m)
				if id == "" {
					continue
				}
				st := strings.ToUpper(strings.TrimSpace(asString(m["status"])))
				if existing, exists := byID[id]; !exists || oscratStatusRank(st) > oscratStatusRank(existing.status) {
					byID[id] = oscVuln{status: st, desc: asString(m["description"])}
				}
			}
		}
		if len(byID) == 0 {
			continue
		}

		var findings []dtrackFinding
		if _, err := dtrackHTTPGetJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/finding/project/"+url.PathEscape(proj.UUID)+"?suppressed=true", &findings); err != nil {
			continue
		}

		for _, f := range findings {
			vidStr := strings.TrimSpace(f.Vulnerability.VulnID)
			if vidStr == "" || f.Component.UUID == "" || f.Vulnerability.UUID == "" {
				continue
			}
			ov, ok := byID[vidStr]
			if !ok {
				continue
			}
			oscRank := oscratStatusRank(ov.status)
			dtMapped := mapVEXToOscratStatus(f.Analysis.State, f.Analysis.IsSuppressed)
			dtRank := oscratStatusRank(dtMapped)
			if oscRank <= 0 || oscRank <= dtRank {
				continue
			}
			dtState, dtJust, suppressed, mapped := mapOscratStatusToDTVEX(ov.status, ov.desc)
			if !mapped {
				continue
			}
			details := strings.TrimSpace(ov.desc)
			if len(details) > 500 {
				details = details[:500]
			}
			reqBody := map[string]any{
				"project":               proj.UUID,
				"component":             f.Component.UUID,
				"vulnerability":         f.Vulnerability.UUID,
				"analysisState":         dtState,
				"analysisJustification": dtJust,
				"analysisDetails":       details,
				"comment":               "Synced from OSCRAT status " + ov.status,
				"isSuppressed":          suppressed,
			}
			code, err := dtrackHTTPPutJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/analysis", reqBody)
			if err != nil {
				if code == http.StatusForbidden {
					return syncedCount, "dtrack_forbidden_missing_VULNERABILITY_ANALYSIS"
				}
				continue
			}
			syncedCount++
		}
	}
	return syncedCount, "ok"
}

// SyncDTrackPolicyViolations pulls Dependency-Track license, security, and operational policy violations
// into per-version OSCRAT compliance documentation and automatic remediation tasks.
func SyncDTrackPolicyViolations(cfg Config, oscrat *OscratClient) (violationsCount, tasksCreated int, status string) {
	if oscrat == nil || !oscrat.appConfigured() {
		return 0, 0, "skipped_oscrat_not_configured"
	}
	if cfg.DTrackURL == "" || cfg.DTrackAPIKey == "" {
		return 0, 0, "skipped_dtrack_not_configured"
	}
	dtBase := strings.TrimRight(cfg.DTrackURL, "/")
	dtClient := &http.Client{Timeout: 30 * time.Second}

	var projects []dtrackProject
	if _, err := dtrackHTTPGetJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/project?pageSize=100", &projects); err != nil {
		return 0, 0, "dtrack_error_" + err.Error()
	}

	oscrat.mu.Lock()
	defer oscrat.mu.Unlock()

	oscratBase := strings.TrimRight(oscrat.cfg.OscratAPIURL, "/")
	if !oscrat.loggedIn {
		if ls := oscrat.loginWithAutoJoinLocked(oscratBase); ls != "" {
			return 0, 0, ls
		}
	}
	if ts := oscrat.ensureTeamLocked(oscratBase); ts != "" {
		return 0, 0, ts
	}
	slug := url.PathEscape(oscrat.cfg.OscratTeamSlug)

	existingTasks := map[string]bool{}
	tCode, tResp, tErr := oscrat.authedJSONLocked(oscratBase, http.MethodGet, "/api/teams/"+slug+"/tasks", nil)
	if tErr == "" && tCode == http.StatusOK && tResp != nil {
		if arr, ok := tResp["data"].([]any); ok {
			for _, item := range arr {
				t, _ := item.(map[string]any)
				key := strings.ToLower(asString(t["title"])) + "|" + asString(t["versionId"])
				existingTasks[key] = true
			}
		}
	}

	const docTitle = "Policy Violations (Dependency-Track)"
	now := time.Now().UTC()

	for _, proj := range projects {
		if proj.UUID == "" || proj.Name == "" || proj.Version == "" {
			continue
		}
		var violations []dtrackPolicyViolation
		code, err := dtrackHTTPGetJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/violation/project/"+url.PathEscape(proj.UUID)+"?suppressed=true", &violations)
		if err != nil {
			if code == http.StatusForbidden {
				return violationsCount, tasksCreated, "dtrack_forbidden_missing_VIEW_POLICY_VIOLATION"
			}
			continue
		}

		prodSlug := strings.Trim(sanitizeNameRe.ReplaceAllString(proj.Name, "-"), "-")
		verName := strings.Trim(sanitizeVerRe.ReplaceAllString(proj.Version, "-"), "-")

		if len(violations) == 0 {
			pid, _ := oscrat.findProductLocked(oscratBase, slug, prodSlug, ProductMeta{})
			vid := oscrat.findVersionLocked(oscratBase, slug, pid, verName)
			if pid != "" && vid != "" && oscrat.hasDocumentationLocked(oscratBase, slug, docTitle, pid, vid) {
				cleared := fmt.Sprintf("# Policy Violations: %s %s\n\n- **Synced at (UTC):** `%s`\n- **Total violations:** 0 (all policy checks passing)\n",
					proj.Name, proj.Version, now.Format(time.RFC3339))
				_ = oscrat.upsertDocumentationLocked(oscratBase, slug, docTitle, cleared, pid, vid)
			}
			continue
		}

		pid, _, pErr := oscrat.ensureProductLocked(oscratBase, slug, prodSlug, ProductMeta{})
		if pErr != "" || pid == "" {
			continue
		}
		vid, vErr := oscrat.ensureVersionLocked(oscratBase, slug, pid, verName, "")
		if vErr != "" || vid == "" {
			continue
		}

		var failCnt, warnCnt, infoCnt, suppCnt int
		for _, v := range violations {
			if v.Analysis.Suppressed {
				suppCnt++
			}
			switch strings.ToUpper(strings.TrimSpace(v.PolicyCondition.Policy.ViolationState)) {
			case "FAIL":
				failCnt++
			case "WARN":
				warnCnt++
			default:
				infoCnt++
			}
		}
		violationsCount += len(violations)

		var b strings.Builder
		fmt.Fprintf(&b, "# Policy Violations: %s %s\n\n", proj.Name, proj.Version)
		fmt.Fprintf(&b, "- **Synced at (UTC):** `%s`\n", now.Format(time.RFC3339))
		fmt.Fprintf(&b, "- **Summary:** %d total (`%d` FAIL, `%d` WARN, `%d` INFO, `%d` suppressed)\n\n",
			len(violations), failCnt, warnCnt, infoCnt, suppCnt)
		b.WriteString("| State | Type | Policy | Component | Condition | Suppressed |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
		for _, v := range violations {
			state := strings.ToUpper(strings.TrimSpace(v.PolicyCondition.Policy.ViolationState))
			if state == "" {
				state = "INFO"
			}
			polName := strings.TrimSpace(v.PolicyCondition.Policy.Name)
			if polName == "" {
				polName = "Unnamed Policy"
			}
			comp := strings.TrimSpace(v.Component.Name)
			if v.Component.Version != "" {
				comp += "@" + strings.TrimSpace(v.Component.Version)
			}
			if comp == "" {
				comp = "project"
			}
			cond := strings.TrimSpace(fmt.Sprintf("%s %s %s", v.PolicyCondition.Subject, v.PolicyCondition.Operator, v.PolicyCondition.Value))
			if cond == "" {
				cond = strings.TrimSpace(v.Text)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` | %s | `%t` |\n",
				state, v.Type, polName, comp, cond, v.Analysis.Suppressed)

			if v.Analysis.Suppressed || (state != "FAIL" && state != "WARN") {
				continue
			}
			title := oscratSanitizeTitle(fmt.Sprintf("Policy %s: %s (%s)", state, polName, comp), 100)
			if title == "" {
				continue
			}
			taskKey := strings.ToLower(title) + "|" + vid
			if existingTasks[taskKey] {
				continue
			}
			dueDays := 30
			if state == "FAIL" {
				dueDays = 7
			}
			desc := oscratSanitizeDescription(fmt.Sprintf(
				"Dependency-Track %s policy violation (%s) on %s %s component %s: %s. Review or suppress in Dependency-Track.",
				state, v.Type, proj.Name, proj.Version, comp, cond,
			), 500)
			cCode, _, cErr := oscrat.authedJSONLocked(oscratBase, http.MethodPost, "/api/teams/"+slug+"/tasks", map[string]any{
				"title":       title,
				"description": desc,
				"status":      "TODO",
				"duedate":     now.Add(time.Duration(dueDays) * 24 * time.Hour).Format(time.RFC3339),
				"productId":   pid,
				"versionId":   vid,
				"originType":  "AUTOMATIC",
				"taskType":    "REQUIREMENTS",
			})
			if cErr == "" && (cCode == http.StatusOK || cCode == http.StatusCreated) {
				existingTasks[taskKey] = true
				tasksCreated++
			}
		}

		_ = oscrat.upsertDocumentationLocked(oscratBase, slug, docTitle, b.String(), pid, vid)
	}
	return violationsCount, tasksCreated, "ok"
}

// canonicalVEXFingerprint computes a deterministic content hash over a CycloneDX VEX document,
// stripping volatile serialNumber and metadata.timestamp fields so unchanged VEX exports are not re-uploaded.
func canonicalVEXFingerprint(raw []byte) (hash12 string, vulnCount int, ok bool) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", 0, false
	}
	if !strings.EqualFold(asString(doc["bomFormat"]), "CycloneDX") {
		return "", 0, false
	}
	if vulns, exists := doc["vulnerabilities"].([]any); exists {
		vulnCount = len(vulns)
	}
	delete(doc, "serialNumber")
	if meta, isMap := doc["metadata"].(map[string]any); isMap {
		delete(meta, "timestamp")
	}
	canonical, err := json.Marshal(doc)
	if err != nil {
		return "", 0, false
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])[:12], vulnCount, true
}

// SyncDTrackVEXBundles exports per-project CycloneDX VEX JSON from Dependency-Track and attaches it
// to the matching OSCRAT product version, replacing the attachment only when VEX content changes.
func SyncDTrackVEXBundles(cfg Config, oscrat *OscratClient) (attachedCount int, status string) {
	if oscrat == nil || !oscrat.appConfigured() {
		return 0, "skipped_oscrat_not_configured"
	}
	if cfg.DTrackURL == "" || cfg.DTrackAPIKey == "" {
		return 0, "skipped_dtrack_not_configured"
	}
	dtBase := strings.TrimRight(cfg.DTrackURL, "/")
	dtClient := &http.Client{Timeout: 30 * time.Second}

	var projects []dtrackProject
	if _, err := dtrackHTTPGetJSON(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/project?pageSize=100", &projects); err != nil {
		return 0, "dtrack_error_" + err.Error()
	}

	oscrat.mu.Lock()
	defer oscrat.mu.Unlock()

	oscratBase := strings.TrimRight(oscrat.cfg.OscratAPIURL, "/")
	if !oscrat.loggedIn {
		if ls := oscrat.loginWithAutoJoinLocked(oscratBase); ls != "" {
			return 0, ls
		}
	}
	if ts := oscrat.ensureTeamLocked(oscratBase); ts != "" {
		return 0, ts
	}
	slug := url.PathEscape(oscrat.cfg.OscratTeamSlug)

	for _, proj := range projects {
		if proj.UUID == "" || proj.Name == "" || proj.Version == "" {
			continue
		}
		_, vexBytes, err := dtrackHTTPGetBytes(dtClient, dtBase, cfg.DTrackAPIKey, "/api/v1/vex/cyclonedx/project/"+url.PathEscape(proj.UUID))
		if err != nil || len(vexBytes) == 0 {
			continue
		}
		hash12, vulnCount, valid := canonicalVEXFingerprint(vexBytes)
		if !valid {
			continue
		}

		prodSlug := strings.Trim(sanitizeNameRe.ReplaceAllString(proj.Name, "-"), "-")
		verName := strings.Trim(sanitizeVerRe.ReplaceAllString(proj.Version, "-"), "-")
		pid, _, pErr := oscrat.ensureProductLocked(oscratBase, slug, prodSlug, ProductMeta{})
		if pErr != "" || pid == "" {
			continue
		}
		vid, vErr := oscrat.ensureVersionLocked(oscratBase, slug, pid, verName, "")
		if vErr != "" || vid == "" {
			continue
		}

		fileName := prodSlug + "-" + verName + ".vex.cdx.json"
		desc := fmt.Sprintf("Dependency-Track CycloneDX VEX (sha256:%s, %d vulnerabilities)", hash12, vulnCount)
		existing := oscrat.versionAttachmentsInfoLocked(oscratBase, slug, pid, vid)
		if cur, found := existing[fileName]; found {
			if strings.Contains(cur.Description, "sha256:"+hash12) {
				continue
			}
			if cur.ID != "" {
				delPath := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments?id=%s",
					slug, url.PathEscape(pid), url.PathEscape(vid), url.QueryEscape(cur.ID))
				_, _, _ = oscrat.authedJSONLocked(oscratBase, http.MethodDelete, delPath, nil)
			}
		}

		attPath := fmt.Sprintf("/api/teams/%s/products/%s/versions/%s/attachments",
			slug, url.PathEscape(pid), url.PathEscape(vid))
		uCode, _, uErr := oscrat.uploadAttachmentLocked(oscratBase, attPath, fileName, "application/json", desc, "", "", vexBytes)
		if uErr == nil && (uCode == http.StatusOK || uCode == http.StatusCreated) {
			attachedCount++
		}
	}
	return attachedCount, "ok"
}
