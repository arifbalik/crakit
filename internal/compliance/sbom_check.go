package compliance

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SBOMValidationReport summarizes BSI TR-03183-2 / CRA SBOM quality checks.
type SBOMValidationReport struct {
	Format          string   `json:"format"`
	SpecVersion     string   `json:"spec_version"`
	ComponentCount  int      `json:"component_count"`
	BSICompliant    bool     `json:"bsi_tr_03183_2_ready"`
	Errors          []string `json:"errors,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	MissingPURLs    int      `json:"missing_purls"`
	MissingLicenses int      `json:"missing_licenses"`
	MissingHashes   int      `json:"missing_hashes"`
}

// ValidateSBOMJSON checks a CycloneDX or SPDX JSON SBOM against CRA and BSI TR-03183-2 v2.1.0+ rules.
func ValidateSBOMJSON(raw []byte) SBOMValidationReport {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return SBOMValidationReport{
			Format: "unknown",
			Errors: []string{"invalid JSON: " + err.Error()},
		}
	}

	if fmtStr, _ := doc["bomFormat"].(string); strings.EqualFold(fmtStr, "CycloneDX") {
		return validateCycloneDX(doc)
	}
	if spdxVer, _ := doc["spdxVersion"].(string); spdxVer != "" {
		return validateSPDXJSON(doc, spdxVer)
	}
	if _, hasContext := doc["@context"]; hasContext {
		return validateSPDX3JSON(doc)
	}
	return SBOMValidationReport{
		Format: "unknown",
		Errors: []string{"unrecognized SBOM format (expected CycloneDX 1.6+ or SPDX 3.0.1+)"},
	}
}

func validateCycloneDX(doc map[string]any) SBOMValidationReport {
	spec, _ := doc["specVersion"].(string)
	rep := SBOMValidationReport{
		Format:      "CycloneDX",
		SpecVersion: spec,
	}
	if !isVersionAtLeast(spec, 1, 6) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("CycloneDX specVersion %q is below BSI TR-03183-2 v2.1.0 minimum (1.6+)", spec))
	}

	meta, _ := doc["metadata"].(map[string]any)
	if meta == nil {
		rep.Errors = append(rep.Errors, "missing metadata object")
	} else {
		if ts, _ := meta["timestamp"].(string); strings.TrimSpace(ts) == "" {
			rep.Errors = append(rep.Errors, "missing metadata.timestamp")
		}
		if comp, _ := meta["component"].(map[string]any); comp == nil {
			rep.Errors = append(rep.Errors, "missing metadata.component")
		} else {
			if name, _ := comp["name"].(string); strings.TrimSpace(name) == "" {
				rep.Errors = append(rep.Errors, "missing metadata.component.name")
			}
			if ver, _ := comp["version"].(string); strings.TrimSpace(ver) == "" {
				rep.Warnings = append(rep.Warnings, "missing metadata.component.version")
			}
		}
	}

	// BSI TR-03183-2 explicitly forbids embedding mutable vulnerability tracking inside static SBOMs.
	if vulns, ok := doc["vulnerabilities"].([]any); ok && len(vulns) > 0 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("SBOM embeds %d vulnerability entries; BSI TR-03183-2 requires standalone VEX/CSAF documents", len(vulns)))
	}

	comps, _ := doc["components"].([]any)
	rep.ComponentCount = len(comps)
	if len(comps) == 0 {
		rep.Warnings = append(rep.Warnings, "components list is empty")
	}
	for _, item := range comps {
		c, _ := item.(map[string]any)
		if c == nil {
			continue
		}
		if purl, _ := c["purl"].(string); strings.TrimSpace(purl) == "" {
			if cpe, _ := c["cpe"].(string); strings.TrimSpace(cpe) == "" {
				rep.MissingPURLs++
			}
		}
		if lics, _ := c["licenses"].([]any); len(lics) == 0 {
			rep.MissingLicenses++
		}
		if hashes, _ := c["hashes"].([]any); len(hashes) == 0 {
			rep.MissingHashes++
		}
	}
	if rep.MissingPURLs > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d components missing purl/cpe identifier", rep.MissingPURLs))
	}
	if rep.MissingLicenses > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d components missing SPDX license", rep.MissingLicenses))
	}
	if rep.MissingHashes > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d components missing cryptographic hashes", rep.MissingHashes))
	}
	if deps, _ := doc["dependencies"].([]any); len(deps) == 0 {
		rep.Warnings = append(rep.Warnings, "missing dependency graph (dependencies array)")
	}

	rep.BSICompliant = len(rep.Errors) == 0 && isVersionAtLeast(spec, 1, 6) && rep.MissingPURLs == 0
	return rep
}

func validateSPDXJSON(doc map[string]any, spdxVer string) SBOMValidationReport {
	rep := SBOMValidationReport{
		Format:      "SPDX",
		SpecVersion: spdxVer,
	}
	rep.Warnings = append(rep.Warnings, fmt.Sprintf("SPDX %s is below BSI TR-03183-2 v2.1.0 minimum (SPDX 3.0.1+); convert to CycloneDX 1.6+", spdxVer))
	pkgs, _ := doc["packages"].([]any)
	rep.ComponentCount = len(pkgs)
	if len(pkgs) == 0 {
		rep.Errors = append(rep.Errors, "SPDX document has no packages")
	}
	rep.BSICompliant = false
	return rep
}

func validateSPDX3JSON(doc map[string]any) SBOMValidationReport {
	rep := SBOMValidationReport{
		Format:      "SPDX",
		SpecVersion: "3.0.1",
	}
	if graph, ok := doc["@graph"].([]any); ok {
		rep.ComponentCount = len(graph)
	}
	if rep.ComponentCount == 0 {
		rep.Errors = append(rep.Errors, "SPDX 3 @graph is empty")
	}
	rep.BSICompliant = len(rep.Errors) == 0
	return rep
}

func isVersionAtLeast(ver string, wantMaj, wantMin int) bool {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) < 2 {
		return false
	}
	var maj, min int
	_, err1 := fmt.Sscanf(parts[0], "%d", &maj)
	_, err2 := fmt.Sscanf(parts[1], "%d", &min)
	if err1 != nil || err2 != nil {
		return false
	}
	return maj > wantMaj || (maj == wantMaj && min >= wantMin)
}

// BuildOpenVEX generates a standalone OpenVEX v0.2.0 JSON document from version vulnerabilities.
// Keeping vulnerabilities in standalone OpenVEX preserves static SBOM compliance with BSI TR-03183-2.
func BuildOpenVEX(org OrgProfile, prod *Product, ver *ProductVersion) ([]byte, error) {
	author := strings.TrimSpace(org.Name)
	if author == "" {
		author = "crakit"
	}
	now := time.Now().UTC().Format(time.RFC3339)

	keys := make([]string, 0, len(ver.Vulnerabilities))
	for k := range ver.Vulnerabilities {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	statements := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		vr := ver.Vulnerabilities[k]
		if vr == nil {
			continue
		}
		status, justification := mapVEXToOpenVEX(vr.VEXState, vr.VEXJustification, vr.Suppressed)
		subID := vr.PURL
		if subID == "" {
			subID = fmt.Sprintf("pkg:generic/%s@%s", prod.Slug, ver.Version)
		}
		stmt := map[string]any{
			"vulnerability": map[string]any{
				"name": vr.ID,
			},
			"products": []map[string]any{
				{
					"@id": fmt.Sprintf("pkg:generic/%s@%s", prod.Slug, ver.Version),
					"subcomponents": []map[string]any{
						{"@id": subID},
					},
				},
			},
			"status":    status,
			"timestamp": vr.UpdatedAt,
		}
		if justification != "" && status == "not_affected" {
			stmt["justification"] = justification
		}
		if strings.TrimSpace(vr.VEXDetails) != "" {
			stmt["status_notes"] = strings.TrimSpace(vr.VEXDetails)
		}
		if status == "affected" && strings.TrimSpace(vr.Recommendation) != "" {
			stmt["action_statement"] = strings.TrimSpace(vr.Recommendation)
		}
		statements = append(statements, stmt)
	}

	doc := map[string]any{
		"@context":   "https://openvex.dev/ns/v0.2.0",
		"@id":        fmt.Sprintf("urn:crakit:vex:%s:%s:%s", prod.Slug, ver.Version, time.Now().UTC().Format("20060102T150405Z")),
		"author":     author,
		"timestamp":  now,
		"version":    1,
		"statements": statements,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func mapVEXToOpenVEX(state, just string, suppressed bool) (string, string) {
	if suppressed && state == "" {
		return "not_affected", "vulnerable_code_not_in_execute_path"
	}
	st := "under_investigation"
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "not_affected", "false_positive":
		st = "not_affected"
	case "resolved", "resolved_with_pedigree", "fixed":
		st = "fixed"
	case "exploitable", "affected":
		st = "affected"
	case "in_triage", "under_investigation":
		st = "under_investigation"
	}

	j := ""
	switch strings.ToLower(strings.TrimSpace(just)) {
	case "code_not_present", "component_not_present", "vulnerable_code_not_present":
		j = "vulnerable_code_not_present"
	case "code_not_reachable", "vulnerable_code_not_in_execute_path":
		j = "vulnerable_code_not_in_execute_path"
	case "requires_configuration", "requires_dependency", "requires_environment", "vulnerable_code_cannot_be_controlled_by_adversary":
		j = "vulnerable_code_cannot_be_controlled_by_adversary"
	case "protected_at_runtime", "protected_at_perimeter", "protected_by_compiler", "protected_by_mitigating_control", "inline_mitigations_already_exist":
		j = "inline_mitigations_already_exist"
	}
	if st == "not_affected" && j == "" {
		j = "vulnerable_code_not_in_execute_path"
	}
	return st, j
}
