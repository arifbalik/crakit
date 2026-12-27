package cli

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

var (
	statusMap = map[string]string{
		"not_affected":        "not_affected",
		"affected":            "exploitable",
		"fixed":               "resolved",
		"under_investigation": "in_triage",
	}
	justMap = map[string]string{
		"component_not_present":                             "code_not_present",
		"vulnerable_code_not_present":                       "code_not_present",
		"vulnerable_code_not_in_execute_path":               "code_not_reachable",
		"vulnerable_code_cannot_be_controlled_by_adversary": "requires_configuration",
		"inline_mitigations_already_exist":                  "protected_at_runtime",
	}
)

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func ConvertOpenVEXToCDX(inPath, outPath string) error {
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	var vex struct {
		Author     string `json:"author"`
		Timestamp  string `json:"timestamp"`
		Statements []struct {
			Vulnerability struct {
				Name string `json:"name"`
				ID   string `json:"@id"`
			} `json:"vulnerability"`
			Status          string `json:"status"`
			Justification   string `json:"justification"`
			ImpactStatement string `json:"impact_statement"`
			ActionStatement string `json:"action_statement"`
			StatusNotes     string `json:"status_notes"`
			Products        []struct {
				ID          string `json:"@id"`
				Identifiers struct {
					PURL string `json:"purl"`
				} `json:"identifiers"`
				Subcomponents []struct {
					ID          string `json:"@id"`
					Identifiers struct {
						PURL string `json:"purl"`
					} `json:"identifiers"`
				} `json:"subcomponents"`
			} `json:"products"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(raw, &vex); err != nil {
		return err
	}

	var vulns []map[string]any
	for _, st := range vex.Statements {
		vid := st.Vulnerability.Name
		if vid == "" {
			vid = st.Vulnerability.ID
		}
		if vid == "" {
			continue
		}
		state := statusMap[st.Status]
		if state == "" {
			state = "in_triage"
		}
		analysis := map[string]any{"state": state}
		if j := justMap[st.Justification]; j != "" {
			analysis["justification"] = j
		}
		var detailParts []string
		for _, p := range []string{st.ImpactStatement, st.ActionStatement, st.StatusNotes} {
			if p = strings.TrimSpace(p); p != "" {
				detailParts = append(detailParts, p)
			}
		}
		if len(detailParts) > 0 {
			analysis["detail"] = strings.Join(detailParts, " ")
		}

		var affects []map[string]string
		for _, prod := range st.Products {
			for _, sub := range prod.Subcomponents {
				ref := sub.Identifiers.PURL
				if ref == "" {
					ref = sub.ID
				}
				if ref != "" {
					affects = append(affects, map[string]string{"ref": ref})
				}
			}
			if len(prod.Subcomponents) == 0 {
				ref := prod.Identifiers.PURL
				if ref == "" {
					ref = prod.ID
				}
				if ref != "" {
					affects = append(affects, map[string]string{"ref": ref})
				}
			}
		}
		entry := map[string]any{"id": vid, "analysis": analysis}
		if len(affects) > 0 {
			entry["affects"] = affects
		}
		vulns = append(vulns, entry)
	}

	ts := vex.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	author := vex.Author
	if author == "" {
		author = "crakit"
	}
	cdx := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": "urn:uuid:" + newUUIDv4(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": ts,
			"authors":   []map[string]string{{"name": author}},
		},
		"vulnerabilities": vulns,
	}
	out, err := json.MarshalIndent(cdx, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("Converted %d OpenVEX statement(s) -> %s\n", len(vulns), outPath)
	return nil
}
