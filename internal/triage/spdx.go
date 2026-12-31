package triage

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type cdxLicense struct {
	License    *cdxLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type cdxLicenseID struct {
	ID string `json:"id"`
}

type cdxComponent struct {
	BOMRef   string       `json:"bom-ref,omitempty"`
	Type     string       `json:"type"`
	Name     string       `json:"name"`
	Version  string       `json:"version"`
	PURL     string       `json:"purl,omitempty"`
	CPE      string       `json:"cpe,omitempty"`
	Licenses []cdxLicense `json:"licenses,omitempty"`
}

func randomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func isSPDXFile(f uploadedFile) bool {
	lower := strings.ToLower(f.name)
	if strings.HasSuffix(lower, ".spdx") || strings.HasSuffix(lower, ".spdx.json") {
		return true
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return false
	}
	head := strings.TrimSpace(string(raw))
	if len(head) > 256 {
		head = head[:256]
	}
	return strings.HasPrefix(head, "SPDXVersion:") || strings.Contains(head, `"spdxVersion"`)
}

func makeCDXLicense(lic string) []cdxLicense {
	lic = strings.TrimSpace(lic)
	if lic == "" || lic == "NOASSERTION" || lic == "NONE" {
		return nil
	}
	if strings.ContainsAny(lic, " ()") {
		return []cdxLicense{{Expression: lic}}
	}
	return []cdxLicense{{License: &cdxLicenseID{ID: lic}}}
}

func appendSPDXComponent(seen map[string]bool, out *[]cdxComponent, name, version, lic, purl, cpe string) {
	name = strings.TrimSpace(name)
	version = strings.TrimSpace(version)
	if name == "" || version == "" || version == "unknown" || version == "NOASSERTION" {
		return
	}
	norm := strings.TrimSuffix(name, "-sources")
	key := norm + "\x00" + version
	if seen[key] {
		return
	}
	seen[key] = true

	comp := cdxComponent{
		Type:     "library",
		Name:     norm,
		Version:  version,
		PURL:     purl,
		CPE:      cpe,
		Licenses: makeCDXLicense(lic),
	}
	switch norm {
	case "zephyr":
		comp.Type = "operating-system"
		if comp.PURL == "" {
			comp.PURL = "pkg:github/zephyrproject-rtos/zephyr@v" + strings.TrimPrefix(version, "v")
		}
		if comp.CPE == "" {
			comp.CPE = fmt.Sprintf("cpe:2.3:o:zephyrproject:zephyr:%s:*:*:*:*:*:*:*", strings.TrimPrefix(version, "v"))
		}
		if len(comp.Licenses) == 0 {
			comp.Licenses = []cdxLicense{{License: &cdxLicenseID{ID: "Apache-2.0"}}}
		}
	case "hal-espressif", "hal_espressif":
		comp.Name = "hal_espressif"
		if comp.PURL == "" {
			comp.PURL = "pkg:github/zephyrproject-rtos/hal_espressif@" + version
		}
		if len(comp.Licenses) == 0 {
			comp.Licenses = []cdxLicense{{License: &cdxLicenseID{ID: "Apache-2.0"}}}
		}
	default:
		if comp.PURL == "" {
			comp.PURL = fmt.Sprintf("pkg:generic/%s@%s", norm, version)
		}
	}
	*out = append(*out, comp)
}

type spdxDocMeta struct {
	created  string
	supplier string
	comment  string
	tools    []string
}

func parseSPDXCreator(creator string, meta *spdxDocMeta) {
	c := strings.TrimSpace(creator)
	switch {
	case strings.HasPrefix(c, "Organization:"):
		org := strings.TrimSpace(strings.TrimPrefix(c, "Organization:"))
		if idx := strings.Index(org, "("); idx > 0 {
			org = strings.TrimSpace(org[:idx])
		}
		if org != "" && meta.supplier == "" {
			meta.supplier = org
		}
	case strings.HasPrefix(c, "Tool:"):
		tool := strings.TrimSpace(strings.TrimPrefix(c, "Tool:"))
		if tool != "" {
			meta.tools = appendUniqueString(meta.tools, tool)
		}
	}
}

func parseSPDXTagValue(raw []byte, seen map[string]bool, out *[]cdxComponent, meta *spdxDocMeta) {
	var name, version, lic, purl, cpe string
	flush := func() {
		appendSPDXComponent(seen, out, name, version, lic, purl, cpe)
		name, version, lic, purl, cpe = "", "", "", "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Created:") && meta.created == "":
			meta.created = strings.TrimSpace(strings.TrimPrefix(line, "Created:"))
		case strings.HasPrefix(line, "Creator:"):
			parseSPDXCreator(strings.TrimPrefix(line, "Creator:"), meta)
		case strings.HasPrefix(line, "DocumentComment:") && meta.comment == "":
			c := strings.TrimSpace(strings.TrimPrefix(line, "DocumentComment:"))
			c = strings.TrimPrefix(strings.TrimSuffix(c, "</text>"), "<text>")
			meta.comment = strings.TrimSpace(c)
		case strings.HasPrefix(line, "PackageName:"):
			flush()
			name = strings.TrimSpace(strings.TrimPrefix(line, "PackageName:"))
		case strings.HasPrefix(line, "PackageVersion:"):
			version = strings.TrimSpace(strings.TrimPrefix(line, "PackageVersion:"))
		case strings.HasPrefix(line, "PackageLicenseConcluded:"):
			lic = strings.TrimSpace(strings.TrimPrefix(line, "PackageLicenseConcluded:"))
		case strings.HasPrefix(line, "PackageLicenseDeclared:") && (lic == "" || lic == "NOASSERTION"):
			lic = strings.TrimSpace(strings.TrimPrefix(line, "PackageLicenseDeclared:"))
		case strings.HasPrefix(line, "ExternalRef:"):
			rest := strings.TrimSpace(strings.TrimPrefix(line, "ExternalRef:"))
			fields := strings.Fields(rest)
			if len(fields) >= 3 {
				switch fields[1] {
				case "purl":
					purl = fields[2]
				case "cpe23Type":
					cpe = fields[2]
				}
			}
		}
	}
	flush()
}

func parseSPDXJSON(raw []byte, seen map[string]bool, out *[]cdxComponent, meta *spdxDocMeta) error {
	var doc struct {
		SPDXVersion  string `json:"spdxVersion"`
		Comment      string `json:"comment"`
		CreationInfo struct {
			Created  string   `json:"created"`
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		Packages []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			ExternalRefs     []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.SPDXVersion == "" {
		return fmt.Errorf("not an SPDX JSON document")
	}
	if meta.created == "" {
		meta.created = strings.TrimSpace(doc.CreationInfo.Created)
	}
	if meta.comment == "" {
		meta.comment = strings.TrimSpace(doc.Comment)
	}
	for _, c := range doc.CreationInfo.Creators {
		parseSPDXCreator(c, meta)
	}
	for _, p := range doc.Packages {
		lic := p.LicenseConcluded
		if lic == "" || lic == "NOASSERTION" {
			lic = p.LicenseDeclared
		}
		var purl, cpe string
		for _, ref := range p.ExternalRefs {
			switch ref.ReferenceType {
			case "purl":
				purl = ref.ReferenceLocator
			case "cpe23Type":
				cpe = ref.ReferenceLocator
			}
		}
		appendSPDXComponent(seen, out, p.Name, p.VersionInfo, lic, purl, cpe)
	}
	return nil
}

// convertSPDXFilesToCycloneDX merges one or more SPDX tag-value or JSON files into
// a single temporary CycloneDX 1.6 JSON file aligned with BSI TR-03183-2 and Dependency-Track v5.
func convertSPDXFilesToCycloneDX(product, version string, spdxFiles []uploadedFile) (uploadedFile, error) {
	seen := map[string]bool{}
	var components []cdxComponent
	var docMeta spdxDocMeta
	for _, sf := range spdxFiles {
		raw, err := os.ReadFile(sf.path)
		if err != nil {
			return uploadedFile{}, err
		}
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, "{") {
			if err := parseSPDXJSON(raw, seen, &components, &docMeta); err != nil {
				return uploadedFile{}, fmt.Errorf("parse SPDX JSON %s: %w", sf.name, err)
			}
		} else {
			parseSPDXTagValue(raw, seen, &components, &docMeta)
		}
	}

	ts := docMeta.created
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	rootRef := fmt.Sprintf("pkg:generic/%s@%s", product, version)
	depRefs := make([]string, 0, len(components))
	for i := range components {
		ref := components[i].PURL
		if ref == "" {
			ref = fmt.Sprintf("pkg:generic/%s@%s", components[i].Name, components[i].Version)
		}
		components[i].BOMRef = ref
		depRefs = append(depRefs, ref)
	}
	metaComp := map[string]any{
		"bom-ref": rootRef,
		"type":    "firmware",
		"name":    product,
		"version": version,
		"purl":    rootRef,
	}
	if docMeta.comment != "" {
		metaComp["description"] = docMeta.comment
	}
	if docMeta.supplier != "" {
		metaComp["supplier"] = map[string]string{"name": docMeta.supplier}
	}
	metaObj := map[string]any{
		"timestamp": ts,
		"component": metaComp,
	}
	if docMeta.supplier != "" {
		metaObj["supplier"] = map[string]string{"name": docMeta.supplier}
	}
	if len(docMeta.tools) > 0 {
		tools := make([]map[string]string, 0, len(docMeta.tools))
		for _, t := range docMeta.tools {
			tools = append(tools, map[string]string{"name": t})
		}
		metaObj["tools"] = tools
	}

	dependencies := []map[string]any{
		{
			"ref":       rootRef,
			"dependsOn": depRefs,
		},
	}

	bom := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + randomUUIDv4(),
		"version":      1,
		"metadata":     metaObj,
		"components":   components,
		"dependencies": dependencies,
	}
	raw, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return uploadedFile{}, err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp("", "crakit-spdx-cdx-*.cdx.json")
	if err != nil {
		return uploadedFile{}, err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return uploadedFile{}, err
	}
	_ = tmp.Close()
	return uploadedFile{
		field: "sbom",
		name:  filepath.Base(product) + ".cdx.json",
		path:  tmp.Name(),
		size:  int64(len(raw)),
	}, nil
}
