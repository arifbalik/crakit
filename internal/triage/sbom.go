package triage

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SBOMMetadata holds factual product/release metadata extracted from CycloneDX JSON or XML SBOMs.
type SBOMMetadata struct {
	Format         string
	SpecVersion    string
	Timestamp      string
	ComponentName  string
	ComponentType  string
	ComponentDesc  string
	Supplier       string
	Licenses       []string
	Tools          []string
	ComponentCount int
}

type cdxOrgJSON struct {
	Name string `json:"name"`
}

type cdxToolJSON struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cdxLicenseEntryJSON struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxComponentJSON struct {
	BOMRef      string                `json:"bom-ref"`
	Type        string                `json:"type"`
	Supplier    *cdxOrgJSON           `json:"supplier"`
	Author      string                `json:"author"`
	Publisher   string                `json:"publisher"`
	Group       string                `json:"group"`
	Name        string                `json:"name"`
	Version     string                `json:"version"`
	Description string                `json:"description"`
	Licenses    []cdxLicenseEntryJSON `json:"licenses"`
	CPE         string                `json:"cpe"`
	PURL        string                `json:"purl"`
}

type cdxBOMJSON struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     *struct {
		Timestamp string            `json:"timestamp"`
		Tools     json.RawMessage   `json:"tools"`
		Component *cdxComponentJSON `json:"component"`
		Supplier  *cdxOrgJSON       `json:"supplier"`
	} `json:"metadata"`
	Components []cdxComponentJSON `json:"components"`
}

func parseCDXToolsRaw(raw json.RawMessage) []cdxToolJSON {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '[' {
		var list []cdxToolJSON
		if json.Unmarshal(trimmed, &list) == nil {
			return list
		}
		return nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			Components []struct {
				Author  string `json:"author"`
				Group   string `json:"group"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"components"`
			Services []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"services"`
		}
		if json.Unmarshal(trimmed, &obj) == nil {
			out := make([]cdxToolJSON, 0, len(obj.Components)+len(obj.Services))
			for _, c := range obj.Components {
				if c.Name == "" {
					continue
				}
				vendor := c.Author
				if vendor == "" {
					vendor = c.Group
				}
				out = append(out, cdxToolJSON{Vendor: vendor, Name: c.Name, Version: c.Version})
			}
			for _, s := range obj.Services {
				if s.Name == "" {
					continue
				}
				out = append(out, cdxToolJSON{Name: s.Name, Version: s.Version})
			}
			return out
		}
	}
	return nil
}

func formatToolLabel(t cdxToolJSON) string {
	name := strings.TrimSpace(t.Name)
	if name == "" {
		return ""
	}
	ver := strings.TrimSpace(t.Version)
	if ver != "" {
		return name + " " + ver
	}
	return name
}

func appendUniqueString(dst []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return dst
	}
	for _, existing := range dst {
		if strings.EqualFold(existing, val) {
			return dst
		}
	}
	return append(dst, val)
}

func isXMLBytes(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '<'
}

// CycloneDX XML structs ordered per CycloneDX 1.5 XSD for syft convert compatibility.
type cdxBOMXML struct {
	XMLName      xml.Name          `xml:"bom"`
	Xmlns        string            `xml:"xmlns,attr"`
	SerialNumber string            `xml:"serialNumber,attr,omitempty"`
	Version      int               `xml:"version,attr"`
	Metadata     *cdxMetadataXML   `xml:"metadata,omitempty"`
	Components   *cdxComponentsXML `xml:"components,omitempty"`
}

type cdxMetadataXML struct {
	Timestamp string           `xml:"timestamp,omitempty"`
	Tools     *cdxToolsXML     `xml:"tools,omitempty"`
	Component *cdxComponentXML `xml:"component,omitempty"`
	Supplier  *cdxOrgXML       `xml:"supplier,omitempty"`
}

type cdxToolsXML struct {
	Tools []cdxToolXML `xml:"tool,omitempty"`
}

type cdxToolXML struct {
	Vendor  string `xml:"vendor,omitempty"`
	Name    string `xml:"name,omitempty"`
	Version string `xml:"version,omitempty"`
}

type cdxOrgXML struct {
	Name string `xml:"name,omitempty"`
}

type cdxComponentsXML struct {
	Components []cdxComponentXML `xml:"component,omitempty"`
}

type cdxComponentXML struct {
	Type        string          `xml:"type,attr"`
	BOMRef      string          `xml:"bom-ref,attr,omitempty"`
	Supplier    *cdxOrgXML      `xml:"supplier,omitempty"`
	Publisher   string          `xml:"publisher,omitempty"`
	Group       string          `xml:"group,omitempty"`
	Name        string          `xml:"name"`
	Version     string          `xml:"version,omitempty"`
	Description string          `xml:"description,omitempty"`
	Licenses    *cdxLicensesXML `xml:"licenses,omitempty"`
	CPE         string          `xml:"cpe,omitempty"`
	PURL        string          `xml:"purl,omitempty"`
}

type cdxLicensesXML struct {
	Licenses    []cdxLicenseXML `xml:"license,omitempty"`
	Expressions []string        `xml:"expression,omitempty"`
}

type cdxLicenseXML struct {
	ID   string `xml:"id,omitempty"`
	Name string `xml:"name,omitempty"`
}

func convertCDXComponentToXML(c cdxComponentJSON, defaultType string) cdxComponentXML {
	ctype := strings.TrimSpace(c.Type)
	if ctype == "" {
		ctype = defaultType
	}
	out := cdxComponentXML{
		Type:        ctype,
		BOMRef:      strings.TrimSpace(c.BOMRef),
		Publisher:   strings.TrimSpace(c.Publisher),
		Group:       strings.TrimSpace(c.Group),
		Name:        strings.TrimSpace(c.Name),
		Version:     strings.TrimSpace(c.Version),
		Description: strings.TrimSpace(c.Description),
		CPE:         strings.TrimSpace(c.CPE),
		PURL:        strings.TrimSpace(c.PURL),
	}
	if c.Supplier != nil && strings.TrimSpace(c.Supplier.Name) != "" {
		out.Supplier = &cdxOrgXML{Name: strings.TrimSpace(c.Supplier.Name)}
	}
	if len(c.Licenses) > 0 {
		lics := &cdxLicensesXML{}
		for _, entry := range c.Licenses {
			if expr := strings.TrimSpace(entry.Expression); expr != "" {
				lics.Expressions = append(lics.Expressions, expr)
				continue
			}
			if entry.License != nil {
				id := strings.TrimSpace(entry.License.ID)
				name := strings.TrimSpace(entry.License.Name)
				if id != "" {
					lics.Licenses = append(lics.Licenses, cdxLicenseXML{ID: id})
				} else if name != "" {
					lics.Licenses = append(lics.Licenses, cdxLicenseXML{Name: name})
				}
			}
		}
		if len(lics.Licenses) > 0 || len(lics.Expressions) > 0 {
			out.Licenses = lics
		}
	}
	return out
}

// cyclonedxJSONToXML converts a CycloneDX 1.4/1.5/1.6 JSON document into CycloneDX 1.5 XML
// for OSCRAT's /sbom-reports/import endpoint (which requires XML and processes it via syft convert).
func cyclonedxJSONToXML(raw []byte) ([]byte, error) {
	var bom cdxBOMJSON
	if err := json.Unmarshal(raw, &bom); err != nil {
		return nil, fmt.Errorf("parse CycloneDX JSON: %w", err)
	}
	if bom.BOMFormat != "" && !strings.EqualFold(bom.BOMFormat, "CycloneDX") {
		return nil, fmt.Errorf("unsupported bomFormat %q", bom.BOMFormat)
	}
	if bom.BOMFormat == "" && bom.Metadata == nil && len(bom.Components) == 0 {
		return nil, errors.New("JSON document is not a CycloneDX SBOM")
	}

	ver := bom.Version
	if ver <= 0 {
		ver = 1
	}
	doc := cdxBOMXML{
		Xmlns:        "http://cyclonedx.org/schema/bom/1.5",
		SerialNumber: strings.TrimSpace(bom.SerialNumber),
		Version:      ver,
	}

	if bom.Metadata != nil {
		meta := &cdxMetadataXML{
			Timestamp: strings.TrimSpace(bom.Metadata.Timestamp),
		}
		tools := parseCDXToolsRaw(bom.Metadata.Tools)
		if len(tools) > 0 {
			tx := &cdxToolsXML{}
			for _, t := range tools {
				if strings.TrimSpace(t.Name) == "" {
					continue
				}
				tx.Tools = append(tx.Tools, cdxToolXML{
					Vendor:  strings.TrimSpace(t.Vendor),
					Name:    strings.TrimSpace(t.Name),
					Version: strings.TrimSpace(t.Version),
				})
			}
			if len(tx.Tools) > 0 {
				meta.Tools = tx
			}
		}
		if bom.Metadata.Component != nil && strings.TrimSpace(bom.Metadata.Component.Name) != "" {
			mc := convertCDXComponentToXML(*bom.Metadata.Component, "application")
			meta.Component = &mc
		}
		if bom.Metadata.Supplier != nil && strings.TrimSpace(bom.Metadata.Supplier.Name) != "" {
			meta.Supplier = &cdxOrgXML{Name: strings.TrimSpace(bom.Metadata.Supplier.Name)}
		}
		if meta.Timestamp != "" || meta.Tools != nil || meta.Component != nil || meta.Supplier != nil {
			doc.Metadata = meta
		}
	}

	if len(bom.Components) > 0 {
		comps := make([]cdxComponentXML, 0, len(bom.Components))
		for _, c := range bom.Components {
			if strings.TrimSpace(c.Name) == "" {
				continue
			}
			comps = append(comps, convertCDXComponentToXML(c, "library"))
		}
		if len(comps) > 0 {
			doc.Components = &cdxComponentsXML{Components: comps}
		}
	}

	encoded, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal CycloneDX XML: %w", err)
	}
	var out bytes.Buffer
	out.WriteString(xml.Header)
	out.Write(encoded)
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func extractSBOMMetadataFromBytes(raw []byte) SBOMMetadata {
	var meta SBOMMetadata
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return meta
	}

	if trimmed[0] == '{' {
		var bom cdxBOMJSON
		if json.Unmarshal(trimmed, &bom) != nil {
			return meta
		}
		if bom.BOMFormat != "" && !strings.EqualFold(bom.BOMFormat, "CycloneDX") {
			return meta
		}
		if bom.BOMFormat != "" {
			meta.Format = bom.BOMFormat
		} else {
			meta.Format = "CycloneDX"
		}
		meta.SpecVersion = strings.TrimSpace(bom.SpecVersion)
		meta.ComponentCount = len(bom.Components)
		if bom.Metadata != nil {
			meta.Timestamp = strings.TrimSpace(bom.Metadata.Timestamp)
			if bom.Metadata.Supplier != nil {
				meta.Supplier = strings.TrimSpace(bom.Metadata.Supplier.Name)
			}
			for _, t := range parseCDXToolsRaw(bom.Metadata.Tools) {
				meta.Tools = appendUniqueString(meta.Tools, formatToolLabel(t))
			}
			if mc := bom.Metadata.Component; mc != nil {
				meta.ComponentName = strings.TrimSpace(mc.Name)
				meta.ComponentType = strings.TrimSpace(mc.Type)
				meta.ComponentDesc = strings.TrimSpace(mc.Description)
				if mc.Supplier != nil && strings.TrimSpace(mc.Supplier.Name) != "" {
					meta.Supplier = strings.TrimSpace(mc.Supplier.Name)
				} else if meta.Supplier == "" && strings.TrimSpace(mc.Publisher) != "" {
					meta.Supplier = strings.TrimSpace(mc.Publisher)
				}
				for _, lic := range mc.Licenses {
					if lic.Expression != "" {
						meta.Licenses = appendUniqueString(meta.Licenses, lic.Expression)
					} else if lic.License != nil {
						if lic.License.ID != "" {
							meta.Licenses = appendUniqueString(meta.Licenses, lic.License.ID)
						} else if lic.License.Name != "" {
							meta.Licenses = appendUniqueString(meta.Licenses, lic.License.Name)
						}
					}
				}
			}
		}
		return meta
	}

	if trimmed[0] == '<' {
		var bom cdxBOMXML
		if xml.Unmarshal(trimmed, &bom) != nil {
			return meta
		}
		meta.Format = "CycloneDX"
		if idx := strings.LastIndex(bom.Xmlns, "/"); idx >= 0 && idx+1 < len(bom.Xmlns) {
			meta.SpecVersion = bom.Xmlns[idx+1:]
		}
		if bom.Components != nil {
			meta.ComponentCount = len(bom.Components.Components)
		}
		if bom.Metadata != nil {
			meta.Timestamp = strings.TrimSpace(bom.Metadata.Timestamp)
			if bom.Metadata.Supplier != nil {
				meta.Supplier = strings.TrimSpace(bom.Metadata.Supplier.Name)
			}
			if bom.Metadata.Tools != nil {
				for _, t := range bom.Metadata.Tools.Tools {
					meta.Tools = appendUniqueString(meta.Tools, formatToolLabel(cdxToolJSON(t)))
				}
			}
			if mc := bom.Metadata.Component; mc != nil {
				meta.ComponentName = strings.TrimSpace(mc.Name)
				meta.ComponentType = strings.TrimSpace(mc.Type)
				meta.ComponentDesc = strings.TrimSpace(mc.Description)
				if mc.Supplier != nil && strings.TrimSpace(mc.Supplier.Name) != "" {
					meta.Supplier = strings.TrimSpace(mc.Supplier.Name)
				} else if meta.Supplier == "" && strings.TrimSpace(mc.Publisher) != "" {
					meta.Supplier = strings.TrimSpace(mc.Publisher)
				}
				if mc.Licenses != nil {
					for _, expr := range mc.Licenses.Expressions {
						meta.Licenses = appendUniqueString(meta.Licenses, expr)
					}
					for _, lic := range mc.Licenses.Licenses {
						if lic.ID != "" {
							meta.Licenses = appendUniqueString(meta.Licenses, lic.ID)
						} else if lic.Name != "" {
							meta.Licenses = appendUniqueString(meta.Licenses, lic.Name)
						}
					}
				}
			}
		}
	}
	return meta
}

func extractSBOMMetadataFromFiles(files []uploadedFile) SBOMMetadata {
	var merged SBOMMetadata
	for _, f := range files {
		raw, err := os.ReadFile(f.path)
		if err != nil || len(raw) == 0 {
			continue
		}
		m := extractSBOMMetadataFromBytes(raw)
		if m.Format == "" {
			continue
		}
		if merged.Format == "" {
			merged.Format = m.Format
		}
		if merged.SpecVersion == "" {
			merged.SpecVersion = m.SpecVersion
		}
		if merged.Timestamp == "" {
			merged.Timestamp = m.Timestamp
		}
		if merged.ComponentName == "" {
			merged.ComponentName = m.ComponentName
		}
		if merged.ComponentType == "" {
			merged.ComponentType = m.ComponentType
		}
		if merged.ComponentDesc == "" {
			merged.ComponentDesc = m.ComponentDesc
		}
		if merged.Supplier == "" {
			merged.Supplier = m.Supplier
		}
		for _, lic := range m.Licenses {
			merged.Licenses = appendUniqueString(merged.Licenses, lic)
		}
		for _, tool := range m.Tools {
			merged.Tools = appendUniqueString(merged.Tools, tool)
		}
		merged.ComponentCount += m.ComponentCount
	}
	return merged
}
