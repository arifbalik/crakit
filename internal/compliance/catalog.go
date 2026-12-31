package compliance

import (
	"embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed catalogs/*.json
var catalogFS embed.FS

// Catalog represents a CRA compliance requirement catalog (org, product/version, or Annex VII).
type Catalog struct {
	ID            string        `json:"id"`
	Title         string        `json:"title"`
	Scope         string        `json:"scope"` // "org" or "version"
	Role          string        `json:"role"`
	Regulation    string        `json:"regulation"`
	SourceLicense string        `json:"source_license"`
	Areas         []CatalogArea `json:"areas"`
}

// CatalogArea groups related CRA requirements.
type CatalogArea struct {
	ID           int                  `json:"id"`
	Name         string               `json:"name"`
	Type         string               `json:"type"` // "questionnaire" or "checklist"
	Requirements []CatalogRequirement `json:"requirements"`
}

// CatalogRequirement is a single traceable CRA obligation or technical documentation item.
type CatalogRequirement struct {
	ID           string            `json:"id"`
	Requirement  string            `json:"requirement"`
	CRAReference string            `json:"cra_reference"`
	Section      string            `json:"section,omitempty"`
	Hint         string            `json:"hint,omitempty"`
	Questions    []CatalogQuestion `json:"questions,omitempty"`
}

// CatalogQuestion is an evaluation prompt for a CRA requirement.
type CatalogQuestion struct {
	ID               string `json:"id"`
	Text             string `json:"text"`
	AnswerType       string `json:"answer_type"`
	EvidenceRequired bool   `json:"evidence_required,omitempty"`
}

var (
	catalogOnce     sync.Once
	loadedCatalogs  map[string]*Catalog
	catalogLoadErr  error
	catalogOrderIDs = []string{"org_manufacturer", "version_manufacturer", "annex_vii_tech_doc"}
)

func loadCatalogs() (map[string]*Catalog, error) {
	catalogOnce.Do(func() {
		loadedCatalogs = make(map[string]*Catalog, len(catalogOrderIDs))
		for _, id := range catalogOrderIDs {
			raw, err := catalogFS.ReadFile("catalogs/" + id + ".json")
			if err != nil {
				catalogLoadErr = fmt.Errorf("read embedded catalog %s: %w", id, err)
				return
			}
			var c Catalog
			if err := json.Unmarshal(raw, &c); err != nil {
				catalogLoadErr = fmt.Errorf("parse embedded catalog %s: %w", id, err)
				return
			}
			loadedCatalogs[id] = &c
		}
	})
	return loadedCatalogs, catalogLoadErr
}

// Catalogs returns all embedded CRA catalogs in deterministic order.
func Catalogs() ([]*Catalog, error) {
	m, err := loadCatalogs()
	if err != nil {
		return nil, err
	}
	out := make([]*Catalog, 0, len(catalogOrderIDs))
	for _, id := range catalogOrderIDs {
		out = append(out, m[id])
	}
	return out, nil
}

// GetCatalog returns an embedded CRA catalog by ID.
func GetCatalog(id string) (*Catalog, error) {
	m, err := loadCatalogs()
	if err != nil {
		return nil, err
	}
	c, ok := m[id]
	if !ok {
		return nil, fmt.Errorf("unknown compliance catalog %q", id)
	}
	return c, nil
}

// RequirementCount returns the total number of requirements across all areas in c.
func (c *Catalog) RequirementCount() int {
	n := 0
	for _, a := range c.Areas {
		n += len(a.Requirements)
	}
	return n
}

// FindRequirement looks up a requirement by reqId in c.
func (c *Catalog) FindRequirement(reqID string) (*CatalogRequirement, bool) {
	for i := range c.Areas {
		for j := range c.Areas[i].Requirements {
			if c.Areas[i].Requirements[j].ID == reqID {
				return &c.Areas[i].Requirements[j], true
			}
		}
	}
	return nil, false
}
