package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	StatusNotEvaluated = "not_evaluated"
	StatusInEvaluation = "in_evaluation"
	StatusCompliant    = "compliant"
	StatusPartial      = "partial"
	StatusNotCompliant = "not_compliant"
	StatusNA           = "not_applicable"
)

var (
	validAssessmentStatuses = map[string]bool{
		StatusNotEvaluated: true,
		StatusInEvaluation: true,
		StatusCompliant:    true,
		StatusPartial:      true,
		StatusNotCompliant: true,
		StatusNA:           true,
	}
	validProductTypes = map[string]bool{
		"CONNECTED_DEVICE":       true,
		"IOT_DEVICE":             true,
		"SMART_HOME_DEVICE":      true,
		"WEARABLE_DEVICE":        true,
		"INDUSTRIAL_DEVICE":      true,
		"SECURITY_HARDWARE":      true,
		"APPLICATION_SOFTWARE":   true,
		"SYSTEM_SOFTWARE":        true,
		"SECURITY_SOFTWARE":      true,
		"EMBEDDED_SOFTWARE":      true,
		"FIRMWARE":               true,
		"HARDWARE_WITH_SOFTWARE": true,
		"REMOTE_DATA_PROCESSING": true,
	}
	validProductCategories = map[string]bool{
		"DEFAULT":            true,
		"IMPORTANT_CLASS_I":  true,
		"IMPORTANT_CLASS_II": true,
		"CRITICAL":           true,
	}
	safeSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
)

// IsValidProductType reports whether t is a supported CRA product type.
func IsValidProductType(t string) bool {
	return validProductTypes[strings.TrimSpace(t)]
}

// IsValidProductCategory reports whether c is a supported CRA product category.
func IsValidProductCategory(c string) bool {
	return validProductCategories[strings.TrimSpace(c)]
}

// IsValidAssessmentStatus reports whether s is a supported requirement assessment status.
func IsValidAssessmentStatus(s string) bool {
	return validAssessmentStatuses[strings.TrimSpace(s)]
}

func validateSegment(seg, label string) error {
	seg = strings.TrimSpace(seg)
	if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) || !safeSegmentRe.MatchString(seg) {
		return fmt.Errorf("invalid %s %q", label, seg)
	}
	return nil
}

// OrgProfile stores manufacturer metadata for Annex V, Annex VI, Annex VII, and ENISA SRP outputs.
type OrgProfile struct {
	Name                 string `json:"name"`
	Slug                 string `json:"slug"`
	Role                 string `json:"role"`
	PostalAddress        string `json:"postal_address"`
	ContactEmail         string `json:"contact_email"`
	CoordinatingCSIRT    string `json:"coordinating_csirt,omitempty"`
	AuthorizedRepName    string `json:"authorized_rep_name,omitempty"`
	AuthorizedRepAddress string `json:"authorized_rep_address,omitempty"`
	FullDoCBaseURL       string `json:"full_doc_base_url,omitempty"`
	UpdatedAt            string `json:"updated_at,omitempty"`
}

// SigningEvidence captures OpenBao Transit or offline signing key metadata for a release.
type SigningEvidence struct {
	Key           string `json:"key,omitempty"`
	KeyType       string `json:"key_type,omitempty"`
	KeyVersion    int    `json:"key_version,omitempty"`
	KeyHashSHA256 string `json:"key_hash_sha256,omitempty"`
	Algorithm     string `json:"algorithm,omitempty"`
	PublicKeyPEM  string `json:"public_key_pem,omitempty"`
}

// ArtifactRecord tracks an ingested release file and its SHA-256 digest.
type ArtifactRecord struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	SizeBytes  int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	ArchiveURI string `json:"archive_uri,omitempty"`
}

// VulnRecord stores normalized Dependency-Track / triage vulnerability state for a product version.
type VulnRecord struct {
	ID                string   `json:"id"`
	PURL              string   `json:"purl"`
	CVSS              *float64 `json:"cvss,omitempty"`
	EPSS              *float64 `json:"epss,omitempty"`
	KEV               bool     `json:"kev,omitempty"`
	ActivelyExploited bool     `json:"actively_exploited,omitempty"`
	AffectedVendor    string   `json:"affected_vendor,omitempty"`
	PatchedVersion    string   `json:"patched_version,omitempty"`
	Recommendation    string   `json:"recommendation,omitempty"`
	References        []string `json:"references,omitempty"`
	VEXState          string   `json:"vex_state,omitempty"`
	VEXJustification  string   `json:"vex_justification,omitempty"`
	VEXDetails        string   `json:"vex_details,omitempty"`
	Suppressed        bool     `json:"suppressed,omitempty"`
	Source            string   `json:"source,omitempty"`
	DetectedAt        string   `json:"detected_at,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

// RequirementResponse stores evaluation state for a single CRA catalog requirement.
type RequirementResponse struct {
	RequirementID string          `json:"requirement_id"`
	Status        string          `json:"status"`
	Notes         string          `json:"notes,omitempty"`
	Answers       map[string]bool `json:"answers,omitempty"`
	EvidenceFiles []string        `json:"evidence_files,omitempty"`
	UpdatedAt     string          `json:"updated_at,omitempty"`
}

// DoCRecord stores all Annex V (Full) and Annex VI (Simplified) EU Declaration of Conformity fields.
type DoCRecord struct {
	ReferenceNumber          string   `json:"reference_number" cra_ref:"Annex V(1)"`
	ProductName              string   `json:"product_name" cra_ref:"Annex V(1)"`
	ModelTypeNumber          string   `json:"model_type_number" cra_ref:"Annex V(1)"`
	ProductVersion           string   `json:"product_version" cra_ref:"Annex V(1)"`
	UniqueIdentification     string   `json:"unique_identification" cra_ref:"Annex V(1)"`
	ManufacturerName         string   `json:"manufacturer_name" cra_ref:"Annex V(2)"`
	ManufacturerAddress      string   `json:"manufacturer_address" cra_ref:"Annex V(2)"`
	AuthorizedRepName        string   `json:"authorized_rep_name,omitempty" cra_ref:"Annex V(2)"`
	AuthorizedRepAddress     string   `json:"authorized_rep_address,omitempty" cra_ref:"Annex V(2)"`
	ObjectDescription        string   `json:"object_description" cra_ref:"Annex V(4)"`
	ProductImageRef          string   `json:"product_image_ref,omitempty" cra_ref:"Annex V(4)"`
	HarmonisationLegislation []string `json:"harmonisation_legislation" cra_ref:"Annex V(5)"`
	StandardsAndSpecs        []string `json:"standards_and_specs" cra_ref:"Annex V(6)"`
	NotifiedBodyName         string   `json:"notified_body_name,omitempty" cra_ref:"Annex V(7)"`
	NotifiedBodyNumber       string   `json:"notified_body_number,omitempty" cra_ref:"Annex V(7)"`
	ConformityModule         string   `json:"conformity_module,omitempty" cra_ref:"Annex V(7)"`
	CertificateID            string   `json:"certificate_id,omitempty" cra_ref:"Annex V(7)"`
	AdditionalInfo           string   `json:"additional_info,omitempty" cra_ref:"Annex V(8)"`
	SignedForOnBehalfOf      string   `json:"signed_for_on_behalf_of" cra_ref:"Annex V(9)"`
	PlaceOfIssue             string   `json:"place_of_issue" cra_ref:"Annex V(9)"`
	DateOfIssue              string   `json:"date_of_issue" cra_ref:"Annex V(9)"`
	SignatoryName            string   `json:"signatory_name" cra_ref:"Annex V(9)"`
	SignatoryFunction        string   `json:"signatory_function" cra_ref:"Annex V(9)"`
	FullDoCURL               string   `json:"full_doc_url" cra_ref:"Annex VI"`
	UpdatedAt                string   `json:"updated_at,omitempty"`
}

// ProductVersion captures release evidence, SBOM/VEX files, vulnerabilities, assessments, and DoC for a version.
type ProductVersion struct {
	Version          string                          `json:"version"`
	Status           string                          `json:"status"`
	Vendor           string                          `json:"vendor,omitempty"`
	ReleaseDate      string                          `json:"release_date,omitempty"`
	SupportEndDate   string                          `json:"support_end_date,omitempty"`
	SupportRationale string                          `json:"support_rationale,omitempty"`
	RepositoryURL    string                          `json:"repository_url,omitempty"`
	GitRef           string                          `json:"git_ref,omitempty"`
	CommitSHA        string                          `json:"commit_sha,omitempty"`
	CIWorkflow       string                          `json:"ci_workflow,omitempty"`
	CIRunURL         string                          `json:"ci_run_url,omitempty"`
	DTrackStatus     string                          `json:"dtrack_status,omitempty"`
	HawkbitStatus    string                          `json:"hawkbit_status,omitempty"`
	Signing          *SigningEvidence                `json:"signing,omitempty"`
	Artifacts        []ArtifactRecord                `json:"artifacts,omitempty"`
	SBOMFiles        []string                        `json:"sbom_files,omitempty"`
	VEXFiles         []string                        `json:"vex_files,omitempty"`
	ConfigScanFiles  []string                        `json:"config_scan_files,omitempty"`
	EvidenceFiles    []string                        `json:"evidence_files,omitempty"`
	Vulnerabilities  map[string]*VulnRecord          `json:"vulnerabilities,omitempty"`
	Assessments      map[string]*RequirementResponse `json:"assessments,omitempty"`
	DoC              *DoCRecord                      `json:"doc,omitempty"`
	UpdatedAt        string                          `json:"updated_at,omitempty"`
}

// Product represents a CRA product with digital elements.
type Product struct {
	Slug        string                     `json:"slug"`
	Name        string                     `json:"name"`
	Acronym     string                     `json:"acronym,omitempty"`
	Description string                     `json:"description,omitempty"`
	Type        string                     `json:"type"`
	Category    string                     `json:"category"`
	CreatedAt   string                     `json:"created_at"`
	UpdatedAt   string                     `json:"updated_at"`
	Versions    map[string]*ProductVersion `json:"versions"`
}

// SRPSubmission logs a human submission to the ENISA Single Reporting Platform (auto_submit is always false).
type SRPSubmission struct {
	Stage       string `json:"stage"` // "24h", "72h", "14d"
	SubmittedAt string `json:"submitted_at"`
	SubmittedBy string `json:"submitted_by"`
	ReferenceID string `json:"reference_id"`
	Notes       string `json:"notes,omitempty"`
}

// IncidentRecord tracks an Article 14 actively exploited vulnerability or severe incident.
type IncidentRecord struct {
	ID                    string          `json:"id"`
	Product               string          `json:"product"`
	Version               string          `json:"version"`
	CVE                   string          `json:"cve"`
	PURL                  string          `json:"purl,omitempty"`
	CVSS                  *float64        `json:"cvss,omitempty"`
	KEV                   bool            `json:"kev"`
	ActivelyExploited     bool            `json:"actively_exploited"`
	DetectedAt            string          `json:"detected_at"`
	EarlyWarning24h       string          `json:"early_warning_24h"`
	Notification72h       string          `json:"notification_72h"`
	FinalReport14d        string          `json:"final_report_14d"`
	Status                string          `json:"status"` // "open", "mitigated", "closed"
	Summary               string          `json:"summary,omitempty"`
	AffectedMemberStates  []string        `json:"affected_member_states,omitempty"`
	ExploitNature         string          `json:"exploit_nature,omitempty"`
	CorrectiveMeasures    string          `json:"corrective_measures,omitempty"`
	UserMitigations       string          `json:"user_mitigations,omitempty"`
	SensitivityLevel      string          `json:"sensitivity_level,omitempty"`
	ImpactAssessment      string          `json:"impact_assessment,omitempty"`
	MaliciousActors       string          `json:"malicious_actors,omitempty"`
	SecurityUpdateDetails string          `json:"security_update_details,omitempty"`
	AutoSubmit            bool            `json:"auto_submit"` // Always false under CRA human-in-the-loop rule.
	Submissions           []SRPSubmission `json:"submissions,omitempty"`
	UpdatedAt             string          `json:"updated_at,omitempty"`
}

// BackupRecord captures sanitized backup verification evidence for Annex VII retention.
type BackupRecord struct {
	Timestamp        string   `json:"timestamp"`
	Status           string   `json:"status"`
	RepositoryScheme string   `json:"repository_scheme"`
	CheckVerified    bool     `json:"check_verified"`
	Databases        []string `json:"databases,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// State is the persisted compliance database serialized atomically to compliance.json.
type State struct {
	SchemaVersion  string                          `json:"schema_version"`
	Org            OrgProfile                      `json:"org"`
	OrgAssessments map[string]*RequirementResponse `json:"org_assessments"`
	Products       map[string]*Product             `json:"products"`
	Incidents      map[string]*IncidentRecord      `json:"incidents"`
	LastBackup     *BackupRecord                   `json:"last_backup,omitempty"`
}

// Store manages atomic persistence of CRA compliance state and attached files.
type Store struct {
	mu        sync.RWMutex
	dir       string
	stateFile string
	filesDir  string
	state     State
}

// NewStore opens or initializes a file-backed compliance store under dir.
func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("compliance store directory is required")
	}
	filesDir := filepath.Join(dir, "files")
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:       dir,
		stateFile: filepath.Join(dir, "compliance.json"),
		filesDir:  filesDir,
		state: State{
			SchemaVersion: "1.0",
			Org: OrgProfile{
				Role: "MANUFACTURER",
			},
			OrgAssessments: map[string]*RequirementResponse{},
			Products:       map[string]*Product{},
			Incidents:      map[string]*IncidentRecord{},
		},
	}
	if raw, err := os.ReadFile(s.stateFile); err == nil {
		if err := json.Unmarshal(raw, &s.state); err != nil {
			return nil, fmt.Errorf("corrupt compliance state %s: %w", s.stateFile, err)
		}
		if s.state.OrgAssessments == nil {
			s.state.OrgAssessments = map[string]*RequirementResponse{}
		}
		if s.state.Products == nil {
			s.state.Products = map[string]*Product{}
		}
		if s.state.Incidents == nil {
			s.state.Incidents = map[string]*IncidentRecord{}
		}
		if s.state.Org.Role == "" {
			s.state.Org.Role = "MANUFACTURER"
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	s.state.SchemaVersion = "1.0"
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := s.stateFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.stateFile)
}

// Snapshot returns a deep copy of the compliance state.
func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, _ := json.Marshal(s.state)
	var cp State
	_ = json.Unmarshal(raw, &cp)
	if cp.OrgAssessments == nil {
		cp.OrgAssessments = map[string]*RequirementResponse{}
	}
	if cp.Products == nil {
		cp.Products = map[string]*Product{}
	}
	if cp.Incidents == nil {
		cp.Incidents = map[string]*IncidentRecord{}
	}
	return cp
}

// UpdateOrg updates manufacturer organization metadata.
func (s *Store) UpdateOrg(org OrgProfile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(org.Role) == "" {
		org.Role = "MANUFACTURER"
	}
	org.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.Org = org
	return s.saveLocked()
}

// EnsureOrgDefaults sets default org metadata only where fields are still empty.
func (s *Store) EnsureOrgDefaults(name, slug, address, email, docBaseURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	if s.state.Org.Name == "" && strings.TrimSpace(name) != "" {
		s.state.Org.Name = strings.TrimSpace(name)
		changed = true
	}
	if s.state.Org.Slug == "" && strings.TrimSpace(slug) != "" {
		s.state.Org.Slug = strings.TrimSpace(slug)
		changed = true
	}
	if s.state.Org.PostalAddress == "" && strings.TrimSpace(address) != "" {
		s.state.Org.PostalAddress = strings.TrimSpace(address)
		changed = true
	}
	if s.state.Org.ContactEmail == "" && strings.TrimSpace(email) != "" {
		s.state.Org.ContactEmail = strings.TrimSpace(email)
		changed = true
	}
	if s.state.Org.FullDoCBaseURL == "" && strings.TrimSpace(docBaseURL) != "" {
		s.state.Org.FullDoCBaseURL = strings.TrimRight(strings.TrimSpace(docBaseURL), "/")
		changed = true
	}
	if !changed {
		return nil
	}
	s.state.Org.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// UpsertProduct creates or updates a product record.
func (s *Store) UpsertProduct(slug, name, acronym, desc, prodType, category string) (*Product, error) {
	if err := validateSegment(slug, "product"); err != nil {
		return nil, err
	}
	if prodType != "" && !IsValidProductType(prodType) {
		return nil, fmt.Errorf("invalid product_type %q", prodType)
	}
	if category != "" && !IsValidProductCategory(category) {
		return nil, fmt.Errorf("invalid product_category %q", category)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	p, ok := s.state.Products[slug]
	if !ok {
		p = &Product{
			Slug:      slug,
			Name:      slug,
			Type:      "CONNECTED_DEVICE",
			Category:  "DEFAULT",
			CreatedAt: now,
			Versions:  map[string]*ProductVersion{},
		}
		s.state.Products[slug] = p
	}
	if strings.TrimSpace(name) != "" {
		p.Name = strings.TrimSpace(name)
	}
	if strings.TrimSpace(acronym) != "" {
		p.Acronym = strings.TrimSpace(acronym)
	}
	if strings.TrimSpace(desc) != "" {
		p.Description = strings.TrimSpace(desc)
	}
	if prodType != "" {
		p.Type = prodType
	}
	if category != "" {
		p.Category = category
	}
	if p.Versions == nil {
		p.Versions = map[string]*ProductVersion{}
	}
	p.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneProduct(p), nil
}

// ReleaseInput supplies release evidence recorded into the compliance store.
type ReleaseInput struct {
	Product          string
	DisplayName      string
	Acronym          string
	Description      string
	ProductType      string
	ProductCategory  string
	Version          string
	Vendor           string
	ReleaseDate      string
	SupportEndDate   string
	SupportRationale string
	RepositoryURL    string
	GitRef           string
	CommitSHA        string
	CIWorkflow       string
	CIRunURL         string
	DTrackStatus     string
	HawkbitStatus    string
	Signing          *SigningEvidence
	Artifacts        []ArtifactRecord
}

// RecordRelease upserts a product + version release record.
func (s *Store) RecordRelease(in ReleaseInput) (*ProductVersion, error) {
	if err := validateSegment(in.Product, "product"); err != nil {
		return nil, err
	}
	if err := validateSegment(in.Version, "version"); err != nil {
		return nil, err
	}
	if in.ProductType != "" && !IsValidProductType(in.ProductType) {
		return nil, fmt.Errorf("invalid product_type %q", in.ProductType)
	}
	if in.ProductCategory != "" && !IsValidProductCategory(in.ProductCategory) {
		return nil, fmt.Errorf("invalid product_category %q", in.ProductCategory)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	p := s.ensureProductLocked(in.Product, in.DisplayName, in.Acronym, in.Description, in.ProductType, in.ProductCategory, now)
	v := s.ensureVersionLocked(p, in.Version, now)

	if in.Vendor != "" {
		v.Vendor = in.Vendor
	}
	if in.ReleaseDate != "" {
		v.ReleaseDate = in.ReleaseDate
	} else if v.ReleaseDate == "" {
		v.ReleaseDate = now
	}
	if in.SupportEndDate != "" {
		v.SupportEndDate = in.SupportEndDate
	}
	if in.SupportRationale != "" {
		v.SupportRationale = in.SupportRationale
	}
	if in.RepositoryURL != "" {
		v.RepositoryURL = in.RepositoryURL
	}
	if in.GitRef != "" {
		v.GitRef = in.GitRef
	}
	if in.CommitSHA != "" {
		v.CommitSHA = in.CommitSHA
	}
	if in.CIWorkflow != "" {
		v.CIWorkflow = in.CIWorkflow
	}
	if in.CIRunURL != "" {
		v.CIRunURL = in.CIRunURL
	}
	if in.DTrackStatus != "" {
		v.DTrackStatus = in.DTrackStatus
	}
	if in.HawkbitStatus != "" {
		v.HawkbitStatus = in.HawkbitStatus
	}
	if in.Signing != nil && (in.Signing.Key != "" || in.Signing.KeyHashSHA256 != "") {
		cp := *in.Signing
		v.Signing = &cp
	}
	if len(in.Artifacts) > 0 {
		v.Artifacts = append([]ArtifactRecord(nil), in.Artifacts...)
	}
	v.UpdatedAt = now
	p.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return cloneVersion(v), nil
}

func (s *Store) ensureProductLocked(slug, name, acronym, desc, prodType, category, now string) *Product {
	p, ok := s.state.Products[slug]
	if !ok {
		p = &Product{
			Slug:      slug,
			Name:      slug,
			Type:      "CONNECTED_DEVICE",
			Category:  "DEFAULT",
			CreatedAt: now,
			UpdatedAt: now,
			Versions:  map[string]*ProductVersion{},
		}
		s.state.Products[slug] = p
	}
	if strings.TrimSpace(name) != "" {
		p.Name = strings.TrimSpace(name)
	}
	if strings.TrimSpace(acronym) != "" {
		p.Acronym = strings.TrimSpace(acronym)
	}
	if strings.TrimSpace(desc) != "" {
		p.Description = strings.TrimSpace(desc)
	}
	if prodType != "" {
		p.Type = prodType
	}
	if category != "" {
		p.Category = category
	}
	if p.Versions == nil {
		p.Versions = map[string]*ProductVersion{}
	}
	return p
}

func (s *Store) ensureVersionLocked(p *Product, version, now string) *ProductVersion {
	v, ok := p.Versions[version]
	if !ok {
		v = &ProductVersion{
			Version:         version,
			Status:          "ACTIVE",
			Vulnerabilities: map[string]*VulnRecord{},
			Assessments:     map[string]*RequirementResponse{},
			UpdatedAt:       now,
		}
		p.Versions[version] = v
	}
	if v.Vulnerabilities == nil {
		v.Vulnerabilities = map[string]*VulnRecord{}
	}
	if v.Assessments == nil {
		v.Assessments = map[string]*RequirementResponse{}
	}
	return v
}

// SaveVersionFile persists an SBOM, VEX, config_scan, or evidence file under the compliance store.
func (s *Store) SaveVersionFile(product, version, category, filename string, data []byte) (string, string, error) {
	if err := validateSegment(product, "product"); err != nil {
		return "", "", err
	}
	if err := validateSegment(version, "version"); err != nil {
		return "", "", err
	}
	switch category {
	case "sbom", "vex", "config_scan", "evidence":
	default:
		return "", "", fmt.Errorf("invalid file category %q", category)
	}
	safeName := filepath.Base(strings.ReplaceAll(strings.TrimSpace(filename), "\\", "/"))
	if err := validateSegment(safeName, "filename"); err != nil {
		return "", "", err
	}
	if len(data) == 0 {
		return "", "", errors.New("file data is empty")
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	p := s.ensureProductLocked(product, "", "", "", "", "", now)
	v := s.ensureVersionLocked(p, version, now)

	destDir := filepath.Join(s.filesDir, product, version, category)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", "", err
	}
	destPath := filepath.Join(destDir, safeName)
	tmp := destPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, destPath); err != nil {
		return "", "", err
	}

	switch category {
	case "sbom":
		v.SBOMFiles = appendUnique(v.SBOMFiles, safeName)
	case "vex":
		v.VEXFiles = appendUnique(v.VEXFiles, safeName)
	case "config_scan":
		v.ConfigScanFiles = appendUnique(v.ConfigScanFiles, safeName)
	case "evidence":
		v.EvidenceFiles = appendUnique(v.EvidenceFiles, safeName)
	}
	v.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		return "", "", err
	}
	return destPath, digest, nil
}

// ReadVersionFile reads a previously stored file for a product version.
func (s *Store) ReadVersionFile(product, version, category, filename string) ([]byte, error) {
	if err := validateSegment(product, "product"); err != nil {
		return nil, err
	}
	if err := validateSegment(version, "version"); err != nil {
		return nil, err
	}
	switch category {
	case "sbom", "vex", "config_scan", "evidence":
	default:
		return nil, fmt.Errorf("invalid file category %q", category)
	}
	if err := validateSegment(filename, "filename"); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(s.filesDir, product, version, category, filename))
}

// RecordVulnerability upserts a vulnerability finding and, if KEV/actively exploited, creates or updates an Art. 14 incident.
func (s *Store) RecordVulnerability(product, version string, vr VulnRecord, eventID, early24h, notify72h, final14d string) error {
	if err := validateSegment(product, "product"); err != nil {
		return err
	}
	if err := validateSegment(version, "version"); err != nil {
		return err
	}
	if strings.TrimSpace(vr.ID) == "" {
		return errors.New("vulnerability id is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	p := s.ensureProductLocked(product, "", "", "", "", "", now)
	v := s.ensureVersionLocked(p, version, now)

	key := vr.ID
	if vr.PURL != "" {
		key = vr.ID + "|" + vr.PURL
	}
	vr.UpdatedAt = now
	if vr.DetectedAt == "" {
		vr.DetectedAt = now
	}
	cp := vr
	v.Vulnerabilities[key] = &cp
	v.UpdatedAt = now

	if vr.KEV || vr.ActivelyExploited {
		incID := strings.TrimSpace(eventID)
		if incID == "" {
			incID = fmt.Sprintf("%s-%s-%s", product, version, vr.ID)
		}
		inc, exists := s.state.Incidents[incID]
		if !exists {
			det := vr.DetectedAt
			if early24h == "" || notify72h == "" || final14d == "" {
				if t, err := time.Parse(time.RFC3339, det); err == nil {
					if early24h == "" {
						early24h = t.Add(24 * time.Hour).Format(time.RFC3339)
					}
					if notify72h == "" {
						notify72h = t.Add(72 * time.Hour).Format(time.RFC3339)
					}
					if final14d == "" {
						final14d = t.Add(14 * 24 * time.Hour).Format(time.RFC3339)
					}
				}
			}
			inc = &IncidentRecord{
				ID:                incID,
				Product:           product,
				Version:           version,
				CVE:               vr.ID,
				PURL:              vr.PURL,
				CVSS:              vr.CVSS,
				KEV:               vr.KEV,
				ActivelyExploited: vr.ActivelyExploited,
				DetectedAt:        det,
				EarlyWarning24h:   early24h,
				Notification72h:   notify72h,
				FinalReport14d:    final14d,
				Status:            "open",
				Summary:           fmt.Sprintf("Actively exploited or KEV vulnerability %s detected in %s %s (%s).", vr.ID, product, version, vr.PURL),
				AutoSubmit:        false,
				UpdatedAt:         now,
			}
			s.state.Incidents[incID] = inc
		} else {
			inc.KEV = inc.KEV || vr.KEV
			inc.ActivelyExploited = inc.ActivelyExploited || vr.ActivelyExploited
			inc.AutoSubmit = false
			inc.UpdatedAt = now
		}
	}
	return s.saveLocked()
}

// UpdateIncident updates editable ENISA SRP drafting fields on an incident (AutoSubmit is forced false).
func (s *Store) UpdateIncident(id string, upd IncidentRecord) (*IncidentRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.state.Incidents[id]
	if !ok {
		return nil, fmt.Errorf("incident %q not found", id)
	}
	if upd.Status != "" {
		switch upd.Status {
		case "open", "mitigated", "closed":
			inc.Status = upd.Status
		default:
			return nil, fmt.Errorf("invalid incident status %q", upd.Status)
		}
	}
	if upd.Summary != "" {
		inc.Summary = strings.TrimSpace(upd.Summary)
	}
	if upd.AffectedMemberStates != nil {
		inc.AffectedMemberStates = append([]string(nil), upd.AffectedMemberStates...)
	}
	if upd.ExploitNature != "" {
		inc.ExploitNature = strings.TrimSpace(upd.ExploitNature)
	}
	if upd.CorrectiveMeasures != "" {
		inc.CorrectiveMeasures = strings.TrimSpace(upd.CorrectiveMeasures)
	}
	if upd.UserMitigations != "" {
		inc.UserMitigations = strings.TrimSpace(upd.UserMitigations)
	}
	if upd.SensitivityLevel != "" {
		inc.SensitivityLevel = strings.TrimSpace(upd.SensitivityLevel)
	}
	if upd.ImpactAssessment != "" {
		inc.ImpactAssessment = strings.TrimSpace(upd.ImpactAssessment)
	}
	if upd.MaliciousActors != "" {
		inc.MaliciousActors = strings.TrimSpace(upd.MaliciousActors)
	}
	if upd.SecurityUpdateDetails != "" {
		inc.SecurityUpdateDetails = strings.TrimSpace(upd.SecurityUpdateDetails)
	}
	inc.AutoSubmit = false
	inc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *inc
	return &cp, nil
}

// RecordSRPSubmission logs a human submission to the ENISA Single Reporting Platform.
func (s *Store) RecordSRPSubmission(incidentID string, sub SRPSubmission) (*IncidentRecord, error) {
	switch sub.Stage {
	case "24h", "72h", "14d":
	default:
		return nil, fmt.Errorf("invalid SRP stage %q (want 24h, 72h, or 14d)", sub.Stage)
	}
	if strings.TrimSpace(sub.SubmittedBy) == "" {
		return nil, errors.New("submitted_by is required")
	}
	if strings.TrimSpace(sub.ReferenceID) == "" {
		return nil, errors.New("reference_id is required")
	}
	if strings.TrimSpace(sub.SubmittedAt) == "" {
		sub.SubmittedAt = time.Now().UTC().Format(time.RFC3339)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.state.Incidents[incidentID]
	if !ok {
		return nil, fmt.Errorf("incident %q not found", incidentID)
	}
	inc.Submissions = append(inc.Submissions, sub)
	inc.AutoSubmit = false
	inc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *inc
	return &cp, nil
}

// UpsertOrgAssessment stores evaluation status for an organization-level CRA requirement.
func (s *Store) UpsertOrgAssessment(resp RequirementResponse) error {
	if !IsValidAssessmentStatus(resp.Status) {
		return fmt.Errorf("invalid assessment status %q", resp.Status)
	}
	cat, err := GetCatalog("org_manufacturer")
	if err != nil {
		return err
	}
	if _, ok := cat.FindRequirement(resp.RequirementID); !ok {
		return fmt.Errorf("unknown org requirement %q", resp.RequirementID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	resp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	cp := resp
	s.state.OrgAssessments[resp.RequirementID] = &cp
	return s.saveLocked()
}

// UpsertVersionAssessment stores evaluation status for a product/version or Annex VII requirement.
func (s *Store) UpsertVersionAssessment(product, version string, resp RequirementResponse) error {
	if err := validateSegment(product, "product"); err != nil {
		return err
	}
	if err := validateSegment(version, "version"); err != nil {
		return err
	}
	if !IsValidAssessmentStatus(resp.Status) {
		return fmt.Errorf("invalid assessment status %q", resp.Status)
	}
	vCat, err := GetCatalog("version_manufacturer")
	if err != nil {
		return err
	}
	tdCat, err := GetCatalog("annex_vii_tech_doc")
	if err != nil {
		return err
	}
	_, inV := vCat.FindRequirement(resp.RequirementID)
	_, inTD := tdCat.FindRequirement(resp.RequirementID)
	if !inV && !inTD {
		return fmt.Errorf("unknown version requirement %q", resp.RequirementID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	p := s.ensureProductLocked(product, "", "", "", "", "", now)
	v := s.ensureVersionLocked(p, version, now)
	resp.UpdatedAt = now
	cp := resp
	v.Assessments[resp.RequirementID] = &cp
	v.UpdatedAt = now
	return s.saveLocked()
}

// UpsertDoC saves EU Declaration of Conformity metadata for a product version.
func (s *Store) UpsertDoC(product, version string, doc DoCRecord) (*DoCRecord, error) {
	if err := validateSegment(product, "product"); err != nil {
		return nil, err
	}
	if err := validateSegment(version, "version"); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	p := s.ensureProductLocked(product, "", "", "", "", "", now)
	v := s.ensureVersionLocked(p, version, now)
	doc.UpdatedAt = now
	if doc.ProductName == "" {
		doc.ProductName = p.Name
	}
	if doc.ProductVersion == "" {
		doc.ProductVersion = v.Version
	}
	if doc.ManufacturerName == "" {
		doc.ManufacturerName = s.state.Org.Name
	}
	if doc.ManufacturerAddress == "" {
		doc.ManufacturerAddress = s.state.Org.PostalAddress
	}
	if doc.SignedForOnBehalfOf == "" {
		doc.SignedForOnBehalfOf = doc.ManufacturerName
	}
	cp := doc
	v.DoC = &cp
	v.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return &cp, nil
}

// RecordBackup updates the latest sanitized backup verification record.
func (s *Store) RecordBackup(b BackupRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b.Timestamp == "" {
		b.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	cp := b
	s.state.LastBackup = &cp
	return s.saveLocked()
}

// GetVersion returns cloned org, product, and version records.
func (s *Store) GetVersion(product, version string) (OrgProfile, *Product, *ProductVersion, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.state.Products[product]
	if !ok {
		return OrgProfile{}, nil, nil, fmt.Errorf("product %q not found", product)
	}
	v, ok := p.Versions[version]
	if !ok {
		return OrgProfile{}, nil, nil, fmt.Errorf("version %q not found for product %q", version, product)
	}
	return s.state.Org, cloneProduct(p), cloneVersion(v), nil
}

// GetIncident returns a cloned incident record by ID.
func (s *Store) GetIncident(id string) (*IncidentRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inc, ok := s.state.Incidents[id]
	if !ok {
		return nil, fmt.Errorf("incident %q not found", id)
	}
	cp := *inc
	return &cp, nil
}

// ListIncidents returns all incidents sorted by earliest 24h deadline then ID.
func (s *Store) ListIncidents() []*IncidentRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*IncidentRecord, 0, len(s.state.Incidents))
	for _, inc := range s.state.Incidents {
		cp := *inc
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EarlyWarning24h != out[j].EarlyWarning24h {
			return out[i].EarlyWarning24h < out[j].EarlyWarning24h
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func appendUnique(in []string, val string) []string {
	for _, x := range in {
		if x == val {
			return in
		}
	}
	return append(in, val)
}

func cloneProduct(p *Product) *Product {
	raw, _ := json.Marshal(p)
	var cp Product
	_ = json.Unmarshal(raw, &cp)
	return &cp
}

func cloneVersion(v *ProductVersion) *ProductVersion {
	raw, _ := json.Marshal(v)
	var cp ProductVersion
	_ = json.Unmarshal(raw, &cp)
	return &cp
}
