package compliance

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// Statutory verbatim sentences from Regulation (EU) 2024/2847.
	annexVResponsibilityText = "This EU declaration of conformity is issued under the sole responsibility of the manufacturer."
	annexVConformityIntro    = "The object of the declaration described above is in conformity with the relevant Union harmonisation legislation:"
)

// ValidationIssue identifies a missing or invalid statutory field mapped to its CRA clause.
type ValidationIssue struct {
	Clause  string `json:"clause"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationError is returned when fail-closed final emission is blocked by statutory gaps.
type ValidationError struct {
	Document string            `json:"document"`
	Issues   []ValidationIssue `json:"issues"`
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Issues))
	for _, iss := range e.Issues {
		parts = append(parts, fmt.Sprintf("%s (%s): %s", iss.Clause, iss.Field, iss.Message))
	}
	return fmt.Sprintf("%s validation failed: %s", e.Document, strings.Join(parts, "; "))
}

func containsPlaceholder(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	for _, bad := range []string{"[not provided]", "not provided", "todo", "tbd", "[insert", "managed by crakit"} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

// ValidateFullDoC checks a DoCRecord against CRA Regulation (EU) 2024/2847 Annex V points (1) to (9).
func ValidateFullDoC(doc DoCRecord, productCategory string) []ValidationIssue {
	var issues []ValidationIssue
	req := func(clause, field, val string) {
		v := strings.TrimSpace(val)
		if v == "" {
			issues = append(issues, ValidationIssue{Clause: clause, Field: field, Message: "required field is empty"})
		} else if containsPlaceholder(v) {
			issues = append(issues, ValidationIssue{Clause: clause, Field: field, Message: "contains placeholder text"})
		}
	}

	req("Annex V(1)", "product_name", doc.ProductName)
	req("Annex V(1)", "product_version", doc.ProductVersion)
	req("Annex V(1)", "model_type_number", doc.ModelTypeNumber)
	req("Annex V(1)", "unique_identification", doc.UniqueIdentification)
	req("Annex V(2)", "manufacturer_name", doc.ManufacturerName)
	req("Annex V(2)", "manufacturer_address", doc.ManufacturerAddress)
	req("Annex V(4)", "object_description", doc.ObjectDescription)

	hasCRA := false
	for _, leg := range doc.HarmonisationLegislation {
		if strings.Contains(leg, "2024/2847") {
			hasCRA = true
		}
		if containsPlaceholder(leg) {
			issues = append(issues, ValidationIssue{
				Clause:  "Annex V(5)",
				Field:   "harmonisation_legislation",
				Message: "contains placeholder text",
			})
		}
	}
	if !hasCRA {
		issues = append(issues, ValidationIssue{
			Clause:  "Annex V(5)",
			Field:   "harmonisation_legislation",
			Message: "must explicitly reference Regulation (EU) 2024/2847",
		})
	}

	if len(doc.StandardsAndSpecs) == 0 {
		issues = append(issues, ValidationIssue{
			Clause:  "Annex V(6)",
			Field:   "standards_and_specs",
			Message: "list applied harmonised standards, common specifications, or technical solutions",
		})
	} else {
		for _, st := range doc.StandardsAndSpecs {
			if containsPlaceholder(st) {
				issues = append(issues, ValidationIssue{
					Clause:  "Annex V(6)",
					Field:   "standards_and_specs",
					Message: "contains placeholder text",
				})
				break
			}
		}
	}

	needsNB := productCategory == "IMPORTANT_CLASS_II" || productCategory == "CRITICAL" ||
		strings.TrimSpace(doc.NotifiedBodyName) != "" ||
		strings.TrimSpace(doc.NotifiedBodyNumber) != "" ||
		strings.TrimSpace(doc.CertificateID) != ""
	if needsNB {
		req("Annex V(7)", "notified_body_name", doc.NotifiedBodyName)
		req("Annex V(7)", "notified_body_number", doc.NotifiedBodyNumber)
		req("Annex V(7)", "conformity_module", doc.ConformityModule)
		req("Annex V(7)", "certificate_id", doc.CertificateID)
	}

	req("Annex V(9)", "signed_for_on_behalf_of", doc.SignedForOnBehalfOf)
	req("Annex V(9)", "place_of_issue", doc.PlaceOfIssue)
	req("Annex V(9)", "date_of_issue", doc.DateOfIssue)
	req("Annex V(9)", "signatory_name", doc.SignatoryName)
	req("Annex V(9)", "signatory_function", doc.SignatoryFunction)
	return issues
}

// ValidateSimplifiedDoC checks a DoCRecord against CRA Regulation (EU) 2024/2847 Annex VI.
func ValidateSimplifiedDoC(doc DoCRecord) []ValidationIssue {
	var issues []ValidationIssue
	req := func(field, val string) {
		v := strings.TrimSpace(val)
		if v == "" {
			issues = append(issues, ValidationIssue{Clause: "Annex VI", Field: field, Message: "required field is empty"})
		} else if containsPlaceholder(v) {
			issues = append(issues, ValidationIssue{Clause: "Annex VI", Field: field, Message: "contains placeholder text"})
		}
	}
	req("manufacturer_name", doc.ManufacturerName)
	req("product_name", doc.ProductName)
	req("product_version", doc.ProductVersion)

	rawURL := strings.TrimSpace(doc.FullDoCURL)
	if rawURL == "" {
		issues = append(issues, ValidationIssue{
			Clause:  "Annex VI",
			Field:   "full_doc_url",
			Message: "internet address of the full EU declaration of conformity is required",
		})
	} else {
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			issues = append(issues, ValidationIssue{
				Clause:  "Annex VI",
				Field:   "full_doc_url",
				Message: "must be a valid http(s) URL",
			})
		} else if strings.EqualFold(u.Hostname(), "europa.eu") {
			issues = append(issues, ValidationIssue{
				Clause:  "Annex VI",
				Field:   "full_doc_url",
				Message: "must point to the manufacturer's full EU DoC URL, not europa.eu guidance",
			})
		}
	}
	return issues
}

// SimplifiedDoCText returns the verbatim CRA Annex VI simplified EU declaration text.
func SimplifiedDoCText(doc DoCRecord) string {
	typeDesignation := strings.TrimSpace(doc.ProductName)
	if v := strings.TrimSpace(doc.ProductVersion); v != "" {
		typeDesignation = strings.TrimSpace(typeDesignation + " " + v)
	}
	if m := strings.TrimSpace(doc.ModelTypeNumber); m != "" {
		typeDesignation = fmt.Sprintf("%s (%s)", typeDesignation, m)
	}
	return fmt.Sprintf(
		"Hereby, %s declares that the product with digital elements type %s is in compliance with Regulation (EU) 2024/2847.\n\nThe full text of the EU declaration of conformity is available at the following internet address: %s",
		strings.TrimSpace(doc.ManufacturerName),
		typeDesignation,
		strings.TrimSpace(doc.FullDoCURL),
	)
}

// RenderFullDoCPDF generates an Annex V Full EU Declaration of Conformity PDF.
// When final is true, missing statutory fields fail closed with *ValidationError.
func RenderFullDoCPDF(doc DoCRecord, productCategory string, final bool) ([]byte, []ValidationIssue, error) {
	issues := ValidateFullDoC(doc, productCategory)
	if final && len(issues) > 0 {
		return nil, issues, &ValidationError{Document: "EU Declaration of Conformity (Annex V)", Issues: issues}
	}

	wm := ""
	if !final || len(issues) > 0 {
		wm = "DRAFT - NOT FOR MARKET PLACEMENT"
	}
	pdf := newPDFDoc("EU Declaration of Conformity (CRA Annex V)", wm)
	pdf.writeTitle("EU DECLARATION OF CONFORMITY")
	pdf.writeSubtitle("Regulation (EU) 2024/2847 (Cyber Resilience Act), Annex V")
	if doc.ReferenceNumber != "" {
		pdf.writeKV("Reference Number", doc.ReferenceNumber)
	}
	pdf.writeRule()

	pdf.writeHeading("1. Product Identification (Annex V(1))")
	pdf.writeKV("Product Name", doc.ProductName)
	pdf.writeKV("Model / Type / Batch / Serial", doc.ModelTypeNumber)
	pdf.writeKV("Software / Firmware Version", doc.ProductVersion)
	pdf.writeKV("Unique Identification", doc.UniqueIdentification)

	pdf.writeHeading("2. Manufacturer and Authorised Representative (Annex V(2))")
	pdf.writeKV("Manufacturer Name", doc.ManufacturerName)
	pdf.writeKV("Manufacturer Postal Address", doc.ManufacturerAddress)
	if strings.TrimSpace(doc.AuthorizedRepName) != "" || strings.TrimSpace(doc.AuthorizedRepAddress) != "" {
		pdf.writeKV("Authorised Representative Name", doc.AuthorizedRepName)
		pdf.writeKV("Authorised Representative Address", doc.AuthorizedRepAddress)
	}

	pdf.writeHeading("3. Declaration of Responsibility (Annex V(3))")
	pdf.writeParagraph(annexVResponsibilityText)

	pdf.writeHeading("4. Object of the Declaration (Annex V(4))")
	pdf.writeParagraph(doc.ObjectDescription)
	if strings.TrimSpace(doc.ProductImageRef) != "" {
		pdf.writeKV("Product Photograph / Visual Reference", doc.ProductImageRef)
	}

	pdf.writeHeading("5. Statement of Conformity (Annex V(5))")
	pdf.writeParagraph(annexVConformityIntro)
	for _, leg := range doc.HarmonisationLegislation {
		if strings.TrimSpace(leg) != "" {
			pdf.writeBullet(strings.TrimSpace(leg))
		}
	}

	pdf.writeHeading("6. References to Standards and Specifications (Annex V(6))")
	for _, st := range doc.StandardsAndSpecs {
		if strings.TrimSpace(st) != "" {
			pdf.writeBullet(strings.TrimSpace(st))
		}
	}

	if strings.TrimSpace(doc.NotifiedBodyName) != "" || strings.TrimSpace(doc.NotifiedBodyNumber) != "" || strings.TrimSpace(doc.CertificateID) != "" {
		pdf.writeHeading("7. Notified Body Involvement (Annex V(7))")
		pdf.writeKV("Notified Body Name", doc.NotifiedBodyName)
		pdf.writeKV("Notified Body Number", doc.NotifiedBodyNumber)
		pdf.writeKV("Conformity Assessment Procedure", doc.ConformityModule)
		pdf.writeKV("Certificate Identification", doc.CertificateID)
	}

	if strings.TrimSpace(doc.AdditionalInfo) != "" {
		pdf.writeHeading("8. Additional Information (Annex V(8))")
		pdf.writeParagraph(doc.AdditionalInfo)
	}

	pdf.writeHeading("9. Signature (Annex V(9))")
	pdf.writeKV("Signed for and on behalf of", doc.SignedForOnBehalfOf)
	placeDate := strings.TrimSpace(doc.PlaceOfIssue)
	if dt := strings.TrimSpace(doc.DateOfIssue); dt != "" {
		if placeDate != "" {
			placeDate += ", " + dt
		} else {
			placeDate = dt
		}
	}
	pdf.writeKV("Place and date of issue", placeDate)
	pdf.writeKV("Name", doc.SignatoryName)
	pdf.writeKV("Function", doc.SignatoryFunction)
	pdf.writeSpacer(12)
	pdf.writeKV("Signature", "________________________________________")

	if len(issues) > 0 {
		pdf.writeSpacer(10)
		pdf.writeRule()
		pdf.writeHeading("DRAFT VALIDATION GAPS (MUST BE RESOLVED BEFORE FINAL ISSUE)")
		for _, iss := range issues {
			pdf.writeBullet(fmt.Sprintf("%s [%s]: %s", iss.Clause, iss.Field, iss.Message))
		}
	}

	return pdf.bytes(), issues, nil
}

// RenderSimplifiedDoCPDF generates an Annex VI Simplified EU Declaration of Conformity PDF.
func RenderSimplifiedDoCPDF(doc DoCRecord, final bool) ([]byte, []ValidationIssue, error) {
	issues := ValidateSimplifiedDoC(doc)
	if final && len(issues) > 0 {
		return nil, issues, &ValidationError{Document: "Simplified EU Declaration of Conformity (Annex VI)", Issues: issues}
	}

	wm := ""
	if !final || len(issues) > 0 {
		wm = "DRAFT - NOT FOR MARKET PLACEMENT"
	}
	pdf := newPDFDoc("Simplified EU Declaration of Conformity (CRA Annex VI)", wm)
	pdf.writeTitle("SIMPLIFIED EU DECLARATION OF CONFORMITY")
	pdf.writeSubtitle("Regulation (EU) 2024/2847 (Cyber Resilience Act), Article 13(20) and Annex VI")
	pdf.writeRule()
	pdf.writeSpacer(8)
	pdf.writeParagraph(SimplifiedDoCText(doc))

	if len(issues) > 0 {
		pdf.writeSpacer(12)
		pdf.writeRule()
		pdf.writeHeading("DRAFT VALIDATION GAPS (MUST BE RESOLVED BEFORE FINAL ISSUE)")
		for _, iss := range issues {
			pdf.writeBullet(fmt.Sprintf("%s [%s]: %s", iss.Clause, iss.Field, iss.Message))
		}
	}
	return pdf.bytes(), issues, nil
}

// AssessmentSummary aggregates evaluation counts across one or more CRA catalogs.
type AssessmentSummary struct {
	Total         int `json:"total"`
	Evaluated     int `json:"evaluated"`
	Compliant     int `json:"compliant"`
	Partial       int `json:"partial"`
	NotCompliant  int `json:"not_compliant"`
	NotApplicable int `json:"not_applicable"`
	InEvaluation  int `json:"in_evaluation"`
	NotEvaluated  int `json:"not_evaluated"`
	PercentDone   int `json:"percent_done"`
}

// SummarizeAssessments computes evaluation statistics across catalogs and responses.
func SummarizeAssessments(catalogs []*Catalog, responses map[string]*RequirementResponse) AssessmentSummary {
	var sum AssessmentSummary
	for _, cat := range catalogs {
		for _, area := range cat.Areas {
			for _, req := range area.Requirements {
				sum.Total++
				st := StatusNotEvaluated
				if r, ok := responses[req.ID]; ok && r != nil && r.Status != "" {
					st = r.Status
				}
				switch st {
				case StatusCompliant:
					sum.Compliant++
					sum.Evaluated++
				case StatusPartial:
					sum.Partial++
					sum.Evaluated++
				case StatusNotCompliant:
					sum.NotCompliant++
					sum.Evaluated++
				case StatusNA:
					sum.NotApplicable++
					sum.Evaluated++
				case StatusInEvaluation:
					sum.InEvaluation++
				default:
					sum.NotEvaluated++
				}
			}
		}
	}
	if sum.Total > 0 {
		sum.PercentDone = (sum.Evaluated * 100) / sum.Total
	}
	return sum
}

// RenderAssessmentPDF renders a Compliance Assessment Report PDF across the given catalogs.
func RenderAssessmentPDF(title, orgName, productLabel string, catalogs []*Catalog, responses map[string]*RequirementResponse) []byte {
	sum := SummarizeAssessments(catalogs, responses)
	wm := ""
	if sum.NotEvaluated > 0 || sum.InEvaluation > 0 {
		wm = "INCOMPLETE ASSESSMENT DRAFT"
	}
	pdf := newPDFDoc(title, wm)
	pdf.writeTitle(title)
	pdf.writeSubtitle(fmt.Sprintf("Organization: %s  |  Scope: %s  |  Generated: %s",
		orgName, productLabel, time.Now().UTC().Format("2006-01-02 15:04 UTC")))
	pdf.writeRule()

	pdf.writeHeading("Summary Statistics")
	pdf.writeKV("Overall Completion", fmt.Sprintf("%d%% (%d of %d requirements evaluated)", sum.PercentDone, sum.Evaluated, sum.Total))
	pdf.writeKV("Compliant", fmt.Sprintf("%d", sum.Compliant))
	pdf.writeKV("Partially Compliant", fmt.Sprintf("%d", sum.Partial))
	pdf.writeKV("Not Compliant", fmt.Sprintf("%d", sum.NotCompliant))
	pdf.writeKV("Not Applicable", fmt.Sprintf("%d", sum.NotApplicable))
	pdf.writeKV("In Evaluation / Not Evaluated", fmt.Sprintf("%d / %d", sum.InEvaluation, sum.NotEvaluated))
	pdf.writeRule()

	for _, cat := range catalogs {
		pdf.writeHeading(cat.Title + " (" + cat.Regulation + ")")
		for _, area := range cat.Areas {
			pdf.writeHeading(area.Name)
			for _, req := range area.Requirements {
				st := StatusNotEvaluated
				notes := ""
				var evFiles []string
				if r, ok := responses[req.ID]; ok && r != nil {
					if r.Status != "" {
						st = r.Status
					}
					notes = strings.TrimSpace(r.Notes)
					evFiles = append([]string(nil), r.EvidenceFiles...)
					sort.Strings(evFiles)
				}
				ref := req.CRAReference
				if ref == "" {
					ref = "Regulation (EU) 2024/2847"
				}
				pdf.writeKV(fmt.Sprintf("%s [%s]", req.ID, strings.ToUpper(st)), fmt.Sprintf("%s (%s)", req.Requirement, ref))
				if notes != "" {
					pdf.writeBullet("Notes: " + notes)
				}
				if len(evFiles) > 0 {
					pdf.writeBullet("Evidence: " + strings.Join(evFiles, ", "))
				}
			}
		}
	}
	return pdf.bytes()
}
