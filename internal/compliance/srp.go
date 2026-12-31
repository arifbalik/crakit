package compliance

import (
	"fmt"
	"strings"
	"time"
)

// SRPDraft is an ENISA Single Reporting Platform (SRP) portal-ready Article 14 draft package.
// ENISA SRP launched without a public automated submission API, so AutoSubmit is always false.
type SRPDraft struct {
	Schema                  string           `json:"schema"`
	Regulation              string           `json:"regulation"`
	AutoSubmit              bool             `json:"auto_submit"`
	GeneratedAt             string           `json:"generated_at"`
	IncidentID              string           `json:"incident_id"`
	CoordinatingCSIRT       string           `json:"coordinating_csirt"`
	Manufacturer            SRPManufacturer  `json:"manufacturer"`
	EarlyWarning24h         SRPEarlyWarning  `json:"early_warning_24h"`
	VulnerabilityNotify72h  SRPNotification  `json:"vulnerability_notification_72h"`
	FinalReport14d          SRPFinalReport   `json:"final_report_14d"`
	Submissions             []SRPSubmission  `json:"submissions"`
	MissingFields           []string         `json:"missing_fields,omitempty"`
}

type SRPManufacturer struct {
	Name          string `json:"name"`
	PostalAddress string `json:"postal_address"`
	ContactEmail  string `json:"contact_email"`
}

type SRPEarlyWarning struct {
	DeadlineUTC          string   `json:"deadline_utc"`
	Product              string   `json:"product"`
	Version              string   `json:"version"`
	CVE                  string   `json:"cve"`
	PURL                 string   `json:"purl,omitempty"`
	DetectedAtUTC        string   `json:"detected_at_utc"`
	EventSummary         string   `json:"event_summary"`
	AffectedMemberStates []string `json:"affected_member_states"`
}

type SRPNotification struct {
	DeadlineUTC        string `json:"deadline_utc"`
	ProductInfo        string `json:"product_info"`
	ExploitNature      string `json:"exploit_nature"`
	CorrectiveMeasures string `json:"corrective_measures"`
	UserMitigations    string `json:"user_mitigations"`
	SensitivityLevel   string `json:"sensitivity_level"`
}

type SRPFinalReport struct {
	DeadlineUTC           string   `json:"deadline_utc"`
	CVSS                  *float64 `json:"cvss,omitempty"`
	TechnicalDescription  string   `json:"technical_description"`
	ImpactAssessment      string   `json:"impact_assessment"`
	MaliciousActors       string   `json:"malicious_actors"`
	SecurityUpdateDetails string   `json:"security_update_details"`
}

// BuildSRPDraft builds an ENISA SRP portal-ready 3-stage Article 14 draft from live org and incident data.
func BuildSRPDraft(org OrgProfile, prod *Product, inc *IncidentRecord) SRPDraft {
	prodInfo := inc.Product + " " + inc.Version
	if prod != nil && prod.Name != "" {
		prodInfo = fmt.Sprintf("%s (%s) version %s [%s / %s]", prod.Name, prod.Slug, inc.Version, prod.Type, prod.Category)
	}
	states := append([]string(nil), inc.AffectedMemberStates...)
	if states == nil {
		states = []string{}
	}
	subs := append([]SRPSubmission(nil), inc.Submissions...)
	if subs == nil {
		subs = []SRPSubmission{}
	}

	var missing []string
	if strings.TrimSpace(org.Name) == "" {
		missing = append(missing, "manufacturer.name")
	}
	if strings.TrimSpace(org.ContactEmail) == "" {
		missing = append(missing, "manufacturer.contact_email")
	}
	if strings.TrimSpace(org.CoordinatingCSIRT) == "" {
		missing = append(missing, "coordinating_csirt")
	}
	if len(states) == 0 {
		missing = append(missing, "early_warning_24h.affected_member_states")
	}
	if strings.TrimSpace(inc.ExploitNature) == "" {
		missing = append(missing, "vulnerability_notification_72h.exploit_nature")
	}
	if strings.TrimSpace(inc.CorrectiveMeasures) == "" {
		missing = append(missing, "vulnerability_notification_72h.corrective_measures")
	}
	if strings.TrimSpace(inc.UserMitigations) == "" {
		missing = append(missing, "vulnerability_notification_72h.user_mitigations")
	}
	if strings.TrimSpace(inc.SecurityUpdateDetails) == "" {
		missing = append(missing, "final_report_14d.security_update_details")
	}

	return SRPDraft{
		Schema:            "crakit.enisa-srp-draft.v1",
		Regulation:        "Regulation (EU) 2024/2847 Article 14",
		AutoSubmit:        false,
		GeneratedAt:       time.Now().UTC().Format(time.RFC3339),
		IncidentID:        inc.ID,
		CoordinatingCSIRT: org.CoordinatingCSIRT,
		Manufacturer: SRPManufacturer{
			Name:          org.Name,
			PostalAddress: org.PostalAddress,
			ContactEmail:  org.ContactEmail,
		},
		EarlyWarning24h: SRPEarlyWarning{
			DeadlineUTC:          inc.EarlyWarning24h,
			Product:              inc.Product,
			Version:              inc.Version,
			CVE:                  inc.CVE,
			PURL:                 inc.PURL,
			DetectedAtUTC:        inc.DetectedAt,
			EventSummary:         inc.Summary,
			AffectedMemberStates: states,
		},
		VulnerabilityNotify72h: SRPNotification{
			DeadlineUTC:        inc.Notification72h,
			ProductInfo:        prodInfo,
			ExploitNature:      inc.ExploitNature,
			CorrectiveMeasures: inc.CorrectiveMeasures,
			UserMitigations:    inc.UserMitigations,
			SensitivityLevel:   inc.SensitivityLevel,
		},
		FinalReport14d: SRPFinalReport{
			DeadlineUTC:           inc.FinalReport14d,
			CVSS:                  inc.CVSS,
			TechnicalDescription:  inc.Summary,
			ImpactAssessment:      inc.ImpactAssessment,
			MaliciousActors:       inc.MaliciousActors,
			SecurityUpdateDetails: inc.SecurityUpdateDetails,
		},
		Submissions:   subs,
		MissingFields: missing,
	}
}

// RenderSRPMarkdown formats the ENISA SRP draft in portal copy-paste order.
func RenderSRPMarkdown(d SRPDraft) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CRA Article 14 ENISA SRP Draft: %s (%s %s)\n\n", d.EarlyWarning24h.CVE, d.EarlyWarning24h.Product, d.EarlyWarning24h.Version)
	fmt.Fprintf(&b, "- Incident ID: `%s`\n", d.IncidentID)
	fmt.Fprintf(&b, "- Regulation: %s\n", d.Regulation)
	fmt.Fprintf(&b, "- Automated submission: `false` (human submission via ENISA Single Reporting Platform EU Login required)\n")
	fmt.Fprintf(&b, "- Coordinating CSIRT: `%s`\n", d.CoordinatingCSIRT)
	fmt.Fprintf(&b, "- Manufacturer: %s (%s, %s)\n", d.Manufacturer.Name, d.Manufacturer.PostalAddress, d.Manufacturer.ContactEmail)

	b.WriteString("\n## Stage 1: Early Warning (24 hours, Article 14(2)(a))\n\n")
	fmt.Fprintf(&b, "- Deadline (UTC): `%s`\n", d.EarlyWarning24h.DeadlineUTC)
	fmt.Fprintf(&b, "- Detected at (UTC): `%s`\n", d.EarlyWarning24h.DetectedAtUTC)
	fmt.Fprintf(&b, "- Affected product and version: `%s` `%s`\n", d.EarlyWarning24h.Product, d.EarlyWarning24h.Version)
	fmt.Fprintf(&b, "- Advisory / CVE: `%s`\n", d.EarlyWarning24h.CVE)
	if d.EarlyWarning24h.PURL != "" {
		fmt.Fprintf(&b, "- Component PURL: `%s`\n", d.EarlyWarning24h.PURL)
	}
	fmt.Fprintf(&b, "- Event summary: %s\n", d.EarlyWarning24h.EventSummary)
	fmt.Fprintf(&b, "- Affected EU Member States: %s\n", strings.Join(d.EarlyWarning24h.AffectedMemberStates, ", "))

	b.WriteString("\n## Stage 2: Vulnerability Notification (72 hours, Article 14(2)(b))\n\n")
	fmt.Fprintf(&b, "- Deadline (UTC): `%s`\n", d.VulnerabilityNotify72h.DeadlineUTC)
	fmt.Fprintf(&b, "- General product information: %s\n", d.VulnerabilityNotify72h.ProductInfo)
	fmt.Fprintf(&b, "- General nature of vulnerability and exploitation: %s\n", d.VulnerabilityNotify72h.ExploitNature)
	fmt.Fprintf(&b, "- Corrective or mitigating measures taken: %s\n", d.VulnerabilityNotify72h.CorrectiveMeasures)
	fmt.Fprintf(&b, "- Recommended user mitigations: %s\n", d.VulnerabilityNotify72h.UserMitigations)
	fmt.Fprintf(&b, "- Information sensitivity level: %s\n", d.VulnerabilityNotify72h.SensitivityLevel)

	b.WriteString("\n## Stage 3: Final Report (14 days, Article 14(2)(c))\n\n")
	fmt.Fprintf(&b, "- Deadline (UTC): `%s`\n", d.FinalReport14d.DeadlineUTC)
	if d.FinalReport14d.CVSS != nil {
		fmt.Fprintf(&b, "- CVSS score: `%.1f`\n", *d.FinalReport14d.CVSS)
	}
	fmt.Fprintf(&b, "- Technical description: %s\n", d.FinalReport14d.TechnicalDescription)
	fmt.Fprintf(&b, "- Severity and impact assessment: %s\n", d.FinalReport14d.ImpactAssessment)
	fmt.Fprintf(&b, "- Known malicious actors: %s\n", d.FinalReport14d.MaliciousActors)
	fmt.Fprintf(&b, "- Security update or corrective measure deployed: %s\n", d.FinalReport14d.SecurityUpdateDetails)

	if len(d.Submissions) > 0 {
		b.WriteString("\n## Human Submission Audit Log\n\n")
		for _, s := range d.Submissions {
			fmt.Fprintf(&b, "- Stage `%s`: submitted `%s` by `%s` (SRP Ref: `%s`) %s\n",
				s.Stage, s.SubmittedAt, s.SubmittedBy, s.ReferenceID, s.Notes)
		}
	}
	if len(d.MissingFields) > 0 {
		b.WriteString("\n## Missing Portal Fields\n\n")
		for _, m := range d.MissingFields {
			fmt.Fprintf(&b, "- `%s`\n", m)
		}
	}
	return b.String()
}

// RenderSRPPDF renders a printable ENISA SRP Article 14 draft packet PDF.
func RenderSRPPDF(d SRPDraft) []byte {
	wm := "HUMAN SUBMISSION REQUIRED (AUTO_SUBMIT=FALSE)"
	pdf := newPDFDoc("CRA Article 14 ENISA SRP Draft", wm)
	pdf.writeTitle("CRA ARTICLE 14 ENISA SRP DRAFT")
	pdf.writeSubtitle(fmt.Sprintf("Incident: %s  |  Advisory: %s  |  Generated: %s",
		d.IncidentID, d.EarlyWarning24h.CVE, d.GeneratedAt))
	pdf.writeRule()

	pdf.writeHeading("Manufacturer & Reporting Entity")
	pdf.writeKV("Manufacturer", d.Manufacturer.Name)
	pdf.writeKV("Postal Address", d.Manufacturer.PostalAddress)
	pdf.writeKV("Contact Email", d.Manufacturer.ContactEmail)
	pdf.writeKV("Coordinating CSIRT", d.CoordinatingCSIRT)
	pdf.writeKV("Automated Submission", "false (submit manually via ENISA SRP EU Login)")

	pdf.writeHeading("Stage 1: Early Warning (24h, Art. 14(2)(a))")
	pdf.writeKV("Deadline (UTC)", d.EarlyWarning24h.DeadlineUTC)
	pdf.writeKV("Detected At (UTC)", d.EarlyWarning24h.DetectedAtUTC)
	pdf.writeKV("Product / Version", d.EarlyWarning24h.Product+" "+d.EarlyWarning24h.Version)
	pdf.writeKV("Advisory / PURL", strings.TrimSpace(d.EarlyWarning24h.CVE+" "+d.EarlyWarning24h.PURL))
	pdf.writeKV("Affected Member States", strings.Join(d.EarlyWarning24h.AffectedMemberStates, ", "))
	pdf.writeParagraph(d.EarlyWarning24h.EventSummary)

	pdf.writeHeading("Stage 2: Vulnerability Notification (72h, Art. 14(2)(b))")
	pdf.writeKV("Deadline (UTC)", d.VulnerabilityNotify72h.DeadlineUTC)
	pdf.writeKV("Product Information", d.VulnerabilityNotify72h.ProductInfo)
	pdf.writeKV("Exploit Nature", d.VulnerabilityNotify72h.ExploitNature)
	pdf.writeKV("Corrective Measures Taken", d.VulnerabilityNotify72h.CorrectiveMeasures)
	pdf.writeKV("Recommended User Mitigations", d.VulnerabilityNotify72h.UserMitigations)
	pdf.writeKV("Sensitivity Level", d.VulnerabilityNotify72h.SensitivityLevel)

	pdf.writeHeading("Stage 3: Final Report (14d, Art. 14(2)(c))")
	pdf.writeKV("Deadline (UTC)", d.FinalReport14d.DeadlineUTC)
	if d.FinalReport14d.CVSS != nil {
		pdf.writeKV("CVSS Score", fmt.Sprintf("%.1f", *d.FinalReport14d.CVSS))
	}
	pdf.writeKV("Impact Assessment", d.FinalReport14d.ImpactAssessment)
	pdf.writeKV("Known Malicious Actors", d.FinalReport14d.MaliciousActors)
	pdf.writeKV("Security Update / Remedy", d.FinalReport14d.SecurityUpdateDetails)

	if len(d.Submissions) > 0 {
		pdf.writeHeading("Human Submission Audit Log")
		for _, s := range d.Submissions {
			pdf.writeBullet(fmt.Sprintf("[%s] %s by %s (Ref: %s) %s", s.Stage, s.SubmittedAt, s.SubmittedBy, s.ReferenceID, s.Notes))
		}
	}
	if len(d.MissingFields) > 0 {
		pdf.writeHeading("Missing Fields Before Portal Submission")
		for _, m := range d.MissingFields {
			pdf.writeBullet(m)
		}
	}
	return pdf.bytes()
}
