package triage

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/arifbalik/crakit/internal/compliance"
)

func initComplianceStore(cfg Config, stateDir string) *compliance.Store {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	cs, err := compliance.NewStore(filepath.Join(stateDir, "compliance"))
	if err != nil {
		return nil
	}
	teamSlug := strings.TrimSpace(cfg.OscratTeamSlug)
	if teamSlug == "" {
		teamSlug = "crakit"
	}
	_ = cs.EnsureOrgDefaults(teamSlug, teamSlug, cfg.OscratOrgAddress, cfg.OscratAuthEmail, "")
	return cs
}

func makeOpenBaoDossierSigner(cfg Config) compliance.DossierSigner {
	keyName := strings.TrimSpace(os.Getenv("CRAKIT_DOSSIER_SIGN_KEY"))
	if keyName == "" || cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return nil
	}
	return func(manifestBytes []byte) (compliance.DossierSignature, error) {
		ki, err := openBaoReadKey(cfg, keyName, 0)
		if err != nil {
			return compliance.DossierSignature{}, err
		}
		sum := sha256.Sum256(manifestBytes)
		var inputB64 string
		prehashed := false
		hashAlg := "sha2-256"
		if strings.EqualFold(ki.KeyType, "ed25519") {
			inputB64 = base64.StdEncoding.EncodeToString(manifestBytes)
		} else {
			inputB64 = base64.StdEncoding.EncodeToString(sum[:])
			prehashed = true
		}
		sresp, err := openBaoSign(cfg, keyName, inputB64, prehashed, hashAlg, "", "")
		if err != nil {
			return compliance.DossierSignature{}, err
		}
		return compliance.DossierSignature{
			Schema:         "crakit.dossier-signature.v1",
			Algorithm:      ki.KeyType,
			KeyID:          fmt.Sprintf("%s:v%d", ki.Key, sresp.KeyVersion),
			KeyHashSHA256:  ki.KeyHashSHA256,
			ManifestSHA256: hex.EncodeToString(sum[:]),
			SignatureB64:   sresp.SigBase64,
			PublicKeyPEM:   ki.PublicKeyPEM,
		}, nil
	}
}

func registerComplianceRoutes(mux *http.ServeMux, cfg Config, cs *compliance.Store) {
	if cs == nil {
		return
	}
	compliance.RegisterRoutes(mux, compliance.HTTPConfig{
		Store: cs,
		RequireAuth: func(r *http.Request) bool {
			if tok := strings.TrimSpace(r.Header.Get("X-Triage-Token")); tok != "" && hmac.Equal([]byte(tok), cfg.WebhookSecret) {
				return true
			}
			if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
				tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
				if tok != "" && hmac.Equal([]byte(tok), cfg.WebhookSecret) {
					return true
				}
			}
			// Trusted Authelia ForwardAuth header (only when SSO_ENABLED=true; Traefik strips untrusted headers).
			if strings.EqualFold(strings.TrimSpace(os.Getenv("SSO_ENABLED")), "true") &&
				strings.TrimSpace(r.Header.Get("Remote-User")) != "" {
				return true
			}
			return false
		},
		Signer:      makeOpenBaoDossierSigner(cfg),
		DTrackUIURL: strings.TrimSpace(os.Getenv("CRAKIT_DTRACK_UI_URL")),
		HawkbitUI:   strings.TrimSpace(os.Getenv("CRAKIT_HAWKBIT_UI_URL")),
	})
}

func recordComplianceWebhook(cs *compliance.Store, ev *StoredEvent) {
	if cs == nil || ev == nil {
		return
	}
	_ = cs.RecordVulnerability(ev.Product, ev.Version, compliance.VulnRecord{
		ID:                ev.CVE,
		PURL:              ev.PURL,
		CVSS:              ev.CVSS,
		EPSS:              ev.EPSS,
		KEV:               ev.KEV,
		ActivelyExploited: ev.ActivelyExploited,
		AffectedVendor:    ev.AffectedVendor,
		PatchedVersion:    ev.PatchedVersion,
		Recommendation:    ev.Recommendation,
		References:        append([]string(nil), ev.References...),
		VEXState:          ev.ExistingVEXStatus,
		VEXJustification:  ev.VEXJustification,
		VEXDetails:        ev.VEXDetails,
		Suppressed:        ev.Suppressed,
		Source:            ev.Source,
		DetectedAt:        ev.DetectedAt,
	}, ev.EventID, ev.EarlyWarning24h, ev.Notification72h, ev.FinalReport14d)
}

func recordComplianceRelease(cs *compliance.Store, rel ReleaseEvidence) string {
	if cs == nil {
		return ""
	}
	bucket := rel.S3Bucket
	if bucket == "" {
		bucket = "cra-evidence"
	}
	verSeg := "v" + strings.TrimPrefix(rel.Version, "v")
	arts := make([]compliance.ArtifactRecord, 0, len(rel.Files))
	for _, f := range rel.Files {
		arts = append(arts, compliance.ArtifactRecord{
			Name:       f.name,
			Role:       f.field,
			SizeBytes:  f.size,
			SHA256:     f.sha256,
			ArchiveURI: fmt.Sprintf("s3://%s/%s/%s/%s", bucket, rel.Product, verSeg, f.name),
		})
	}
	var signEv *compliance.SigningEvidence
	if rel.SigningKey != "" || rel.SigningKeyHash != "" {
		signEv = &compliance.SigningEvidence{
			Key:           rel.SigningKey,
			KeyType:       rel.SigningKeyType,
			KeyVersion:    rel.SigningKeyVersion,
			KeyHashSHA256: rel.SigningKeyHash,
			Algorithm:     rel.SigningAlgorithm,
			PublicKeyPEM:  rel.PublicKeyPEM,
		}
	}
	_, err := cs.RecordRelease(compliance.ReleaseInput{
		Product:          rel.Product,
		DisplayName:      rel.ProductMeta.DisplayName,
		Acronym:          rel.ProductMeta.Acronym,
		Description:      rel.ProductMeta.Description,
		ProductType:      rel.ProductMeta.Type,
		ProductCategory:  rel.ProductMeta.Category,
		Version:          rel.Version,
		Vendor:           rel.Vendor,
		ReleaseDate:      rel.ReleaseDate,
		SupportEndDate:   rel.SupportEndDate,
		RepositoryURL:    rel.RepositoryURL,
		GitRef:           rel.GitRef,
		CommitSHA:        rel.CommitSHA,
		CIWorkflow:       rel.CIWorkflow,
		CIRunURL:         rel.CIRunURL,
		DTrackStatus:     rel.DTrackStatus,
		HawkbitStatus:    rel.HawkbitStatus,
		Signing:          signEv,
		Artifacts:        arts,
	})
	if err != nil {
		return "error"
	}

	const maxStoredBlobBytes = 20 << 20
	for _, sf := range rel.SBOMFiles {
		if sf.size <= 0 || sf.size > maxStoredBlobBytes {
			continue
		}
		if raw, rerr := os.ReadFile(sf.path); rerr == nil && len(raw) > 0 {
			_, _, _ = cs.SaveVersionFile(rel.Product, rel.Version, "sbom", sf.name, raw)
		}
	}
	for _, cf := range rel.ConfigScanFiles {
		if cf.size <= 0 || cf.size > maxStoredBlobBytes {
			continue
		}
		if raw, rerr := os.ReadFile(cf.path); rerr == nil && len(raw) > 0 {
			_, _, _ = cs.SaveVersionFile(rel.Product, rel.Version, "config_scan", cf.name, raw)
		}
	}
	return "recorded"
}
