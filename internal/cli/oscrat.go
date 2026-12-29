package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/arifbalik/crakit/internal/triage"
)

func oscratClientFromRoot(root string) (*triage.OscratClient, triage.Config, error) {
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := strings.TrimSpace(os.Getenv("CRA_DOMAIN"))
	if domain == "" {
		domain = strings.TrimSpace(env["CRA_DOMAIN"])
	}
	if domain == "" {
		domain = "cra.local"
	}

	apiURL := strings.TrimSpace(os.Getenv("OSCRAT_API_URL"))
	if apiURL == "" {
		apiURL = "https://oscrat." + domain
	}
	teamSlug := strings.TrimSpace(os.Getenv("OSCRAT_TEAM_SLUG"))
	if teamSlug == "" {
		teamSlug = strings.TrimSpace(env["OSCRAT_TEAM_SLUG"])
	}
	if teamSlug == "" {
		teamSlug = "cra-lab"
	}
	email := strings.TrimSpace(os.Getenv("OSCRAT_AUTH_EMAIL"))
	if email == "" {
		email = strings.TrimSpace(env["OSCRAT_AUTH_EMAIL"])
	}
	if email == "" {
		email = "admin@" + domain
	}
	orgAddr := strings.TrimSpace(os.Getenv("OSCRAT_ORG_ADDRESS"))
	if orgAddr == "" {
		orgAddr = strings.TrimSpace(env["OSCRAT_ORG_ADDRESS"])
	}

	pwPath := filepath.Join(root, "secrets", "oscrat-admin.pass")
	pwRaw, err := os.ReadFile(pwPath)
	if err != nil {
		return nil, triage.Config{}, fmt.Errorf("missing %s: %w", pwPath, err)
	}
	pw := strings.TrimSpace(string(pwRaw))
	if pw == "" {
		return nil, triage.Config{}, fmt.Errorf("%s is empty", pwPath)
	}

	cfg := triage.Config{
		OscratAPIURL:       apiURL,
		OscratTeamSlug:     teamSlug,
		OscratAuthEmail:    email,
		OscratAuthPassword: pw,
		OscratOrgAddress:   orgAddr,
	}

	if dtKeyRaw, err := os.ReadFile(filepath.Join(root, "secrets", "dtrack-metrics.key")); err == nil {
		if dtKey := strings.TrimSpace(string(dtKeyRaw)); dtKey != "" {
			dtURL := strings.TrimSpace(os.Getenv("DT_URL"))
			if dtURL == "" {
				dtURL = "https://sbom-api." + domain
			}
			cfg.DTrackURL = dtURL
			cfg.DTrackAPIKey = dtKey
		}
	}

	if hbRaw, err := os.ReadFile(filepath.Join(root, "secrets", "hawkbit.properties")); err == nil {
		if hbPw := readHawkbitAdminPassFromText(string(hbRaw)); hbPw != "" {
			hbURL := strings.TrimSpace(os.Getenv("HAWKBIT_URL"))
			if hbURL == "" {
				hbURL = "https://ota." + domain
			}
			cfg.HawkbitURL = hbURL
			cfg.HawkbitUser = "admin"
			cfg.HawkbitPassword = hbPw
		}
	}

	client := triage.NewOscratClientWithHTTP(cfg, httpClientWithCA(root))
	return client, cfg, nil
}

func readHawkbitAdminPassFromText(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == "hawkbit.security.user.admin.password" {
			return strings.TrimPrefix(strings.TrimSpace(v), "{noop}")
		}
	}
	return ""
}

// RunBootstrapOSCRAT idempotently creates the initial OSCRAT admin user and default organization/team.
func RunBootstrapOSCRAT(root string) error {
	oc, cfg, err := oscratClientFromRoot(root)
	if err != nil {
		return err
	}
	if err := oc.Bootstrap(); err != nil {
		return err
	}
	fmt.Printf("Bootstrapped OSCRAT user '%s' and team '%s'.\n", cfg.OscratAuthEmail, cfg.OscratTeamSlug)
	return nil
}

func bootstrapOSCRATWithRetry(root string, dryRun bool) {
	if dryRun {
		fmt.Println("[dry-run] crakit bootstrap-oscrat (initial admin user + default team)")
		return
	}
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := strings.TrimSpace(env["CRA_DOMAIN"])
	if domain == "" {
		domain = "cra.local"
	}
	client := httpClientWithCA(root)
	healthURL := "https://oscrat." + domain + "/api/health"
	ready := false
	for i := 0; i < 24; i++ {
		resp, err := client.Get(healthURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		if i == 0 || (i+1)%6 == 0 {
			fmt.Printf("Waiting for OSCRAT (%d/24)...\n", i+1)
		}
		if i < 23 {
			time.Sleep(5 * time.Second)
		}
	}
	if !ready {
		fmt.Println("WARN: OSCRAT not ready for automatic bootstrap; re-run 'crakit bootstrap-oscrat' once up.")
		return
	}
	if err := RunBootstrapOSCRAT(root); err != nil {
		fmt.Printf("WARN: OSCRAT bootstrap failed (%v); re-run 'crakit bootstrap-oscrat'.\n", err)
	}
}

// RunSyncOSCRAT triggers an immediate OSCRAT sync for Dependency-Track findings/VEX,
// hawkBit OTA rollout history, or sanitized backup verification evidence.
func RunSyncOSCRAT(root string, args []string) error {
	fs := flag.NewFlagSet("sync-oscrat", flag.ExitOnError)
	backupStatus := fs.String("backup-status", "", "Record backup evidence status (ok|failed) instead of full DT/hawkBit sync")
	backupScheme := fs.String("backup-scheme", "", "Redacted backup transport scheme (e.g. s3, sftp, rest, external-mount)")
	backupVerified := fs.Bool("backup-verified", false, "Whether restic check passed")
	backupDBs := fs.String("backup-dbs", "", "Comma-separated list of dumped Postgres services")
	backupDetail := fs.String("backup-detail", "", "Optional sanitized backup summary note")
	_ = fs.Parse(args)

	oc, cfg, err := oscratClientFromRoot(root)
	if err != nil {
		return err
	}

	if *backupStatus != "" {
		var dbs []string
		for _, db := range strings.Split(*backupDBs, ",") {
			if db = strings.TrimSpace(db); db != "" {
				dbs = append(dbs, db)
			}
		}
		err := oc.SyncBackupStatus(triage.BackupSyncPayload{
			Timestamp:        time.Now().UTC().Format(time.RFC3339),
			Status:           *backupStatus,
			RepositoryScheme: *backupScheme,
			CheckVerified:    *backupVerified,
			Databases:        dbs,
			Detail:           *backupDetail,
		})
		if err != nil {
			return err
		}
		fmt.Println("Synced backup verification status to OSCRAT.")
		return nil
	}

	summary := triage.RunFullSync(cfg, oc)
	raw, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(raw))
	return nil
}
