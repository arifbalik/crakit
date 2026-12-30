package triage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	MaxBodyBytes      = 1 << 20   // 1 MiB for webhooks
	MaxIngestBytes    = 100 << 20 // 100 MiB for CI release ingest
	maxFormFieldBytes = 4 << 10   // 4 KiB per text form field

	retryTickInterval = 30 * time.Second
	retryBaseBackoff  = 30 * time.Second
	retryMaxBackoff   = 30 * time.Minute
	retryMaxAttempts  = 20
)

var (
	eventIDRe      = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	cveRe          = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]+$`)
	advisoryRe     = regexp.MustCompile(`^(GHSA|OSV|RUSTSEC|PYSEC)-[A-Za-z0-9-]+$`)
	purlRe         = regexp.MustCompile(`^pkg:[^\s]+$`)
	productRe      = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	versionRe      = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	sanitizeNameRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	sanitizeVerRe  = regexp.MustCompile(`[^A-Za-z0-9._+-]+`)
	nonAlnumRe     = regexp.MustCompile(`[^a-z0-9]+`)

	allowedKeys = map[string]bool{
		"event_id": true, "nonce": true, "signature": true, "cve": true,
		"advisory_id": true, "purl": true, "product": true, "version": true,
		"cvss": true, "cvss_version": true, "kev": true, "actively_exploited": true,
		"existing_vex_status": true, "source": true, "detected_at": true,
	}
)

type Config struct {
	Bind               string
	Port               int
	StateDir           string
	WebhookSecret      []byte
	OscratAPIURL       string
	OscratAPIToken     string
	OscratTeamSlug     string
	OscratAuthEmail    string
	OscratAuthPassword string
	OscratOrgAddress   string
	OscratSyncInterval time.Duration
	IngestToken        string
	IngestTokens       map[string]string
	SignToken          string
	SignTokens         map[string]string
	AlertWebhookURL    string
	MaxIngestBytes     int64
	DTrackURL          string
	DTrackAPIKey       string
	S3Endpoint         string
	S3AccessKey        string
	S3SecretKey        string
	S3Bucket           string
	HawkbitURL         string
	HawkbitUser        string
	HawkbitPassword    string
	OpenBaoURL            string
	OpenBaoToken          string
	Domain                string
	AdminPassword         string
	AdminTrustForwardAuth bool
	BackupAgentSocket     string
	BackupAgentToken      string
	BackupAgentURL        string
}

func loadIngestTokensFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("INGEST_TOKENS_FILE does not point to a readable file: %s", path)
	}
	tokens := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prod, tok, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("INGEST_TOKENS_FILE line %d: expected product=token", i+1)
		}
		prod = strings.TrimSpace(prod)
		tok = strings.TrimSpace(tok)
		if prod == "" || !productRe.MatchString(prod) {
			return nil, fmt.Errorf("INGEST_TOKENS_FILE line %d: invalid product %q", i+1, prod)
		}
		if tok == "" {
			return nil, fmt.Errorf("INGEST_TOKENS_FILE line %d: empty token for product %q", i+1, prod)
		}
		if _, dup := tokens[prod]; dup {
			return nil, fmt.Errorf("INGEST_TOKENS_FILE line %d: duplicate product %q", i+1, prod)
		}
		tokens[prod] = tok
	}
	return tokens, nil
}

func readSecretFile(path, envName string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s does not point to a readable file: %s", envName, path)
	}
	v := strings.TrimRight(string(raw), "\r\n")
	if v == "" {
		return "", fmt.Errorf("%s file is empty: %s", envName, path)
	}
	return v, nil
}

func readOptionalFile(path string) string {
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func LoadConfigFromEnv() (Config, error) {
	bind := strings.TrimSpace(os.Getenv("TRIAGE_BIND"))
	if bind == "" {
		bind = "0.0.0.0"
	}
	port := 8090
	if rawPort := strings.TrimSpace(os.Getenv("TRIAGE_PORT")); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return Config{}, fmt.Errorf("TRIAGE_PORT must be 1..65535, got %q", rawPort)
		}
		port = p
	}
	stateDir := strings.TrimSpace(os.Getenv("TRIAGE_STATE_DIR"))
	if stateDir == "" {
		stateDir = "/data"
	}
	secretFile := strings.TrimSpace(os.Getenv("TRIAGE_WEBHOOK_SECRET_FILE"))
	if secretFile == "" {
		return Config{}, errors.New("TRIAGE_WEBHOOK_SECRET_FILE is required")
	}
	secret, err := readSecretFile(secretFile, "TRIAGE_WEBHOOK_SECRET_FILE")
	if err != nil {
		return Config{}, err
	}

	oscratURL := strings.TrimSpace(os.Getenv("OSCRAT_API_URL"))
	if oscratURL != "" && !strings.HasPrefix(oscratURL, "http://") && !strings.HasPrefix(oscratURL, "https://") {
		return Config{}, errors.New("OSCRAT_API_URL must start with http:// or https://")
	}

	alertWebhookURL := strings.TrimSpace(os.Getenv("ALERT_WEBHOOK_URL"))
	if alertWebhookURL != "" && !strings.HasPrefix(alertWebhookURL, "http://") && !strings.HasPrefix(alertWebhookURL, "https://") {
		return Config{}, errors.New("ALERT_WEBHOOK_URL must start with http:// or https://")
	}

	var ingestTokens map[string]string
	if itf := strings.TrimSpace(os.Getenv("INGEST_TOKENS_FILE")); itf != "" {
		ingestTokens, err = loadIngestTokensFile(itf)
		if err != nil {
			return Config{}, err
		}
	}

	var signTokens map[string]string
	if stf := strings.TrimSpace(os.Getenv("SIGN_TOKENS_FILE")); stf != "" {
		signTokens, err = loadSignTokensFile(stf)
		if err != nil {
			return Config{}, err
		}
	}

	var oscratToken string
	if tf := strings.TrimSpace(os.Getenv("OSCRAT_API_TOKEN_FILE")); tf != "" {
		oscratToken, err = readSecretFile(tf, "OSCRAT_API_TOKEN_FILE")
		if err != nil {
			return Config{}, err
		}
	}

	s3Bucket := strings.TrimSpace(os.Getenv("S3_BUCKET"))
	if s3Bucket == "" {
		s3Bucket = "cra-evidence"
	}
	var s3Access, s3Secret string
	if s3CfgPath := strings.TrimSpace(os.Getenv("SEAWEED_S3_CONFIG_FILE")); s3CfgPath != "" {
		if raw, err := os.ReadFile(s3CfgPath); err == nil {
			var parsed struct {
				Identities []struct {
					Credentials []struct {
						AccessKey string `json:"accessKey"`
						SecretKey string `json:"secretKey"`
					} `json:"credentials"`
				} `json:"identities"`
			}
			if json.Unmarshal(raw, &parsed) == nil && len(parsed.Identities) > 0 && len(parsed.Identities[0].Credentials) > 0 {
				s3Access = parsed.Identities[0].Credentials[0].AccessKey
				s3Secret = parsed.Identities[0].Credentials[0].SecretKey
			}
		}
	}

	var hbUser, hbPass string
	if hbPath := strings.TrimSpace(os.Getenv("HAWKBIT_PROPS_FILE")); hbPath != "" {
		if raw, err := os.ReadFile(hbPath); err == nil {
			kv := map[string]string{}
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if k, v, ok := strings.Cut(line, "="); ok {
					kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
			if pw := strings.TrimPrefix(kv["hawkbit.security.user.admin.password"], "{noop}"); pw != "" {
				hbUser, hbPass = "admin", pw
			} else if pw := strings.TrimPrefix(kv["hawkbit.security.user.cra-admin.password"], "{noop}"); pw != "" {
				hbUser, hbPass = "cra-admin", pw
			} else if pw := strings.TrimPrefix(kv["spring.security.user.password"], "{noop}"); pw != "" {
				hbUser = kv["spring.security.user.name"]
				if hbUser == "" {
					hbUser = "admin"
				}
				hbPass = pw
			}
		}
	}

	syncInterval := 15 * time.Minute
	if rawSync := strings.TrimSpace(os.Getenv("OSCRAT_SYNC_INTERVAL")); rawSync != "" {
		if rawSync == "0" || rawSync == "0s" {
			syncInterval = 0
		} else {
			d, err := time.ParseDuration(rawSync)
			if err != nil || d < 0 {
				return Config{}, fmt.Errorf("OSCRAT_SYNC_INTERVAL must be a valid non-negative duration (e.g. 15m or 0), got %q", rawSync)
			}
			syncInterval = d
		}
	}

	domain := strings.TrimSpace(os.Getenv("CRA_DOMAIN"))
	if domain == "" {
		domain = "cra.local"
	}
	trustForwardAuth := strings.EqualFold(strings.TrimSpace(os.Getenv("ADMIN_TRUST_FORWARD_AUTH")), "true") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("SSO_ENABLED")), "true")

	return Config{
		Bind:                  bind,
		Port:                  port,
		StateDir:              stateDir,
		WebhookSecret:         []byte(secret),
		OscratAPIURL:          oscratURL,
		OscratAPIToken:        oscratToken,
		OscratTeamSlug:        strings.TrimSpace(os.Getenv("OSCRAT_TEAM_SLUG")),
		OscratAuthEmail:       strings.TrimSpace(os.Getenv("OSCRAT_AUTH_EMAIL")),
		OscratAuthPassword:    readOptionalFile(strings.TrimSpace(os.Getenv("OSCRAT_AUTH_PASSWORD_FILE"))),
		OscratOrgAddress:      strings.TrimSpace(os.Getenv("OSCRAT_ORG_ADDRESS")),
		OscratSyncInterval:    syncInterval,
		IngestToken:           readOptionalFile(strings.TrimSpace(os.Getenv("INGEST_TOKEN_FILE"))),
		IngestTokens:          ingestTokens,
		SignToken:             readOptionalFile(strings.TrimSpace(os.Getenv("SIGN_TOKEN_FILE"))),
		SignTokens:            signTokens,
		AlertWebhookURL:       alertWebhookURL,
		DTrackURL:             strings.TrimSpace(os.Getenv("DT_URL")),
		DTrackAPIKey:          readOptionalFile(strings.TrimSpace(os.Getenv("DT_API_KEY_FILE"))),
		S3Endpoint:            strings.TrimSpace(os.Getenv("S3_ENDPOINT")),
		S3AccessKey:           s3Access,
		S3SecretKey:           s3Secret,
		S3Bucket:              s3Bucket,
		HawkbitURL:            strings.TrimSpace(os.Getenv("HAWKBIT_URL")),
		HawkbitUser:           hbUser,
		HawkbitPassword:       hbPass,
		OpenBaoURL:            strings.TrimSpace(os.Getenv("OPENBAO_URL")),
		OpenBaoToken:          readOptionalFile(strings.TrimSpace(os.Getenv("OPENBAO_TOKEN_FILE"))),
		Domain:                domain,
		AdminPassword:         readOptionalFile(strings.TrimSpace(os.Getenv("ADMIN_UI_PASSWORD_FILE"))),
		AdminTrustForwardAuth: trustForwardAuth,
		BackupAgentSocket:     strings.TrimSpace(os.Getenv("BACKUP_AGENT_SOCKET")),
		BackupAgentToken:      readOptionalFile(strings.TrimSpace(os.Getenv("BACKUP_AGENT_TOKEN_FILE"))),
		BackupAgentURL:        strings.TrimSpace(os.Getenv("BACKUP_AGENT_URL")),
	}, nil
}

type StoredEvent struct {
	EventID           string            `json:"event_id"`
	Nonce             string            `json:"nonce"`
	CVE               string            `json:"cve"`
	AdvisoryID        string            `json:"advisory_id,omitempty"`
	PURL              string            `json:"purl"`
	Product           string            `json:"product"`
	Version           string            `json:"version"`
	CVSS              *float64          `json:"cvss,omitempty"`
	EPSS              *float64          `json:"epss,omitempty"`
	EPSSPercentile    *float64          `json:"epss_percentile,omitempty"`
	KEV               bool              `json:"kev"`
	ActivelyExploited bool              `json:"actively_exploited"`
	Recommendation    string            `json:"recommendation,omitempty"`
	PatchedVersion    string            `json:"patched_version,omitempty"`
	AffectedVendor    string            `json:"affected_vendor,omitempty"`
	ExistingVEXStatus string            `json:"existing_vex_status,omitempty"`
	VEXJustification  string            `json:"vex_justification,omitempty"`
	VEXDetails        string            `json:"vex_details,omitempty"`
	Suppressed        bool              `json:"suppressed,omitempty"`
	References        []string          `json:"references,omitempty"`
	Source            string            `json:"source,omitempty"`
	DetectedAt        string            `json:"detected_at"`
	ReceivedAt        string            `json:"received_at"`
	EarlyWarning24h   string            `json:"early_warning_24h,omitempty"`
	Notification72h   string            `json:"notification_72h,omitempty"`
	FinalReport14d    string            `json:"final_report_14d,omitempty"`
	DraftPath         string            `json:"draft_path,omitempty"`
	ForwardStatus     string            `json:"forward_status,omitempty"`
	LastForwardError  string            `json:"last_forward_error,omitempty"`
	RetryCount        int               `json:"retry_count,omitempty"`
	NextRetryAt       string            `json:"next_retry_at,omitempty"`
	AlertedStages     []string          `json:"alerted_stages,omitempty"`
	Deadlines         map[string]string `json:"-"`
}

func cloneEvent(ev *StoredEvent) *StoredEvent {
	if ev == nil {
		return nil
	}
	cp := *ev
	if ev.CVSS != nil {
		v := *ev.CVSS
		cp.CVSS = &v
	}
	if ev.EPSS != nil {
		v := *ev.EPSS
		cp.EPSS = &v
	}
	if ev.EPSSPercentile != nil {
		v := *ev.EPSSPercentile
		cp.EPSSPercentile = &v
	}
	if ev.References != nil {
		cp.References = slices.Clone(ev.References)
	}
	if ev.AlertedStages != nil {
		cp.AlertedStages = slices.Clone(ev.AlertedStages)
	}
	if ev.Deadlines != nil {
		cp.Deadlines = make(map[string]string, len(ev.Deadlines))
		for k, v := range ev.Deadlines {
			cp.Deadlines[k] = v
		}
	}
	return &cp
}

type Store struct {
	stateDir     string
	draftsDir    string
	stateFile    string
	mu           sync.Mutex
	events       map[string]*StoredEvent
	nonces       map[string]bool
	signingAudit []SigningAuditEntry
	auditLoaded  bool
}

func NewStore(stateDir string) (*Store, error) {
	draftsDir := filepath.Join(stateDir, "drafts")
	if err := os.MkdirAll(draftsDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		stateDir:  stateDir,
		draftsDir: draftsDir,
		stateFile: filepath.Join(stateDir, "state.json"),
		events:    map[string]*StoredEvent{},
		nonces:    map[string]bool{},
	}
	if raw, err := os.ReadFile(s.stateFile); err == nil && len(raw) > 0 {
		var list []*StoredEvent
		if json.Unmarshal(raw, &list) == nil {
			for _, ev := range list {
				s.events[ev.EventID] = ev
				s.nonces[ev.Nonce] = true
			}
		}
	}
	return s, nil
}

func (s *Store) persistLocked() error {
	list := make([]*StoredEvent, 0, len(s.events))
	for _, ev := range s.events {
		list = append(list, ev)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DetectedAt == list[j].DetectedAt {
			return list[i].EventID < list[j].EventID
		}
		return list[i].DetectedAt < list[j].DetectedAt
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.stateFile + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.stateFile)
}

func (s *Store) Record(ev *StoredEvent, detected time.Time) (bool, string, map[string]string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.events[ev.EventID]; ok {
		return false, "duplicate event_id", nil, "", nil
	}
	if s.nonces[ev.Nonce] {
		return false, "replayed nonce", nil, "", nil
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	ev.ReceivedAt = nowStr

	var deadlines map[string]string
	var draftPath string
	if ev.KEV || ev.ActivelyExploited {
		ew := detected.Add(24 * time.Hour).UTC().Format(time.RFC3339)
		n72 := detected.Add(72 * time.Hour).UTC().Format(time.RFC3339)
		fr := detected.Add(14 * 24 * time.Hour).UTC().Format(time.RFC3339)
		ev.EarlyWarning24h = ew
		ev.Notification72h = n72
		ev.FinalReport14d = fr
		deadlines = map[string]string{
			"early_warning_24h": ew,
			"notification_72h":  n72,
			"final_report_14d":  fr,
		}
		dp, err := s.writeDraft(ev, deadlines, nowStr)
		if err != nil {
			return false, "", nil, "", err
		}
		draftPath = dp
		ev.DraftPath = dp
	}

	s.events[ev.EventID] = cloneEvent(ev)
	s.nonces[ev.Nonce] = true
	if err := s.persistLocked(); err != nil {
		return false, "", nil, "", err
	}
	return true, "", deadlines, draftPath, nil
}

func (s *Store) Get(eventID string) (*StoredEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[eventID]
	if !ok {
		return nil, false
	}
	return cloneEvent(ev), true
}

func (s *Store) UpdateForwardStatus(eventID, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev, ok := s.events[eventID]; ok {
		ev.ForwardStatus = status
		_ = s.persistLocked()
	}
}

func (s *Store) RecordForwardResult(eventID, rawStatus string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[eventID]
	if !ok {
		return rawStatus
	}
	if isTransientOscratError(rawStatus) {
		ev.RetryCount++
		ev.LastForwardError = rawStatus
		if ev.RetryCount >= retryMaxAttempts {
			ev.ForwardStatus = "retry_exhausted"
			ev.NextRetryAt = ""
		} else {
			ev.ForwardStatus = "pending_retry"
			ev.NextRetryAt = now.UTC().Add(retryBackoff(ev.RetryCount)).Format(time.RFC3339)
		}
	} else {
		ev.ForwardStatus = rawStatus
		ev.LastForwardError = ""
		ev.NextRetryAt = ""
	}
	_ = s.persistLocked()
	return ev.ForwardStatus
}

func (s *Store) PendingRetries(now time.Time) []*StoredEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := now.UTC()
	var due []*StoredEvent
	for _, ev := range s.events {
		if ev.ForwardStatus != "pending_retry" {
			continue
		}
		if ev.NextRetryAt != "" {
			nextAt, err := time.Parse(time.RFC3339, ev.NextRetryAt)
			if err == nil && nextAt.After(nowUTC) {
				continue
			}
		}
		due = append(due, cloneEvent(ev))
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].DetectedAt == due[j].DetectedAt {
			return due[i].EventID < due[j].EventID
		}
		return due[i].DetectedAt < due[j].DetectedAt
	})
	return due
}

func (s *Store) KEVEvents() []*StoredEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []*StoredEvent
	for _, ev := range s.events {
		if ev.KEV || ev.ActivelyExploited {
			list = append(list, cloneEvent(ev))
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DetectedAt == list[j].DetectedAt {
			return list[i].EventID < list[j].EventID
		}
		return list[i].DetectedAt < list[j].DetectedAt
	})
	return list
}

func (s *Store) HasAlertedStage(eventID, stage string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[eventID]
	if !ok {
		return false
	}
	return slices.Contains(ev.AlertedStages, stage)
}

func (s *Store) MarkAlertedStage(eventID, stage string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[eventID]
	if !ok || slices.Contains(ev.AlertedStages, stage) {
		return
	}
	ev.AlertedStages = append(ev.AlertedStages, stage)
	_ = s.persistLocked()
}

func (s *Store) writeDraft(ev *StoredEvent, deadlines map[string]string, createdAt string) (string, error) {
	target := filepath.Join(s.draftsDir, ev.EventID+".json")
	if filepath.Dir(target) != s.draftsDir {
		return "", errors.New("invalid event_id path")
	}
	draft := map[string]any{
		"event_id":           ev.EventID,
		"cve":                ev.CVE,
		"purl":               ev.PURL,
		"product":            ev.Product,
		"version":            ev.Version,
		"kev":                ev.KEV,
		"actively_exploited": ev.ActivelyExploited,
		"detected_at":        ev.DetectedAt,
		"created_at":         createdAt,
		"deadlines":          deadlines,
		"status":             "draft_pending_human_review",
		"auto_submit":        false,
		"enisa_submitted":    false,
	}
	raw, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(s.draftsDir, "."+ev.EventID+".tmp")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", err
	}
	return target, nil
}

func (s *Store) ListDeadlines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	var list []*StoredEvent
	for _, ev := range s.events {
		if ev.KEV || ev.ActivelyExploited {
			list = append(list, ev)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].DetectedAt == list[j].DetectedAt {
			return list[i].EventID < list[j].EventID
		}
		return list[i].DetectedAt < list[j].DetectedAt
	})
	out := make([]map[string]any, 0, len(list))
	for _, ev := range list {
		ew, _ := time.Parse(time.RFC3339, ev.EarlyWarning24h)
		n72, _ := time.Parse(time.RFC3339, ev.Notification72h)
		fr, _ := time.Parse(time.RFC3339, ev.FinalReport14d)
		out = append(out, map[string]any{
			"event_id":           ev.EventID,
			"cve":                ev.CVE,
			"product":            ev.Product,
			"version":            ev.Version,
			"kev":                ev.KEV,
			"actively_exploited": ev.ActivelyExploited,
			"detected_at":        ev.DetectedAt,
			"early_warning_24h":  ev.EarlyWarning24h,
			"notification_72h":   ev.Notification72h,
			"final_report_14d":   ev.FinalReport14d,
			"remaining_seconds": map[string]int64{
				"early_warning_24h": int64(ew.Sub(now).Seconds()),
				"notification_72h":  int64(n72.Sub(now).Seconds()),
				"final_report_14d":  int64(fr.Sub(now).Seconds()),
			},
			"draft_path": ev.DraftPath,
		})
	}
	return out
}

func VerifySignature(secret, rawBody []byte, headerVal string) bool {
	if !strings.HasPrefix(headerVal, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(rawBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(headerVal), []byte(expected))
}

func isDTrackVulnGroup(grp string) bool {
	switch grp {
	case "NEW_VULNERABILITY", "NEW_VULNERABLE_DEPENDENCY",
		"GROUP_NEW_VULNERABILITY", "GROUP_NEW_VULNERABLE_DEPENDENCY":
		return true
	default:
		return false
	}
}

func isDTrackAuditGroup(grp string) bool {
	switch grp {
	case "PROJECT_AUDIT_CHANGE", "GROUP_PROJECT_AUDIT_CHANGE":
		return true
	default:
		return false
	}
}

func parseNotificationTimestamp(raw any) (time.Time, error) {
	if raw == nil {
		return time.Now().UTC(), nil
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return time.Now().UTC(), nil
		}
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return t.UTC(), nil
		}
		if t, err := time.Parse("2006-01-02T15:04:05.999999999", v); err == nil {
			return t.UTC(), nil
		}
		return time.Time{}, errors.New("invalid notification.timestamp")
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return time.Time{}, errors.New("invalid notification.timestamp")
		}
		if v >= 1e11 {
			return time.UnixMilli(int64(v)).UTC(), nil
		}
		sec, frac := math.Modf(v)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
	default:
		return time.Time{}, errors.New("invalid notification.timestamp")
	}
}

func parseEvent(rawBody []byte, sigHeader string) ([]*StoredEvent, time.Time, error) {
	var raw map[string]any
	if err := json.Unmarshal(rawBody, &raw); err != nil {
		return nil, time.Time{}, errors.New("invalid_json")
	}
	if notif, ok := raw["notification"].(map[string]any); ok {
		grp, _ := notif["group"].(string)
		if isDTrackVulnGroup(grp) {
			return normalizeDTrackEvent(notif, rawBody, sigHeader)
		}
		if isDTrackAuditGroup(grp) {
			return normalizeDTrackAuditEvent(notif, rawBody)
		}
	}
	ev, detected, err := validateNormalizedEvent(raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	return []*StoredEvent{ev}, detected, nil
}

func normalizeDTrackEvent(notif map[string]any, rawBody []byte, sigHeader string) ([]*StoredEvent, time.Time, error) {
	subj, _ := notif["subject"].(map[string]any)
	comp, _ := subj["component"].(map[string]any)
	var rawVulns []map[string]any
	if v, ok := subj["vulnerability"].(map[string]any); ok && v != nil {
		rawVulns = append(rawVulns, v)
	}
	if vs, exists := subj["vulnerabilities"]; exists && vs != nil {
		arr, ok := vs.([]any)
		if !ok {
			return nil, time.Time{}, errors.New("notification.subject.vulnerabilities must be an array")
		}
		for _, item := range arr {
			v, ok := item.(map[string]any)
			if !ok || v == nil {
				return nil, time.Time{}, errors.New("notification.subject.vulnerabilities entries must be objects")
			}
			rawVulns = append(rawVulns, v)
		}
	}
	if len(rawVulns) == 0 || comp == nil {
		return nil, time.Time{}, errors.New("notification.subject.vulnerability (or vulnerabilities) and component are required")
	}

	type parsedVuln struct {
		id             string
		kev            bool
		active         bool
		cvss           float64
		hasCVSS        bool
		epss           float64
		hasEPSS        bool
		epssPct        float64
		hasEPSSPct     bool
		recommendation string
		patchedVersion string
		references     []string
	}
	vulns := make([]parsedVuln, 0, len(rawVulns))
	seenVulns := make(map[string]bool, len(rawVulns))
	for _, vuln := range rawVulns {
		vulnID, _ := vuln["vulnId"].(string)
		if !cveRe.MatchString(vulnID) && !advisoryRe.MatchString(vulnID) {
			return nil, time.Time{}, errors.New("vulnerability.vulnId must be a valid CVE or advisory identifier")
		}
		if seenVulns[vulnID] {
			continue
		}
		seenVulns[vulnID] = true
		var cvssVal float64
		var hasCVSS bool
		if v, ok := vuln["cvssv3"].(float64); ok && v >= 0 && v <= 10 {
			cvssVal, hasCVSS = v, true
		} else if v, ok := vuln["cvssV3BaseScore"].(float64); ok && v >= 0 && v <= 10 {
			cvssVal, hasCVSS = v, true
		}
		var epssVal, epssPct float64
		var hasEPSS, hasEPSSPct bool
		if v, ok := vuln["epssScore"].(float64); ok && v > 0 && v <= 1 {
			epssVal, hasEPSS = v, true
		}
		if v, ok := vuln["epssPercentile"].(float64); ok && v > 0 && v <= 1 {
			epssPct, hasEPSSPct = v, true
		}
		vulns = append(vulns, parsedVuln{
			id:             vulnID,
			kev:            asBool(vuln["kev"]) || asBool(vuln["isKev"]),
			active:         asBool(vuln["activelyExploited"]) || asBool(vuln["actively_exploited"]),
			cvss:           cvssVal,
			hasCVSS:        hasCVSS,
			epss:           epssVal,
			hasEPSS:        hasEPSS,
			epssPct:        epssPct,
			hasEPSSPct:     hasEPSSPct,
			recommendation: strings.TrimSpace(asString(vuln["recommendation"])),
			patchedVersion: strings.TrimSpace(asString(vuln["patchedVersions"])),
			references:     extractReferenceURLs(vuln["references"], vulnID),
		})
	}

	compVendor := strings.TrimSpace(asString(comp["publisher"]))
	if compVendor == "" {
		compVendor = strings.TrimSpace(asString(comp["group"]))
	}

	purl, _ := comp["purl"].(string)
	if !purlRe.MatchString(purl) {
		cn := strings.Trim(sanitizeNameRe.ReplaceAllString(asString(comp["name"]), "-"), "-")
		cv := strings.Trim(sanitizeVerRe.ReplaceAllString(asString(comp["version"]), "-"), "-")
		if cn == "" {
			return nil, time.Time{}, errors.New("component.purl must be a valid pkg: URI")
		}
		if cv == "" {
			cv = "unknown"
		}
		purl = "pkg:generic/" + cn + "@" + cv
	}

	type target struct {
		prod string
		ver  string
	}
	sanitizeTarget := func(rawProd, rawVer string) target {
		if rawProd == "" {
			rawProd = asString(comp["name"])
		}
		prod := strings.Trim(sanitizeNameRe.ReplaceAllString(rawProd, "-"), "-")
		if prod == "" {
			prod = "unknown"
		}
		if rawVer == "" {
			rawVer = asString(comp["version"])
		}
		ver := strings.Trim(sanitizeVerRe.ReplaceAllString(rawVer, "-"), "-")
		if ver == "" {
			ver = "unknown"
		}
		return target{prod: prod, ver: ver}
	}

	var targets []target
	seenTargets := map[target]bool{}
	addTarget := func(rawProd, rawVer string) {
		t := sanitizeTarget(rawProd, rawVer)
		if !seenTargets[t] {
			seenTargets[t] = true
			targets = append(targets, t)
		}
	}
	if proj, ok := subj["project"].(map[string]any); ok && proj != nil {
		pname := asString(proj["name"])
		pver := asString(proj["version"])
		if pname != "" || pver != "" {
			addTarget(pname, pver)
		}
	}
	if aff, ok := subj["affectedProjects"].([]any); ok && len(aff) > 0 {
		for _, item := range aff {
			proj, _ := item.(map[string]any)
			if proj == nil {
				continue
			}
			addTarget(asString(proj["name"]), asString(proj["version"]))
		}
	}
	if len(targets) == 0 {
		addTarget("", "")
	}

	detected, err := parseNotificationTimestamp(notif["timestamp"])
	if err != nil {
		return nil, time.Time{}, err
	}
	sum := sha256.Sum256(rawBody)
	digest := hex.EncodeToString(sum[:])

	total := len(vulns) * len(targets)
	events := make([]*StoredEvent, 0, total)
	for _, v := range vulns {
		for _, t := range targets {
			evID := "dt-" + digest[:24]
			nonce := digest
			if total > 1 {
				perSum := sha256.Sum256([]byte(digest + "\x00" + v.id + "\x00" + t.prod + "\x00" + t.ver))
				perDigest := hex.EncodeToString(perSum[:])
				evID = "dt-" + perDigest[:24]
				nonce = perDigest
			}
			ev := &StoredEvent{
				EventID:           evID,
				Nonce:             nonce,
				CVE:               v.id,
				PURL:              purl,
				Product:           t.prod,
				Version:           t.ver,
				KEV:               v.kev,
				ActivelyExploited: v.active,
				Recommendation:    v.recommendation,
				PatchedVersion:    v.patchedVersion,
				AffectedVendor:    compVendor,
				References:        v.references,
				Source:            "dependency-track",
				DetectedAt:        detected.Format(time.RFC3339),
			}
			if v.hasCVSS {
				cv := v.cvss
				ev.CVSS = &cv
			}
			if v.hasEPSS {
				ep := v.epss
				ev.EPSS = &ep
			}
			if v.hasEPSSPct {
				ep := v.epssPct
				ev.EPSSPercentile = &ep
			}
			events = append(events, ev)
		}
	}
	return events, detected, nil
}

func normalizeDTrackAuditEvent(notif map[string]any, rawBody []byte) ([]*StoredEvent, time.Time, error) {
	subj, _ := notif["subject"].(map[string]any)
	analysis, _ := subj["analysis"].(map[string]any)
	comp, _ := subj["component"].(map[string]any)
	vuln, _ := subj["vulnerability"].(map[string]any)
	if analysis == nil || vuln == nil {
		return nil, time.Time{}, errors.New("notification.subject.analysis and vulnerability are required for PROJECT_AUDIT_CHANGE")
	}

	vulnID, _ := vuln["vulnId"].(string)
	if !cveRe.MatchString(vulnID) && !advisoryRe.MatchString(vulnID) {
		return nil, time.Time{}, errors.New("vulnerability.vulnId must be a valid CVE or advisory identifier")
	}

	purl := ""
	if comp != nil {
		purl, _ = comp["purl"].(string)
		if !purlRe.MatchString(purl) {
			cn := strings.Trim(sanitizeNameRe.ReplaceAllString(asString(comp["name"]), "-"), "-")
			cv := strings.Trim(sanitizeVerRe.ReplaceAllString(asString(comp["version"]), "-"), "-")
			if cn != "" {
				if cv == "" {
					cv = "unknown"
				}
				purl = "pkg:generic/" + cn + "@" + cv
			}
		}
	}
	if purl == "" {
		purl = "pkg:generic/unknown@unknown"
	}

	var prod, ver string
	if proj, ok := subj["project"].(map[string]any); ok && proj != nil {
		prod = strings.Trim(sanitizeNameRe.ReplaceAllString(asString(proj["name"]), "-"), "-")
		ver = strings.Trim(sanitizeVerRe.ReplaceAllString(asString(proj["version"]), "-"), "-")
	}
	if prod == "" && comp != nil {
		prod = strings.Trim(sanitizeNameRe.ReplaceAllString(asString(comp["name"]), "-"), "-")
	}
	if prod == "" {
		prod = "unknown"
	}
	if ver == "" && comp != nil {
		ver = strings.Trim(sanitizeVerRe.ReplaceAllString(asString(comp["version"]), "-"), "-")
	}
	if ver == "" {
		ver = "unknown"
	}

	detected, err := parseNotificationTimestamp(notif["timestamp"])
	if err != nil {
		return nil, time.Time{}, err
	}
	sum := sha256.Sum256(rawBody)
	digest := hex.EncodeToString(sum[:])

	var compVendor string
	if comp != nil {
		compVendor = strings.TrimSpace(asString(comp["publisher"]))
		if compVendor == "" {
			compVendor = strings.TrimSpace(asString(comp["group"]))
		}
	}

	ev := &StoredEvent{
		EventID:           "dt-audit-" + digest[:24],
		Nonce:             digest,
		CVE:               vulnID,
		PURL:              purl,
		Product:           prod,
		Version:           ver,
		KEV:               asBool(vuln["kev"]) || asBool(vuln["isKev"]),
		ActivelyExploited: asBool(vuln["activelyExploited"]) || asBool(vuln["actively_exploited"]),
		Recommendation:    strings.TrimSpace(asString(vuln["recommendation"])),
		PatchedVersion:    strings.TrimSpace(asString(vuln["patchedVersions"])),
		AffectedVendor:    compVendor,
		References:        extractReferenceURLs(vuln["references"], vulnID),
		ExistingVEXStatus: asString(analysis["state"]),
		VEXJustification:  asString(analysis["justification"]),
		VEXDetails:        asString(analysis["details"]),
		Suppressed:        asBool(analysis["suppressed"]) || asBool(analysis["isSuppressed"]),
		Source:            "dependency-track-vex",
		DetectedAt:        detected.Format(time.RFC3339),
	}
	if v, ok := vuln["cvssv3"].(float64); ok && v >= 0 && v <= 10 {
		ev.CVSS = &v
	} else if v, ok := vuln["cvssV3BaseScore"].(float64); ok && v >= 0 && v <= 10 {
		ev.CVSS = &v
	}
	if v, ok := vuln["epssScore"].(float64); ok && v > 0 && v <= 1 {
		ev.EPSS = &v
	}
	if v, ok := vuln["epssPercentile"].(float64); ok && v > 0 && v <= 1 {
		ev.EPSSPercentile = &v
	}
	return []*StoredEvent{ev}, detected, nil
}

func validateNormalizedEvent(raw map[string]any) (*StoredEvent, time.Time, error) {
	for k := range raw {
		if !allowedKeys[k] {
			return nil, time.Time{}, fmt.Errorf("unknown field: %s", k)
		}
	}
	reqStr := func(k string) (string, error) {
		v, ok := raw[k].(string)
		if !ok || v == "" {
			return "", fmt.Errorf("missing required string field: %s", k)
		}
		return v, nil
	}
	eventID, err := reqStr("event_id")
	if err != nil || !eventIDRe.MatchString(eventID) {
		return nil, time.Time{}, errors.New("invalid event_id")
	}
	nonce, err := reqStr("nonce")
	if err != nil || len(nonce) < 16 {
		return nil, time.Time{}, errors.New("invalid nonce")
	}
	if _, err := reqStr("signature"); err != nil {
		return nil, time.Time{}, errors.New("invalid signature")
	}
	cve, err := reqStr("cve")
	if err != nil || !cveRe.MatchString(cve) {
		return nil, time.Time{}, errors.New("invalid cve")
	}
	purl, err := reqStr("purl")
	if err != nil || !purlRe.MatchString(purl) {
		return nil, time.Time{}, errors.New("invalid purl")
	}
	prod, err := reqStr("product")
	if err != nil || !productRe.MatchString(prod) {
		return nil, time.Time{}, errors.New("invalid product")
	}
	ver, err := reqStr("version")
	if err != nil || !versionRe.MatchString(ver) {
		return nil, time.Time{}, errors.New("invalid version")
	}
	kev, ok := raw["kev"].(bool)
	if !ok {
		return nil, time.Time{}, errors.New("kev must be boolean")
	}
	detStr, err := reqStr("detected_at")
	if err != nil {
		return nil, time.Time{}, errors.New("invalid detected_at")
	}
	detected, err := time.Parse(time.RFC3339, detStr)
	if err != nil {
		return nil, time.Time{}, errors.New("detected_at must be RFC3339")
	}
	var advID string
	if advRaw, exists := raw["advisory_id"]; exists && advRaw != nil {
		adv, ok := advRaw.(string)
		if !ok || (adv != "" && !advisoryRe.MatchString(adv)) {
			return nil, time.Time{}, errors.New("invalid advisory_id")
		}
		advID = adv
	}
	ev := &StoredEvent{
		EventID:           eventID,
		Nonce:             nonce,
		CVE:               cve,
		AdvisoryID:        advID,
		PURL:              purl,
		Product:           prod,
		Version:           ver,
		KEV:               kev,
		ActivelyExploited: asBool(raw["actively_exploited"]),
		ExistingVEXStatus: asString(raw["existing_vex_status"]),
		Source:            asString(raw["source"]),
		DetectedAt:        detected.UTC().Format(time.RFC3339),
	}
	if cvss, ok := raw["cvss"].(float64); ok && cvss >= 0 && cvss <= 10 {
		ev.CVSS = &cvss
	}
	return ev, detected.UTC(), nil
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func normKey(s string) string {
	return nonAlnumRe.ReplaceAllString(strings.ToLower(s), "")
}

func isTransientOscratError(status string) bool {
	if status == "unreachable" || strings.HasPrefix(status, "oscrat_csrf_") {
		return true
	}
	for _, prefix := range []string{
		"oscrat_auth_5",
		"oscrat_join_5",
		"oscrat_team_5",
		"oscrat_http_5",
		"oscrat_products_5",
		"oscrat_product_create_5",
		"oscrat_versions_5",
		"oscrat_version_create_5",
		"http_5",
	} {
		if strings.HasPrefix(status, prefix) {
			return true
		}
	}
	return false
}

func retryBackoff(attempt int) time.Duration {
	d := retryBaseBackoff
	for i := 1; i < attempt && d < retryMaxBackoff; i++ {
		d *= 2
	}
	if d > retryMaxBackoff {
		return retryMaxBackoff
	}
	return d
}

func RetryPendingOnce(store *Store, client *OscratClient, now time.Time) int {
	if store == nil || client == nil || client.cfg.OscratAPIURL == "" {
		return 0
	}
	due := store.PendingRetries(now)
	for _, ev := range due {
		fs := client.Forward(ev)
		store.RecordForwardResult(ev.EventID, fs, now)
	}
	return len(due)
}

func sendAlertIfNeeded(cfg Config, store *Store, ev *StoredEvent, stage string) bool {
	if cfg.AlertWebhookURL == "" || store == nil || ev == nil || !(ev.KEV || ev.ActivelyExploited) {
		return false
	}
	if store.HasAlertedStage(ev.EventID, stage) {
		return false
	}
	payload := map[string]any{
		"event_id": ev.EventID,
		"cve":      ev.CVE,
		"product":  ev.Product,
		"version":  ev.Version,
		"stage":    stage,
		"deadlines": map[string]string{
			"early_warning_24h": ev.EarlyWarning24h,
			"notification_72h":  ev.Notification72h,
			"final_report_14d":  ev.FinalReport14d,
		},
		"auto_submit": false,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crakit alert marshal error (%s, %s): %v\n", ev.EventID, stage, err)
		return false
	}
	req, err := http.NewRequest(http.MethodPost, cfg.AlertWebhookURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "crakit alert request error (%s, %s): %v\n", ev.EventID, stage, err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "crakit alert webhook error (%s, %s): %v\n", ev.EventID, stage, err)
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "crakit alert webhook status %d (%s, %s)\n", resp.StatusCode, ev.EventID, stage)
		return false
	}
	store.MarkAlertedStage(ev.EventID, stage)
	return true
}

func CheckDeadlineAlertsOnce(cfg Config, store *Store, now time.Time) int {
	if cfg.AlertWebhookURL == "" || store == nil {
		return 0
	}
	nowUTC := now.UTC()
	sent := 0
	for _, ev := range store.KEVEvents() {
		checks := []struct {
			stage     string
			deadline  string
			threshold time.Duration
		}{
			{"early_warning_due", ev.EarlyWarning24h, 6 * time.Hour},
			{"notification_due", ev.Notification72h, 12 * time.Hour},
			{"final_report_due", ev.FinalReport14d, 24 * time.Hour},
		}
		for _, chk := range checks {
			if chk.deadline == "" {
				continue
			}
			dl, err := time.Parse(time.RFC3339, chk.deadline)
			if err != nil {
				continue
			}
			if dl.Sub(nowUTC) <= chk.threshold {
				if sendAlertIfNeeded(cfg, store, ev, chk.stage) {
					sent++
				}
			}
		}
	}
	return sent
}

type uploadedFile struct {
	field  string
	name   string
	path   string
	size   int64
	sha256 string
}

type switchWriter struct {
	w io.Writer
}

func (s *switchWriter) Write(p []byte) (int, error) {
	return s.w.Write(p)
}

func postMultipartFile(client *http.Client, targetURL string, headers map[string]string, fields [][2]string, fileField string, file uploadedFile) (int, []byte, error) {
	fh, err := os.Open(file.path)
	if err != nil {
		return 0, nil, err
	}
	defer fh.Close()

	var head, tail bytes.Buffer
	sw := &switchWriter{w: &head}
	mw := multipart.NewWriter(sw)
	for _, kv := range fields {
		if err := mw.WriteField(kv[0], kv[1]); err != nil {
			return 0, nil, err
		}
	}
	if _, err := mw.CreateFormFile(fileField, file.name); err != nil {
		return 0, nil, err
	}
	sw.w = &tail
	if err := mw.Close(); err != nil {
		return 0, nil, err
	}

	body := io.MultiReader(&head, io.LimitReader(fh, file.size), &tail)
	req, err := http.NewRequest(http.MethodPost, targetURL, body)
	if err != nil {
		return 0, nil, err
	}
	req.ContentLength = int64(head.Len()) + file.size + int64(tail.Len())
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

func ingestDTrack(cfg Config, product, version string, sbom uploadedFile) string {
	if cfg.DTrackURL == "" || cfg.DTrackAPIKey == "" {
		return "skipped_not_configured"
	}
	base := strings.TrimRight(cfg.DTrackURL, "/")
	client := &http.Client{Timeout: 2 * time.Minute}

	parentBody, _ := json.Marshal(map[string]any{"name": product, "active": true})
	preq, _ := http.NewRequest(http.MethodPut, base+"/api/v1/project", bytes.NewReader(parentBody))
	preq.Header.Set("X-Api-Key", cfg.DTrackAPIKey)
	preq.Header.Set("Content-Type", "application/json")
	preq.Header.Set("Accept", "application/json")
	if presp, err := client.Do(preq); err != nil {
		return "unreachable"
	} else {
		_, _ = io.Copy(io.Discard, presp.Body)
		presp.Body.Close()
		if presp.StatusCode != 200 && presp.StatusCode != 201 && presp.StatusCode != 409 {
			return fmt.Sprintf("dtrack_parent_http_%d", presp.StatusCode)
		}
	}

	fields := [][2]string{
		{"parentName", product},
		{"projectName", product},
		{"projectVersion", version},
		{"autoCreate", "true"},
		{"isLatest", "true"},
	}
	code, _, err := postMultipartFile(client, base+"/api/v1/bom", map[string]string{
		"X-Api-Key": cfg.DTrackAPIKey,
	}, fields, "bom", sbom)
	if err != nil {
		return "unreachable"
	}
	return fmt.Sprintf("http_%d", code)
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func encodeS3ObjectPath(bucket, product, version, relPath string) string {
	segs := []string{
		url.PathEscape(bucket),
		url.PathEscape(product),
		url.PathEscape("v" + strings.TrimPrefix(version, "v")),
	}
	for _, p := range strings.Split(relPath, "/") {
		if p != "" {
			segs = append(segs, url.PathEscape(p))
		}
	}
	return "/" + strings.Join(segs, "/")
}

func uploadSeaweedFSFile(client *http.Client, cfg Config, ep, host, bucket, product, version string, f uploadedFile) string {
	var body io.Reader = http.NoBody
	if f.size > 0 {
		fh, err := os.Open(f.path)
		if err != nil {
			return "read_error"
		}
		defer fh.Close()
		body = io.LimitReader(fh, f.size)
	}
	objPath := encodeS3ObjectPath(bucket, product, version, f.name)
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	pHash := f.sha256
	canonHdrs := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", host, pHash, amzDate)
	signedHdrs := "host;x-amz-content-sha256;x-amz-date"
	canonReq := fmt.Sprintf("PUT\n%s\n\n%s\n%s\n%s", objPath, canonHdrs, signedHdrs, pHash)
	cSum := sha256.Sum256([]byte(canonReq))
	scope := dateStamp + "/us-east-1/s3/aws4_request"
	sts := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(cSum[:]))
	k := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+cfg.S3SecretKey), dateStamp), "us-east-1"), "s3"), "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))

	req, err := http.NewRequest(http.MethodPut, ep+objPath, body)
	if err != nil {
		return "request_error"
	}
	req.ContentLength = f.size
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", pHash)
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", cfg.S3AccessKey, scope, signedHdrs, sig))
	resp, err := client.Do(req)
	if err != nil {
		return "unreachable"
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return fmt.Sprintf("http_%d", resp.StatusCode)
}

func ingestSeaweedFS(cfg Config, product, version string, files []uploadedFile) map[string]string {
	if cfg.S3Endpoint == "" || cfg.S3AccessKey == "" || cfg.S3SecretKey == "" {
		return map[string]string{"status": "skipped_not_configured"}
	}
	ep := strings.TrimRight(cfg.S3Endpoint, "/")
	u, err := url.Parse(ep)
	if err != nil {
		return map[string]string{"status": "invalid_endpoint"}
	}
	bucket := cfg.S3Bucket
	if bucket == "" {
		bucket = "cra-evidence"
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	results := map[string]string{}
	for _, f := range files {
		results[f.name] = uploadSeaweedFSFile(client, cfg, ep, u.Host, bucket, product, version, f)
	}
	return results
}

func ingestHawkbit(cfg Config, product, version, vendor, hawkbitType string, fws []uploadedFile) string {
	if cfg.HawkbitURL == "" || cfg.HawkbitUser == "" || cfg.HawkbitPassword == "" {
		return "skipped_not_configured"
	}
	smType, dsType, smSuffix := "os", "os", "-os"
	if hawkbitType == "app" || hawkbitType == "application" {
		smType, dsType, smSuffix = "application", "app", "-app"
	}
	base := strings.TrimRight(cfg.HawkbitURL, "/")
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.HawkbitUser+":"+cfg.HawkbitPassword))
	client := &http.Client{Timeout: 2 * time.Minute}

	post := func(path string, body []byte, ctype string) (int, []byte, error) {
		req, _ := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(body))
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", ctype)
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, raw, nil
	}

	smBody, _ := json.Marshal([]map[string]any{{
		"name": product + smSuffix, "version": version, "type": smType, "vendor": vendor,
		"description": "CI ingest " + version,
	}})
	code, raw, err := post("/rest/v1/softwaremodules", smBody, "application/json")
	if err != nil {
		return "unreachable"
	}
	if code == 409 {
		return "exists"
	}
	if code != 201 {
		return fmt.Sprintf("sm_http_%d", code)
	}
	var sms []struct {
		ID int64 `json:"id"`
	}
	if json.Unmarshal(raw, &sms) != nil || len(sms) == 0 {
		return "sm_parse_error"
	}
	smID := sms[0].ID

	for _, fw := range fws {
		hbFile := fw
		if strings.Contains(hbFile.name, "/") {
			hbFile.name = strings.ReplaceAll(hbFile.name, "/", "__")
		}
		acode, _, err := postMultipartFile(
			client,
			fmt.Sprintf("%s/rest/v1/softwaremodules/%d/artifacts", base, smID),
			map[string]string{
				"Authorization": auth,
				"Accept":        "application/json",
			},
			nil,
			"file",
			hbFile,
		)
		if err != nil {
			return "unreachable"
		}
		if acode != 200 && acode != 201 {
			return fmt.Sprintf("artifact_http_%d", acode)
		}
	}

	dsBody, _ := json.Marshal([]map[string]any{{
		"name": product + "-release", "version": version, "type": dsType,
		"description": "CI ingest " + version,
		"modules":     []map[string]int64{{"id": smID}},
	}})
	dcode, _, err := post("/rest/v1/distributionsets", dsBody, "application/json")
	if err != nil {
		return "unreachable"
	}
	if dcode == 200 || dcode == 201 || dcode == 409 {
		return "created"
	}
	return fmt.Sprintf("ds_http_%d", dcode)
}

func isMaxBytesErr(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

func writeMultipartErr(w http.ResponseWriter, err error) {
	if isMaxBytesErr(err) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_multipart"})
}

func hasAnyIngestToken(cfg Config, bearer string) bool {
	if bearer == "" {
		return false
	}
	matched := false
	if cfg.IngestToken != "" && hmac.Equal([]byte(bearer), []byte(cfg.IngestToken)) {
		matched = true
	}
	for _, tok := range cfg.IngestTokens {
		if tok != "" && hmac.Equal([]byte(bearer), []byte(tok)) {
			matched = true
		}
	}
	return matched
}

func ingestTokenAllowed(cfg Config, product, bearer string) bool {
	if bearer == "" {
		return false
	}
	if len(cfg.IngestTokens) > 0 {
		if scoped, ok := cfg.IngestTokens[product]; ok {
			return scoped != "" && hmac.Equal([]byte(bearer), []byte(scoped))
		}
	}
	return cfg.IngestToken != "" && hmac.Equal([]byte(bearer), []byte(cfg.IngestToken))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func NewHandler(cfg Config, store *Store) http.Handler {
	return newHandlerWithClient(cfg, store, NewOscratClient(cfg))
}

func newHandlerWithClient(cfg Config, store *Store, oscrat *OscratClient) http.Handler {
	mux := http.NewServeMux()
	if oscrat == nil {
		oscrat = NewOscratClient(cfg)
	}
	maxIngest := cfg.MaxIngestBytes
	if maxIngest <= 0 {
		maxIngest = MaxIngestBytes
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/deadlines", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		tok := r.Header.Get("X-Triage-Token")
		if tok == "" || !hmac.Equal([]byte(tok), cfg.WebhookSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"incidents": store.ListDeadlines()})
	})

	mux.HandleFunc("/webhook/dtrack", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if r.ContentLength > MaxBodyBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		if len(rawBody) > MaxBodyBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return
		}
		sig256 := r.Header.Get("X-Signature-256")
		sigWebhook := r.Header.Get("X-Webhook-Signature")
		tok := r.Header.Get("X-Triage-Token")
		validToken := tok != "" && hmac.Equal([]byte(tok), cfg.WebhookSecret)
		validSig := false
		sig := sig256
		if VerifySignature(cfg.WebhookSecret, rawBody, sig256) {
			validSig = true
		} else if VerifySignature(cfg.WebhookSecret, rawBody, sigWebhook) {
			validSig = true
			sig = sigWebhook
		} else if sig == "" {
			sig = sigWebhook
		}
		if !validToken && !validSig {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_signature"})
			return
		}
		events, detected, err := parseEvent(rawBody, sig)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		var eventResults []map[string]any
		var firstAccepted map[string]any
		acceptedCount := 0
		duplicateCount := 0
		lastConflict := "duplicate event_id"

		for _, ev := range events {
			inserted, conflict, deadlines, draftPath, err := store.Record(ev, detected)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "store_error"})
				return
			}
			if !inserted {
				duplicateCount++
				lastConflict = conflict
				eventResults = append(eventResults, map[string]any{
					"event_id": ev.EventID,
					"product":  ev.Product,
					"version":  ev.Version,
					"status":   "duplicate",
					"error":    conflict,
				})
				continue
			}
			acceptedCount++
			item := map[string]any{
				"event_id":      ev.EventID,
				"product":       ev.Product,
				"version":       ev.Version,
				"status":        "accepted",
				"draft_created": draftPath != "",
				"deadlines":     deadlines,
			}
			if cfg.OscratAPIURL != "" {
				rawFS := oscrat.Forward(ev)
				fs := store.RecordForwardResult(ev.EventID, rawFS, time.Now().UTC())
				item["forward_status"] = fs
			}
			if cfg.AlertWebhookURL != "" && (ev.KEV || ev.ActivelyExploited) {
				sendAlertIfNeeded(cfg, store, ev, "detected")
			}
			if firstAccepted == nil {
				firstAccepted = item
			}
			eventResults = append(eventResults, item)
		}

		if acceptedCount == 0 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": lastConflict})
			return
		}
		resp := map[string]any{
			"event_id":        firstAccepted["event_id"],
			"status":          "accepted",
			"draft_created":   firstAccepted["draft_created"],
			"deadlines":       firstAccepted["deadlines"],
			"accepted_count":  acceptedCount,
			"duplicate_count": duplicateCount,
			"events":          eventResults,
		}
		if fs, ok := firstAccepted["forward_status"]; ok {
			resp["forward_status"] = fs
		}
		writeJSON(w, http.StatusCreated, resp)
	})

	mux.HandleFunc("/v1/release", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if cfg.IngestToken == "" && len(cfg.IngestTokens) == 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "ingest_not_configured"})
			return
		}
		auth := r.Header.Get("Authorization")
		bearer := ""
		if strings.HasPrefix(auth, "Bearer ") {
			bearer = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
		if !hasAnyIngestToken(cfg, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if r.ContentLength > maxIngest {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxIngest)
		mr, err := r.MultipartReader()
		if err != nil {
			writeMultipartErr(w, err)
			return
		}

		var tempPaths []string
		defer func() {
			for _, p := range tempPaths {
				_ = os.Remove(p)
			}
		}()

		fields := map[string]string{}
		var files []uploadedFile
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				writeMultipartErr(w, err)
				return
			}

			field := part.FormName()
			rawName := partRawFilename(part)
			if rawName == "" {
				val, readErr := io.ReadAll(io.LimitReader(part, maxFormFieldBytes+1))
				_ = part.Close()
				if readErr != nil {
					writeMultipartErr(w, readErr)
					return
				}
				if len(val) > maxFormFieldBytes {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "form field too large"})
					return
				}
				if _, exists := fields[field]; !exists {
					fields[field] = strings.TrimSpace(string(val))
				}
				continue
			}

			safe, pathErr := sanitizeArtifactPath(rawName)
			if pathErr != nil {
				_, _ = io.Copy(io.Discard, part)
				_ = part.Close()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": pathErr.Error()})
				return
			}

			tmp, createErr := os.CreateTemp("", "crakit-ingest-*")
			if createErr != nil {
				_ = part.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "temp_file_error"})
				return
			}
			tmpPath := tmp.Name()
			tempPaths = append(tempPaths, tmpPath)
			hasher := sha256.New()
			n, copyErr := io.Copy(io.MultiWriter(tmp, hasher), part)
			closeErr := tmp.Close()
			_ = part.Close()
			if copyErr != nil {
				writeMultipartErr(w, copyErr)
				return
			}
			if closeErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "temp_file_error"})
				return
			}
			files = append(files, uploadedFile{
				field:  field,
				name:   safe,
				path:   tmpPath,
				size:   n,
				sha256: hex.EncodeToString(hasher.Sum(nil)),
			})
		}

		product := fields["product"]
		version := fields["version"]
		vendor := fields["vendor"]
		if vendor == "" {
			vendor = "crakit / " + product
		}
		if product == "" || product == "." || product == ".." || !productRe.MatchString(product) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or missing product"})
			return
		}
		if !ingestTokenAllowed(cfg, product, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if version == "" || version == "." || version == ".." || !versionRe.MatchString(version) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or missing version"})
			return
		}
		hawkbitType := fields["hawkbit_type"]
		if hawkbitType != "" && hawkbitType != "os" && hawkbitType != "app" && hawkbitType != "application" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid hawkbit_type"})
			return
		}
		prodType := fields["product_type"]
		if prodType != "" && !IsValidOscratProductType(prodType) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid product_type"})
			return
		}
		prodCat := fields["product_category"]
		if prodCat != "" && !IsValidOscratProductCategory(prodCat) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid product_category"})
			return
		}
		supportEndDate := fields["support_end_date"]
		if supportEndDate != "" {
			if t, err := time.Parse("2006-01-02", supportEndDate); err == nil {
				supportEndDate = t.UTC().Format(time.RFC3339)
			} else if t, err := time.Parse(time.RFC3339, supportEndDate); err == nil {
				supportEndDate = t.UTC().Format(time.RFC3339)
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid support_end_date"})
				return
			}
		}
		if len(files) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one file is required"})
			return
		}
		results := map[string]any{}
		var sbomFiles, fwFiles, cfgScanFiles, oscratSBOMFiles []uploadedFile
		for _, f := range files {
			switch f.field {
			case "sbom":
				sbomFiles = append(sbomFiles, f)
			case "firmware":
				fwFiles = append(fwFiles, f)
			case "config_scan":
				cfgScanFiles = append(cfgScanFiles, f)
			}
		}
		if len(sbomFiles) > 0 {
			var spdxBatch, cdxFiles []uploadedFile
			for _, sf := range sbomFiles {
				if isSPDXFile(sf) {
					spdxBatch = append(spdxBatch, sf)
				} else {
					cdxFiles = append(cdxFiles, sf)
				}
			}
			if len(spdxBatch) > 0 {
				converted, convErr := convertSPDXFilesToCycloneDX(product, version, spdxBatch)
				if convErr != nil {
					results["dtrack"] = "spdx_convert_error"
				} else {
					tempPaths = append(tempPaths, converted.path)
					cdxFiles = append(cdxFiles, converted)
				}
			}
			oscratSBOMFiles = append(oscratSBOMFiles, cdxFiles...)
			if len(cdxFiles) == 1 {
				results["dtrack"] = ingestDTrack(cfg, product, version, cdxFiles[0])
			} else if len(cdxFiles) > 1 {
				dtMap := make(map[string]string, len(cdxFiles))
				overall := "http_200"
				for _, sf := range cdxFiles {
					st := ingestDTrack(cfg, product, version, sf)
					dtMap[sf.name] = st
					if !strings.HasPrefix(st, "http_20") && overall == "http_200" {
						overall = st
					}
				}
				results["dtrack"] = overall
				results["dtrack_files"] = dtMap
			}
		}
		if len(fwFiles) > 0 {
			results["hawkbit"] = ingestHawkbit(cfg, product, version, vendor, hawkbitType, fwFiles)
		}
		s3Res := ingestSeaweedFS(cfg, product, version, files)
		results["seaweedfs"] = s3Res
		if oscrat.appConfigured() {
			firstNonEmpty := func(keys ...string) string {
				for _, k := range keys {
					if v := fields[k]; v != "" {
						return v
					}
				}
				return ""
			}
			relEv := ReleaseEvidence{
				Product: product,
				ProductMeta: ProductMeta{
					DisplayName: fields["product_name"],
					Acronym:     firstNonEmpty("product_acronym", "acronym"),
					Description: firstNonEmpty("product_description", "description"),
					Type:        prodType,
					Category:    prodCat,
				},
				Version:          version,
				Vendor:           vendor,
				HawkbitType:      hawkbitType,
				ReleaseDate:      fields["release_date"],
				SupportEndDate:   supportEndDate,
				RepositoryURL:    firstNonEmpty("repository_url", "repo_url"),
				GitRef:           fields["git_ref"],
				GitRefType:       fields["git_ref_type"],
				GitBranch:        fields["git_branch"],
				GitTag:           fields["git_tag"],
				CommitSHA:        firstNonEmpty("commit_sha", "git_sha"),
				CIWorkflow:       fields["ci_workflow"],
				CIRunID:          fields["ci_run_id"],
				CIRunURL:         fields["ci_run_url"],
				SigningKey:       fields["signing_key"],
				SigningKeyHash:   fields["signing_key_hash"],
				SigningAlgorithm: fields["signing_algorithm"],
				Files:            files,
				SBOMFiles:        oscratSBOMFiles,
				ConfigScanFiles:  cfgScanFiles,
				DTrackStatus:     asString(results["dtrack"]),
				HawkbitStatus:    asString(results["hawkbit"]),
				SeaweedResults:   s3Res,
				S3Bucket:         cfg.S3Bucket,
			}
			signKeyLookup := relEv.SigningKey
			if signKeyLookup == "" && hasRole(files, "signature") {
				signKeyLookup = product
			}
			if signKeyLookup != "" && cfg.OpenBaoURL != "" && cfg.OpenBaoToken != "" {
				if ki, kerr := openBaoReadKey(cfg, signKeyLookup, 0); kerr == nil {
					relEv.SigningKey = ki.Key
					relEv.SigningKeyType = ki.KeyType
					relEv.SigningKeyVersion = ki.LatestVersion
					if relEv.SigningKeyHash == "" {
						relEv.SigningKeyHash = ki.KeyHashSHA256
					}
					relEv.PublicKeyPEM = ki.PublicKeyPEM
				}
			}
			syncRes := oscrat.SyncReleaseDetailed(relEv)
			results["oscrat"] = syncRes.Status
			if syncRes.SbomReportStatus != "" {
				results["oscrat_sbom_report"] = syncRes.SbomReportStatus
			}
			if syncRes.VulnScanStatus != "" {
				results["oscrat_vuln_scan"] = syncRes.VulnScanStatus
			}
			if syncRes.RepositoryStatus != "" {
				results["oscrat_repository"] = syncRes.RepositoryStatus
			}
			if syncRes.ConfigScanStatus != "" {
				results["oscrat_config_scan"] = syncRes.ConfigScanStatus
			}
		}
		hashes := make(map[string]string, len(files))
		for _, f := range files {
			hashes[f.name] = f.sha256
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"status":  "ingested",
			"product": product,
			"version": version,
			"sha256":  hashes,
			"results": results,
		})
	})

	mux.HandleFunc("/v1/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		tok := r.Header.Get("X-Triage-Token")
		if tok == "" || !hmac.Equal([]byte(tok), cfg.WebhookSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		summary := RunFullSync(cfg, oscrat)
		writeJSON(w, http.StatusOK, summary)
	})

	mux.HandleFunc("/v1/sync/backup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		tok := r.Header.Get("X-Triage-Token")
		if tok == "" || !hmac.Equal([]byte(tok), cfg.WebhookSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		var payload BackupSyncPayload
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if !oscrat.appConfigured() {
			writeJSON(w, http.StatusOK, map[string]string{"status": "skipped_not_configured"})
			return
		}
		if err := oscrat.SyncBackupStatus(payload); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "oscrat_sync_failed", "detail": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "synced"})
	})

	registerSigningRoutes(mux, cfg, store, maxIngest)
	registerAdminRoutes(mux, cfg, store, oscrat)

	return mux
}

func startBackgroundLoop(ctx context.Context, cfg Config, store *Store, oscrat *OscratClient, interval time.Duration) <-chan struct{} {
	done := make(chan struct{})
	if interval <= 0 {
		interval = retryTickInterval
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var lastSync time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				now = now.UTC()
				if cfg.OscratAPIURL != "" {
					RetryPendingOnce(store, oscrat, now)
				}
				if cfg.AlertWebhookURL != "" {
					CheckDeadlineAlertsOnce(cfg, store, now)
				}
				if oscrat != nil && oscrat.appConfigured() && cfg.OscratSyncInterval > 0 {
					if lastSync.IsZero() || now.Sub(lastSync) >= cfg.OscratSyncInterval {
						lastSync = now
						RunFullSync(cfg, oscrat)
					}
				}
			}
		}
	}()
	return done
}

func Serve() error {
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		return err
	}
	store, err := NewStore(cfg.StateDir)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	oscrat := NewOscratClient(cfg)
	bgDone := startBackgroundLoop(ctx, cfg, store, oscrat, retryTickInterval)

	addr := fmt.Sprintf("%s:%d", cfg.Bind, cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           newHandlerWithClient(cfg, store, oscrat),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Fprintf(os.Stderr, "crakit serve listening on %s\n", addr)
	err = srv.ListenAndServe()
	cancel()
	<-bgDone
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
