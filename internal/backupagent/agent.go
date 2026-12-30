package backupagent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultBackupEnvFile = "/etc/crakit/backup.env"
	DefaultTimerFile     = "/etc/systemd/system/crakit-backup.timer"
	DefaultTimerUnit     = "crakit-backup.timer"
	DefaultServiceUnit   = "crakit-backup.service"
	DefaultCalendar      = "*-*-* 03:15:00 UTC"

	maxConfigBodyBytes = 32 << 10
	maxLogLines        = 400
	maxJobHistory      = 25
)

var (
	calendarRe    = regexp.MustCompile(`^[A-Za-z0-9*:,./_ -]+$`)
	checkSubsetRe = regexp.MustCompile(`^([1-9][0-9]?|100)%$`)
	repoSchemeRe  = regexp.MustCompile(`^(s3|sftp|rest|rclone|azure|gs|b2):`)
	shellBadRe    = regexp.MustCompile("[\x00-\x1f\x7f`$;|&<>\"'\\\\]")
)

type Config struct {
	RootDir       string
	SocketPath    string
	Token         string
	BackupEnvFile string
	TimerFile     string
	TimerUnit     string
	ServiceUnit   string
	LogDir        string
	AllowLocalDev bool
	SocketGID     int
	Runner        Runner
}

type RetentionPolicy struct {
	KeepDaily    int  `json:"keep_daily"`
	KeepWeekly   int  `json:"keep_weekly"`
	KeepMonthly  int  `json:"keep_monthly"`
	KeepYearly   int  `json:"keep_yearly"`
	PruneEnabled bool `json:"prune_enabled"`
}

type TimerState struct {
	Calendar   string `json:"calendar"`
	Enabled    bool   `json:"enabled"`
	Active     bool   `json:"active"`
	NextElapse string `json:"next_elapse,omitempty"`
	Managed    bool   `json:"managed"`
}

type JobRecord struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	Subset     string `json:"subset,omitempty"`
	Status     string `json:"status"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Error      string `json:"error,omitempty"`
}

type Snapshot struct {
	ID       string   `json:"id"`
	ShortID  string   `json:"short_id"`
	Time     string   `json:"time"`
	Hostname string   `json:"hostname"`
	Username string   `json:"username,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

type StatusResponse struct {
	Connected          bool            `json:"connected"`
	Repository         string          `json:"repository"`
	RepositoryScheme   string          `json:"repository_scheme"`
	PasswordConfigured bool            `json:"password_configured"`
	Retention          RetentionPolicy `json:"retention"`
	Timer              TimerState      `json:"timer"`
	Running            bool            `json:"running"`
	CurrentJob         *JobRecord      `json:"current_job,omitempty"`
	LastJob            *JobRecord      `json:"last_job,omitempty"`
	Warnings           []string        `json:"warnings,omitempty"`
}

type ConfigUpdateRequest struct {
	Repository    *string `json:"repository,omitempty"`
	Password      *string `json:"password,omitempty"`
	KeepDaily     *int    `json:"keep_daily,omitempty"`
	KeepWeekly    *int    `json:"keep_weekly,omitempty"`
	KeepMonthly   *int    `json:"keep_monthly,omitempty"`
	KeepYearly    *int    `json:"keep_yearly,omitempty"`
	PruneEnabled  *bool   `json:"prune_enabled,omitempty"`
	TimerCalendar *string `json:"timer_calendar,omitempty"`
	TimerEnabled  *bool   `json:"timer_enabled,omitempty"`
}

type Runner interface {
	RunBackup(ctx context.Context, rootDir string, allowLocalDev bool, env []string, onLine func(string)) (int, error)
	RunCheck(ctx context.Context, rootDir string, subset string, allowLocalDev bool, env []string, onLine func(string)) (int, error)
	ListSnapshots(ctx context.Context, rootDir string, allowLocalDev bool, env []string) ([]Snapshot, error)
	TimerStatus(ctx context.Context, timerFile, timerUnit string) TimerState
	ApplyTimer(ctx context.Context, timerFile, timerUnit, calendar string, enabled bool) error
	ValidateCalendar(ctx context.Context, calendar string) error
	RecentJournalLogs(ctx context.Context, serviceUnit string, maxLines int) []string
}

type HostRunner struct{}

func (HostRunner) RunBackup(ctx context.Context, rootDir string, allowLocalDev bool, env []string, onLine func(string)) (int, error) {
	args := []string{filepath.Join(rootDir, "host", "backup.sh")}
	if allowLocalDev {
		args = append(args, "--allow-local-dev")
	}
	return runStreaming(ctx, rootDir, env, onLine, "bash", args...)
}

func (HostRunner) RunCheck(ctx context.Context, rootDir string, subset string, allowLocalDev bool, env []string, onLine func(string)) (int, error) {
	args := []string{filepath.Join(rootDir, "host", "backup.sh"), "--check-only", "--check-subset", subset}
	if allowLocalDev {
		args = append(args, "--allow-local-dev")
	}
	return runStreaming(ctx, rootDir, env, onLine, "bash", args...)
}

func (HostRunner) ListSnapshots(ctx context.Context, rootDir string, allowLocalDev bool, env []string) ([]Snapshot, error) {
	args := []string{filepath.Join(rootDir, "host", "backup.sh"), "--snapshots-json"}
	if allowLocalDev {
		args = append(args, "--allow-local-dev")
	}
	cmd := exec.CommandContext(ctx, "bash", args...)
	cmd.Dir = rootDir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return nil, fmt.Errorf("restic snapshots failed: %s", detail)
	}
	raw := bytes.TrimSpace(stdout.Bytes())
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return []Snapshot{}, nil
	}
	var snaps []Snapshot
	if err := json.Unmarshal(raw, &snaps); err != nil {
		return nil, fmt.Errorf("parse restic snapshots JSON: %w", err)
	}
	for i := range snaps {
		if snaps[i].ShortID == "" && len(snaps[i].ID) >= 8 {
			snaps[i].ShortID = snaps[i].ID[:8]
		}
	}
	return snaps, nil
}

func systemdManaged(timerFile string) bool {
	if os.Geteuid() != 0 {
		return false
	}
	clean := filepath.Clean(timerFile)
	if !strings.HasPrefix(clean, "/etc/systemd/system/") {
		return false
	}
	_, err := exec.LookPath("systemctl")
	return err == nil
}

func (HostRunner) TimerStatus(ctx context.Context, timerFile, timerUnit string) TimerState {
	st := TimerState{
		Calendar: ReadTimerCalendar(timerFile),
	}
	if !systemdManaged(timerFile) {
		return st
	}
	st.Managed = true
	if out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", "is-enabled", timerUnit).Output(); err == nil {
		st.Enabled = strings.TrimSpace(string(out)) == "enabled"
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", "is-active", timerUnit).Output(); err == nil {
		st.Active = strings.TrimSpace(string(out)) == "active"
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", "show", timerUnit, "--property=NextElapseUSecRealtime", "--value").Output(); err == nil {
		val := strings.TrimSpace(string(out))
		if val != "" && val != "n/a" {
			st.NextElapse = val
		}
	}
	return st
}

func (HostRunner) ValidateCalendar(ctx context.Context, calendar string) error {
	if err := ValidateCalendarSyntax(calendar); err != nil {
		return err
	}
	if _, err := exec.LookPath("systemd-analyze"); err == nil {
		out, err := exec.CommandContext(ctx, "systemd-analyze", "calendar", calendar).CombinedOutput()
		if err != nil {
			return fmt.Errorf("invalid systemd calendar %q: %s", calendar, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (HostRunner) ApplyTimer(ctx context.Context, timerFile, timerUnit, calendar string, enabled bool) error {
	if err := WriteTimerCalendar(timerFile, calendar); err != nil {
		return err
	}
	if !systemdManaged(timerFile) {
		return nil
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %s", strings.TrimSpace(string(out)))
	}
	action := "disable"
	if enabled {
		action = "enable"
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "--no-ask-password", action, "--now", timerUnit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s --now %s: %s", action, timerUnit, strings.TrimSpace(string(out)))
	}
	return nil
}

func (HostRunner) RecentJournalLogs(ctx context.Context, serviceUnit string, maxLines int) []string {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil
	}
	out, err := exec.CommandContext(ctx, "journalctl", "-u", serviceUnit, "-n", strconv.Itoa(maxLines), "--no-pager", "-o", "short-iso").Output()
	if err != nil {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func runStreaming(ctx context.Context, dir string, env []string, onLine func(string), name string, args ...string) (int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return 1, err
	}
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			onLine(sc.Text())
		}
	}()
	waitErr := cmd.Wait()
	_ = pw.Close()
	<-doneRead
	_ = pr.Close()
	if waitErr == nil {
		return 0, nil
	}
	if ee, ok := waitErr.(*exec.ExitError); ok {
		return ee.ExitCode(), waitErr
	}
	return 1, waitErr
}

func ValidateRepository(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("repository must not be empty")
	}
	if len(s) > 1024 {
		return errors.New("repository is too long")
	}
	if shellBadRe.MatchString(s) || strings.ContainsAny(s, " \t") {
		return errors.New("repository contains disallowed whitespace or control/shell characters")
	}
	if repoSchemeRe.MatchString(s) {
		return nil
	}
	if strings.HasPrefix(s, "/") {
		for _, seg := range strings.Split(s, "/") {
			if seg == ".." {
				return errors.New("repository path must not contain '..'")
			}
		}
		return nil
	}
	return errors.New("repository must start with an absolute mount path (/...) or supported scheme (s3:, sftp:, rest:, rclone:, azure:, gs:, b2:)")
}

func RepositoryScheme(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "unconfigured"
	}
	if m := repoSchemeRe.FindStringSubmatch(s); len(m) == 2 {
		return m[1]
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") {
		return "external-mount"
	}
	return "unknown"
}

func RedactRepository(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	prefix := ""
	rest := s
	if m := repoSchemeRe.FindString(s); m != "" && !strings.HasPrefix(s, m+"//") {
		prefix = m
		rest = strings.TrimPrefix(s, m)
	}
	if strings.Contains(rest, "://") {
		if u, err := url.Parse(rest); err == nil && u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(u.User.Username(), "REDACTED")
				return prefix + u.String()
			}
		}
	}
	// Handle restic sftp:user:pass@host:/path form if present.
	if at := strings.IndexByte(rest, '@'); at > 0 {
		creds := rest[:at]
		if colon := strings.IndexByte(creds, ':'); colon > 0 && !strings.Contains(creds[:colon], "/") {
			return prefix + creds[:colon] + ":REDACTED@" + rest[at+1:]
		}
	}
	return s
}

func ValidateCalendarSyntax(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("timer_calendar must not be empty")
	}
	if len(s) > 128 {
		return errors.New("timer_calendar is too long")
	}
	if strings.HasPrefix(s, "-") || strings.Contains(s, "..") && !strings.ContainsAny(s, "0123456789MonTueWedThuFriSatSun") {
		return errors.New("invalid timer_calendar syntax")
	}
	if !calendarRe.MatchString(s) {
		return errors.New("timer_calendar contains disallowed characters")
	}
	return nil
}

func ValidateCheckSubset(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "5%", nil
	}
	if strings.EqualFold(s, "all") {
		return "100%", nil
	}
	if !checkSubsetRe.MatchString(s) {
		return "", fmt.Errorf("invalid check subset %q (expected 1%%..100%%)", raw)
	}
	return s, nil
}

func ReadEnvFile(path string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func WriteEnvFileUpdates(path string, updates map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var lines []string
	if raw, err := os.ReadFile(path); err == nil {
		lines = strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	}
	remaining := make(map[string]string, len(updates))
	for k, v := range updates {
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("invalid newline/NUL in %s", k)
		}
		remaining[k] = v
	}
	out := make([]string, 0, len(lines)+len(remaining))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if k, _, ok := strings.Cut(trimmed, "="); ok {
				k = strings.TrimSpace(k)
				if val, exists := remaining[k]; exists {
					out = append(out, k+"="+val)
					delete(remaining, k)
					continue
				}
			}
		}
		out = append(out, line)
	}
	orderedKeys := []string{
		"RESTIC_REPOSITORY",
		"RESTIC_PASSWORD",
		"BACKUP_KEEP_DAILY",
		"BACKUP_KEEP_WEEKLY",
		"BACKUP_KEEP_MONTHLY",
		"BACKUP_KEEP_YEARLY",
		"BACKUP_PRUNE",
	}
	for _, k := range orderedKeys {
		if val, ok := remaining[k]; ok {
			out = append(out, k+"="+val)
			delete(remaining, k)
		}
	}
	for k, val := range remaining {
		out = append(out, k+"="+val)
	}
	content := strings.Join(out, "\n") + "\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func ReadTimerCalendar(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return DefaultCalendar
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "OnCalendar=") {
			if cal := strings.TrimSpace(strings.TrimPrefix(trimmed, "OnCalendar=")); cal != "" {
				return cal
			}
		}
	}
	return DefaultCalendar
}

func WriteTimerCalendar(path, calendar string) error {
	if err := ValidateCalendarSyntax(calendar); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	var content string
	if err != nil {
		content = fmt.Sprintf(`[Unit]
Description=Daily encrypted off-box backup timer for crakit

[Timer]
OnCalendar=%s
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
`, calendar)
	} else {
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		replaced := false
		for i, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "OnCalendar=") {
				lines[i] = "OnCalendar=" + calendar
				replaced = true
				break
			}
		}
		if !replaced {
			lines = append(lines, "OnCalendar="+calendar)
		}
		content = strings.Join(lines, "\n") + "\n"
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func RedactSecrets(line string, secrets []string) string {
	out := line
	for _, s := range secrets {
		if len(s) >= 4 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}

func parseNonNegInt(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type Agent struct {
	cfg Config

	mu         sync.Mutex
	running    bool
	currentJob *JobRecord
	history    []JobRecord
	logLines   []string
}

func New(cfg Config) (*Agent, error) {
	if cfg.Token == "" {
		return nil, errors.New("backup agent token is required")
	}
	if cfg.BackupEnvFile == "" {
		cfg.BackupEnvFile = DefaultBackupEnvFile
	}
	if cfg.TimerFile == "" {
		cfg.TimerFile = DefaultTimerFile
	}
	if cfg.TimerUnit == "" {
		cfg.TimerUnit = DefaultTimerUnit
	}
	if cfg.ServiceUnit == "" {
		cfg.ServiceUnit = DefaultServiceUnit
	}
	if cfg.Runner == nil {
		cfg.Runner = HostRunner{}
	}
	a := &Agent{cfg: cfg}
	a.loadPersistedHistory()
	return a, nil
}

func (a *Agent) historyFile() string {
	if a.cfg.LogDir == "" {
		return ""
	}
	return filepath.Join(a.cfg.LogDir, "history.json")
}

func (a *Agent) loadPersistedHistory() {
	hf := a.historyFile()
	if hf == "" {
		return
	}
	raw, err := os.ReadFile(hf)
	if err != nil {
		return
	}
	var saved struct {
		History  []JobRecord `json:"history"`
		LogLines []string    `json:"log_lines"`
	}
	if json.Unmarshal(raw, &saved) == nil {
		a.history = saved.History
		a.logLines = saved.LogLines
	}
}

func (a *Agent) persistHistoryLocked() {
	hf := a.historyFile()
	if hf == "" {
		return
	}
	if err := os.MkdirAll(a.cfg.LogDir, 0o700); err != nil {
		return
	}
	raw, err := json.MarshalIndent(map[string]any{
		"history":   a.history,
		"log_lines": a.logLines,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := hf + ".tmp"
	if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, hf)
	}
}

func (a *Agent) mergedEnvMap() map[string]string {
	merged := map[string]string{}
	// Load /etc/crakit/backup.env first, then non-empty values from repo .env (matching host/backup.sh).
	for k, v := range ReadEnvFile(a.cfg.BackupEnvFile) {
		merged[k] = v
	}
	if a.cfg.RootDir != "" {
		for k, v := range ReadEnvFile(filepath.Join(a.cfg.RootDir, ".env")) {
			if v == "" && merged[k] != "" {
				continue
			}
			merged[k] = v
		}
	}
	return merged
}

func (a *Agent) secretValues(envMap map[string]string) []string {
	var out []string
	for _, k := range []string{"RESTIC_PASSWORD", "AWS_SECRET_ACCESS_KEY", "B2_ACCOUNT_KEY", "AZURE_ACCOUNT_KEY"} {
		if v := envMap[k]; v != "" {
			out = append(out, v)
		}
	}
	if a.cfg.Token != "" {
		out = append(out, a.cfg.Token)
	}
	return out
}

func (a *Agent) commandEnv(envMap map[string]string) []string {
	env := os.Environ()
	for k, v := range envMap {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (a *Agent) buildStatus(ctx context.Context) StatusResponse {
	envMap := a.mergedEnvMap()
	repoRaw := strings.TrimSpace(envMap["RESTIC_REPOSITORY"])
	ret := RetentionPolicy{
		KeepDaily:    parseNonNegInt(envMap["BACKUP_KEEP_DAILY"]),
		KeepWeekly:   parseNonNegInt(envMap["BACKUP_KEEP_WEEKLY"]),
		KeepMonthly:  parseNonNegInt(envMap["BACKUP_KEEP_MONTHLY"]),
		KeepYearly:   parseNonNegInt(envMap["BACKUP_KEEP_YEARLY"]),
		PruneEnabled: strings.EqualFold(strings.TrimSpace(envMap["BACKUP_PRUNE"]), "true"),
	}
	timer := a.cfg.Runner.TimerStatus(ctx, a.cfg.TimerFile, a.cfg.TimerUnit)

	var warnings []string
	if repoRaw == "" {
		warnings = append(warnings, "RESTIC_REPOSITORY is not configured yet.")
	}
	if strings.TrimSpace(envMap["RESTIC_PASSWORD"]) == "" {
		warnings = append(warnings, "RESTIC_PASSWORD is not set in backup.env.")
	}
	if ret.PruneEnabled && ret.KeepYearly > 0 && ret.KeepYearly < 5 {
		warnings = append(warnings, "CRA guidance recommends retaining snapshots for at least 5 years (keep_yearly >= 5).")
	}

	a.mu.Lock()
	running := a.running
	var curCopy, lastCopy *JobRecord
	if a.currentJob != nil {
		cp := *a.currentJob
		curCopy = &cp
	}
	if len(a.history) > 0 {
		cp := a.history[0]
		lastCopy = &cp
	}
	a.mu.Unlock()

	return StatusResponse{
		Connected:          true,
		Repository:         RedactRepository(repoRaw),
		RepositoryScheme:   RepositoryScheme(repoRaw),
		PasswordConfigured: strings.TrimSpace(envMap["RESTIC_PASSWORD"]) != "",
		Retention:          ret,
		Timer:              timer,
		Running:            running,
		CurrentJob:         curCopy,
		LastJob:            lastCopy,
		Warnings:           warnings,
	}
}

func (a *Agent) startJob(action, subset string) (*JobRecord, error) {
	envMap := a.mergedEnvMap()
	if strings.TrimSpace(envMap["RESTIC_REPOSITORY"]) == "" {
		return nil, errors.New("RESTIC_REPOSITORY is not configured")
	}
	if strings.TrimSpace(envMap["RESTIC_PASSWORD"]) == "" {
		return nil, errors.New("RESTIC_PASSWORD is not configured")
	}
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return nil, errJobAlreadyRunning
	}
	job := &JobRecord{
		ID:        randomID(),
		Action:    action,
		Subset:    subset,
		Status:    "running",
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	a.running = true
	a.currentJob = job
	a.logLines = []string{fmt.Sprintf("[%s] starting %s (job %s)", job.StartedAt, action, job.ID)}
	cp := *job
	a.mu.Unlock()

	secrets := a.secretValues(envMap)
	cmdEnv := a.commandEnv(envMap)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()

		appendLine := func(line string) {
			clean := RedactSecrets(line, secrets)
			a.mu.Lock()
			a.logLines = append(a.logLines, clean)
			if len(a.logLines) > maxLogLines {
				a.logLines = a.logLines[len(a.logLines)-maxLogLines:]
			}
			a.mu.Unlock()
		}

		var (
			exitCode int
			runErr   error
		)
		if action == "check" {
			exitCode, runErr = a.cfg.Runner.RunCheck(ctx, a.cfg.RootDir, subset, a.cfg.AllowLocalDev, cmdEnv, appendLine)
		} else {
			exitCode, runErr = a.cfg.Runner.RunBackup(ctx, a.cfg.RootDir, a.cfg.AllowLocalDev, cmdEnv, appendLine)
		}

		fin := time.Now().UTC().Format(time.RFC3339)
		a.mu.Lock()
		rec := *a.currentJob
		rec.FinishedAt = fin
		rec.ExitCode = exitCode
		if runErr != nil || exitCode != 0 {
			rec.Status = "failed"
			if runErr != nil {
				rec.Error = RedactSecrets(runErr.Error(), secrets)
			}
		} else {
			rec.Status = "ok"
		}
		a.logLines = append(a.logLines, fmt.Sprintf("[%s] finished %s: status=%s exit=%d", fin, action, rec.Status, exitCode))
		if len(a.logLines) > maxLogLines {
			a.logLines = a.logLines[len(a.logLines)-maxLogLines:]
		}
		a.history = append([]JobRecord{rec}, a.history...)
		if len(a.history) > maxJobHistory {
			a.history = a.history[:maxJobHistory]
		}
		a.currentJob = nil
		a.running = false
		a.persistHistoryLocked()
		a.mu.Unlock()
	}()

	return &cp, nil
}

var errJobAlreadyRunning = errors.New("a backup or check job is already running")

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *Agent) Handler() http.Handler {
	mux := http.NewServeMux()

	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			tok := r.Header.Get("X-Backup-Agent-Token")
			if tok == "" || !hmac.Equal([]byte(tok), []byte(a.cfg.Token)) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/v1/status", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, a.buildStatus(r.Context()))
	}))

	mux.HandleFunc("/v1/config", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxConfigBodyBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		if len(raw) > maxConfigBodyBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return
		}
		var req ConfigUpdateRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}

		envUpdates := map[string]string{}
		if req.Repository != nil {
			repo := strings.TrimSpace(*req.Repository)
			if err := ValidateRepository(repo); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			envUpdates["RESTIC_REPOSITORY"] = repo
		}
		if req.Password != nil {
			pw := *req.Password
			if pw != "" {
				if strings.ContainsAny(pw, "\r\n\x00") {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must not contain newlines or NUL bytes"})
					return
				}
				envUpdates["RESTIC_PASSWORD"] = pw
			}
		}
		for _, pair := range []struct {
			name string
			ptr  *int
		}{
			{"BACKUP_KEEP_DAILY", req.KeepDaily},
			{"BACKUP_KEEP_WEEKLY", req.KeepWeekly},
			{"BACKUP_KEEP_MONTHLY", req.KeepMonthly},
			{"BACKUP_KEEP_YEARLY", req.KeepYearly},
		} {
			if pair.ptr != nil {
				if *pair.ptr < 0 || *pair.ptr > 3650 {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": pair.name + " must be between 0 and 3650"})
					return
				}
				envUpdates[pair.name] = strconv.Itoa(*pair.ptr)
			}
		}
		if req.PruneEnabled != nil {
			if *req.PruneEnabled {
				envUpdates["BACKUP_PRUNE"] = "true"
			} else {
				envUpdates["BACKUP_PRUNE"] = "false"
			}
		}

		if req.TimerCalendar != nil {
			cal := strings.TrimSpace(*req.TimerCalendar)
			if err := a.cfg.Runner.ValidateCalendar(r.Context(), cal); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}

		if len(envUpdates) > 0 {
			if err := WriteEnvFileUpdates(a.cfg.BackupEnvFile, envUpdates); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "write_backup_env_failed", "detail": err.Error()})
				return
			}
		}

		if req.TimerCalendar != nil || req.TimerEnabled != nil {
			curTimer := a.cfg.Runner.TimerStatus(r.Context(), a.cfg.TimerFile, a.cfg.TimerUnit)
			cal := curTimer.Calendar
			if req.TimerCalendar != nil {
				cal = strings.TrimSpace(*req.TimerCalendar)
			}
			enabled := curTimer.Enabled
			if req.TimerEnabled != nil {
				enabled = *req.TimerEnabled
			}
			if err := a.cfg.Runner.ApplyTimer(r.Context(), a.cfg.TimerFile, a.cfg.TimerUnit, cal, enabled); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update_timer_failed", "detail": err.Error()})
				return
			}
		}

		writeJSON(w, http.StatusOK, a.buildStatus(r.Context()))
	}))

	mux.HandleFunc("/v1/run", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		job, err := a.startJob("backup", "")
		if err != nil {
			if errors.Is(err, errJobAlreadyRunning) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusAccepted, job)
	}))

	mux.HandleFunc("/v1/check", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		subset := "5%"
		if r.Body != nil {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
			if len(bytes.TrimSpace(raw)) > 0 {
				var body struct {
					Subset string `json:"subset"`
				}
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&body); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
					return
				}
				parsed, err := ValidateCheckSubset(body.Subset)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				subset = parsed
			}
		}
		job, err := a.startJob("check", subset)
		if err != nil {
			if errors.Is(err, errJobAlreadyRunning) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusAccepted, job)
	}))

	mux.HandleFunc("/v1/snapshots", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		envMap := a.mergedEnvMap()
		if strings.TrimSpace(envMap["RESTIC_REPOSITORY"]) == "" || strings.TrimSpace(envMap["RESTIC_PASSWORD"]) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup repository and password must be configured first"})
			return
		}
		secrets := a.secretValues(envMap)
		snaps, err := a.cfg.Runner.ListSnapshots(r.Context(), a.cfg.RootDir, a.cfg.AllowLocalDev, a.commandEnv(envMap))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":  "snapshots_failed",
				"detail": RedactSecrets(err.Error(), secrets),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"repository": RedactRepository(envMap["RESTIC_REPOSITORY"]),
			"count":      len(snaps),
			"snapshots":  snaps,
		})
	}))

	mux.HandleFunc("/v1/logs", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		envMap := a.mergedEnvMap()
		secrets := a.secretValues(envMap)

		a.mu.Lock()
		running := a.running
		var cur *JobRecord
		if a.currentJob != nil {
			cp := *a.currentJob
			cur = &cp
		}
		hist := make([]JobRecord, len(a.history))
		copy(hist, a.history)
		lines := make([]string, len(a.logLines))
		copy(lines, a.logLines)
		a.mu.Unlock()

		journal := a.cfg.Runner.RecentJournalLogs(r.Context(), a.cfg.ServiceUnit, 80)
		for i := range journal {
			journal[i] = RedactSecrets(journal[i], secrets)
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"running":     running,
			"current_job": cur,
			"history":     hist,
			"lines":       lines,
			"journal":     journal,
		})
	}))

	return mux
}

func Serve(cfg Config) error {
	if cfg.SocketPath == "" {
		return errors.New("socket path is required")
	}
	agent, err := New(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o755); err != nil {
		return err
	}
	_ = os.Remove(cfg.SocketPath)

	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", cfg.SocketPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(cfg.SocketPath)
	}()

	gid := cfg.SocketGID
	if gid <= 0 {
		gid = 1000
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(cfg.SocketPath, 0, gid)
		_ = os.Chmod(cfg.SocketPath, 0o660)
	} else {
		_ = os.Chmod(cfg.SocketPath, 0o660)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	srv := &http.Server{
		Handler:           agent.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()
	fmt.Fprintf(os.Stderr, "crakit backup-agent listening on unix://%s\n", cfg.SocketPath)
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
