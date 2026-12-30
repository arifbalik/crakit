package backupagent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu           sync.Mutex
	backupBlock  chan struct{}
	backupCalled int
	checkCalled  int
	lastSubset   string
	appliedCal   string
	appliedEn    bool
	timerEnabled bool
	snapshots    []Snapshot
	journalLines []string
}

func (f *fakeRunner) RunBackup(_ context.Context, _ string, _ bool, env []string, onLine func(string)) (int, error) {
	f.mu.Lock()
	f.backupCalled++
	block := f.backupBlock
	f.mu.Unlock()

	pw := ""
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "RESTIC_PASSWORD="); ok {
			pw = v
		}
	}
	onLine("starting fake backup with leaked secret=" + pw)
	if block != nil {
		<-block
	}
	onLine("fake backup finished")
	return 0, nil
}

func (f *fakeRunner) RunCheck(_ context.Context, _ string, subset string, _ bool, _ []string, onLine func(string)) (int, error) {
	f.mu.Lock()
	f.checkCalled++
	f.lastSubset = subset
	f.mu.Unlock()
	onLine("checking " + subset)
	return 0, nil
}

func (f *fakeRunner) ListSnapshots(_ context.Context, _ string, _ bool, _ []string) ([]Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshots, nil
}

func (f *fakeRunner) TimerStatus(_ context.Context, timerFile, _ string) TimerState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return TimerState{
		Calendar: ReadTimerCalendar(timerFile),
		Enabled:  f.timerEnabled,
		Active:   f.timerEnabled,
		Managed:  true,
	}
}

func (f *fakeRunner) ApplyTimer(_ context.Context, timerFile, _, calendar string, enabled bool) error {
	if err := WriteTimerCalendar(timerFile, calendar); err != nil {
		return err
	}
	f.mu.Lock()
	f.appliedCal = calendar
	f.appliedEn = enabled
	f.timerEnabled = enabled
	f.mu.Unlock()
	return nil
}

func (f *fakeRunner) ValidateCalendar(_ context.Context, calendar string) error {
	return ValidateCalendarSyntax(calendar)
}

func (f *fakeRunner) RecentJournalLogs(_ context.Context, _ string, _ int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.journalLines
}

func TestRedactAndValidateHelpers(t *testing.T) {
	if got := RedactRepository("rest:https://backup:supersecret@bak.example.com/crakit"); strings.Contains(got, "supersecret") || !strings.Contains(got, "REDACTED") {
		t.Fatalf("expected password redaction in rest URL, got %q", got)
	}
	if got := RedactRepository("sftp:user:pass123@host:/srv/crakit"); strings.Contains(got, "pass123") || !strings.Contains(got, "REDACTED") {
		t.Fatalf("expected password redaction in sftp URL, got %q", got)
	}

	for _, bad := range []string{
		"",
		"relative/path",
		"/mnt/../etc/shadow",
		"s3:https://x.test/repo;rm -rf /",
		"s3:https://x.test/repo\nEVIL=1",
		"http://unsupported.example/repo",
	} {
		if err := ValidateRepository(bad); err == nil {
			t.Fatalf("expected ValidateRepository(%q) to fail", bad)
		}
	}
	for _, good := range []string{
		"/mnt/usb-backup/crakit",
		"s3:https://s3.example.com/crakit",
		"sftp:backup@host.example:/srv/crakit",
		"rest:https://backup.example:8000/crakit",
	} {
		if err := ValidateRepository(good); err != nil {
			t.Fatalf("expected ValidateRepository(%q) to pass, got %v", good, err)
		}
	}

	for _, bad := range []string{"", "-daily", "daily;reboot", "daily\nExecStart=evil"} {
		if err := ValidateCalendarSyntax(bad); err == nil {
			t.Fatalf("expected ValidateCalendarSyntax(%q) to fail", bad)
		}
	}
	for _, good := range []string{"*-*-* 03:15:00 UTC", "Sun *-*-* 04:00:00", "daily"} {
		if err := ValidateCalendarSyntax(good); err != nil {
			t.Fatalf("expected ValidateCalendarSyntax(%q) to pass, got %v", good, err)
		}
	}
}

func TestAgentAuthConfigRunSnapshotsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "backup.env")
	timerFile := filepath.Join(dir, "crakit-backup.timer")
	logDir := filepath.Join(dir, "logs")
	const token = "agent-secret-token-12345"
	const initialPw = "initial-restic-secret-999"

	runner := &fakeRunner{
		snapshots: []Snapshot{
			{ID: "abcdef1234567890", Time: "2026-12-29T03:15:00Z", Hostname: "cra-box", Paths: []string{"/src/pg_dumps"}},
		},
		journalLines: []string{"systemd backup ran with " + initialPw},
	}
	ag, err := New(Config{
		RootDir:       dir,
		Token:         token,
		BackupEnvFile: envFile,
		TimerFile:     timerFile,
		LogDir:        logDir,
		Runner:        runner,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := ag.Handler()

	// 1. Missing/bad token -> 401.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			r = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("X-Backup-Agent-Token", token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 2. PUT /v1/config saves repo, password (0600), retention, and timer, without echoing password.
	saveRec := doReq(http.MethodPut, "/v1/config", map[string]any{
		"repository":     "rest:https://bak:inlinepass@backup.example/crakit",
		"password":       initialPw,
		"keep_daily":     14,
		"keep_weekly":    8,
		"keep_monthly":   12,
		"keep_yearly":    3,
		"prune_enabled":  true,
		"timer_calendar": "*-*-* 04:30:00 UTC",
		"timer_enabled":  true,
	})
	if saveRec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/config failed: %d %s", saveRec.Code, saveRec.Body.String())
	}
	if strings.Contains(saveRec.Body.String(), initialPw) || strings.Contains(saveRec.Body.String(), "inlinepass") {
		t.Fatalf("PUT /v1/config leaked secret in response: %s", saveRec.Body.String())
	}
	var st StatusResponse
	if err := json.Unmarshal(saveRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.PasswordConfigured || st.RepositoryScheme != "rest" || st.Timer.Calendar != "*-*-* 04:30:00 UTC" || !st.Timer.Enabled {
		t.Fatalf("unexpected status after save: %+v", st)
	}
	if len(st.Warnings) == 0 {
		t.Fatalf("expected CRA 5-year retention warning for keep_yearly=3 with prune_enabled=true")
	}
	info, err := os.Stat(envFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup.env mode 0600, got err=%v mode=%v", err, info.Mode().Perm())
	}

	// 3. Updating config without password preserves existing RESTIC_PASSWORD.
	save2 := doReq(http.MethodPut, "/v1/config", map[string]any{
		"keep_yearly": 5,
	})
	if save2.Code != http.StatusOK {
		t.Fatalf("second PUT /v1/config failed: %d %s", save2.Code, save2.Body.String())
	}
	if gotPw := ReadEnvFile(envFile)["RESTIC_PASSWORD"]; gotPw != initialPw {
		t.Fatalf("expected existing RESTIC_PASSWORD to be preserved, got %q", gotPw)
	}

	// 4. Reject invalid repository and unknown fields.
	badRec := doReq(http.MethodPut, "/v1/config", map[string]any{"repository": "s3:bad;whoami"})
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on shell metachar repo, got %d", badRec.Code)
	}

	// 5. Run backup with blocking channel to test 409 single-flight guard and log secret redaction.
	runner.backupBlock = make(chan struct{})
	runRec := doReq(http.MethodPost, "/v1/run", nil)
	if runRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on POST /v1/run, got %d: %s", runRec.Code, runRec.Body.String())
	}
	dupRec := doReq(http.MethodPost, "/v1/run", nil)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 while backup is running, got %d", dupRec.Code)
	}
	close(runner.backupBlock)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		stRec := doReq(http.MethodGet, "/v1/status", nil)
		var cur StatusResponse
		_ = json.Unmarshal(stRec.Body.Bytes(), &cur)
		if !cur.Running && cur.LastJob != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	logsRec := doReq(http.MethodGet, "/v1/logs", nil)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/logs failed: %d", logsRec.Code)
	}
	if strings.Contains(logsRec.Body.String(), initialPw) {
		t.Fatalf("GET /v1/logs leaked RESTIC_PASSWORD: %s", logsRec.Body.String())
	}
	if !strings.Contains(logsRec.Body.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in sanitized logs: %s", logsRec.Body.String())
	}

	// 6. Check invalid subset -> 400, valid subset -> 202.
	badCheck := doReq(http.MethodPost, "/v1/check", map[string]string{"subset": "0%"})
	if badCheck.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 0%% subset, got %d", badCheck.Code)
	}
	okCheck := doReq(http.MethodPost, "/v1/check", map[string]string{"subset": "10%"})
	if okCheck.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for 10%% check, got %d: %s", okCheck.Code, okCheck.Body.String())
	}

	// 7. Snapshots endpoint.
	snapRec := doReq(http.MethodGet, "/v1/snapshots", nil)
	if snapRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/snapshots failed: %d %s", snapRec.Code, snapRec.Body.String())
	}
	if !strings.Contains(snapRec.Body.String(), "abcdef1234567890") {
		t.Fatalf("expected snapshot ID in response: %s", snapRec.Body.String())
	}
}

func TestAgentUnixSocketTransport(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	ag, err := New(Config{
		RootDir:       dir,
		Token:         "unix-tok",
		BackupEnvFile: filepath.Join(dir, "backup.env"),
		TimerFile:     filepath.Join(dir, "backup.timer"),
		Runner:        &fakeRunner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ag.Handler()}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "http://backup-agent/v1/status", nil)
	req.Header.Set("X-Backup-Agent-Token", "unix-tok")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("unix socket request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over unix socket, got %d", resp.StatusCode)
	}
}
