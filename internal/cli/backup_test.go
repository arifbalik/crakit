package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runBackupSh copies host/backup.sh into a throwaway tree, drops in the given .env, puts a
// stub docker on PATH that logs every invocation, and returns the combined output plus exit code.
func runBackupSh(t *testing.T, dotEnv string, presetEnv []string) (string, int) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "host"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(repoRoot, "host", "backup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "host", "backup.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	if dotEnv != "" {
		if err := os.WriteFile(filepath.Join(root, ".env"), []byte(dotEnv), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stubDir := filepath.Join(root, "stub")
	if err := os.MkdirAll(stubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stubLog := filepath.Join(root, "docker.log")
	stub := "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$STUB_LOG\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(stubDir, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", filepath.Join(root, "host", "backup.sh"))
	cmd.Dir = root
	cmd.Env = append([]string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STUB_LOG=" + stubLog,
		"HOME=" + root,
	}, presetEnv...)
	out, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run backup.sh: %v", err)
	}
	logged, _ := os.ReadFile(stubLog)
	return string(out) + "\n--- stub docker log ---\n" + string(logged), code
}

// An empty KEY= in .env must not clobber a value already present in the environment, such as
// RESTIC_REPOSITORY or RESTIC_PASSWORD injected by crakit-backup.service via EnvironmentFile.
func TestBackupShEmptyDotEnvKeepsPresetEnv(t *testing.T) {
	const presetRepo = "s3:https://preset.example.invalid/repo"
	const presetPass = "preset-secret-value"
	out, code := runBackupSh(t,
		"RESTIC_REPOSITORY=\nRESTIC_PASSWORD=\n",
		[]string{"RESTIC_REPOSITORY=" + presetRepo, "RESTIC_PASSWORD=" + presetPass})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; output:\n%s", code, out)
	}
	if strings.Contains(out, "RESTIC_REPOSITORY is unset") {
		t.Fatalf("empty .env value clobbered the preset repository:\n%s", out)
	}
	if !strings.Contains(out, presetRepo) {
		t.Fatalf("preset RESTIC_REPOSITORY was not used by the backup command:\n%s", out)
	}
}

// A non-empty .env value still overrides a preset environment value.
func TestBackupShNonEmptyDotEnvWins(t *testing.T) {
	const fileRepo = "s3:https://from-dotenv.example.invalid/repo"
	const presetRepo = "s3:https://preset.example.invalid/repo"
	out, code := runBackupSh(t,
		"RESTIC_REPOSITORY="+fileRepo+"\n",
		[]string{"RESTIC_REPOSITORY=" + presetRepo, "RESTIC_PASSWORD=preset-secret-value"})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; output:\n%s", code, out)
	}
	if !strings.Contains(out, fileRepo) {
		t.Fatalf("non-empty .env value did not win:\n%s", out)
	}
	if strings.Contains(out, presetRepo) {
		t.Fatalf("preset value leaked into the backup command despite a non-empty .env value:\n%s", out)
	}
}

// With no repository configured anywhere, the script must fail loudly before touching Docker.
func TestBackupShUnsetRepositoryFails(t *testing.T) {
	out, code := runBackupSh(t, "", nil)
	if code == 0 {
		t.Fatalf("expected non-zero exit, got 0; output:\n%s", out)
	}
	if !strings.Contains(out, "RESTIC_REPOSITORY is unset") {
		t.Fatalf("expected unset-repository error, got:\n%s", out)
	}
	if strings.Contains(out, "--- stub docker log ---\n\n") {
		t.Fatalf("stub docker was invoked before the repository check:\n%s", out)
	}
}

func runBackupShArgs(t *testing.T, args []string, presetEnv []string) (string, int) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "host"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(repoRoot, "host", "backup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "host", "backup.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	stubDir := filepath.Join(root, "stub")
	if err := os.MkdirAll(stubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stubLog := filepath.Join(root, "docker.log")
	stub := "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$STUB_LOG\"\nexit 0\n"
	if err := os.WriteFile(filepath.Join(stubDir, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{filepath.Join(root, "host", "backup.sh")}, args...)
	cmd := exec.Command("bash", cmdArgs...)
	cmd.Dir = root
	cmd.Env = append([]string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STUB_LOG=" + stubLog,
		"HOME=" + root,
	}, presetEnv...)
	out, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run backup.sh: %v", err)
	}
	logged, _ := os.ReadFile(stubLog)
	return string(out) + "\n--- stub docker log ---\n" + string(logged), code
}

func TestBackupShCheckOnlySnapshotsAndRetentionPrune(t *testing.T) {
	baseEnv := []string{
		"RESTIC_REPOSITORY=s3:https://bak.example.invalid/repo",
		"RESTIC_PASSWORD=secret-pass",
	}

	out, code := runBackupShArgs(t, []string{"--check-only", "--check-subset", "10%"}, baseEnv)
	if code != 0 {
		t.Fatalf("--check-only failed (%d):\n%s", code, out)
	}
	if !strings.Contains(out, "restic check --read-data-subset=10%") || strings.Contains(out, "restic backup") {
		t.Fatalf("unexpected --check-only docker invocations:\n%s", out)
	}

	out, code = runBackupShArgs(t, []string{"--snapshots-json"}, baseEnv)
	if code != 0 {
		t.Fatalf("--snapshots-json failed (%d):\n%s", code, out)
	}
	if !strings.Contains(out, "restic snapshots --json") {
		t.Fatalf("unexpected --snapshots-json docker invocations:\n%s", out)
	}

	pruneEnv := append(append([]string{}, baseEnv...),
		"BACKUP_PRUNE=true",
		"BACKUP_KEEP_DAILY=14",
		"BACKUP_KEEP_YEARLY=5",
	)
	out, code = runBackupShArgs(t, nil, pruneEnv)
	if code != 0 {
		t.Fatalf("retention prune backup failed (%d):\n%s", code, out)
	}
	if !strings.Contains(out, "restic forget --prune --keep-daily 14 --keep-yearly 5") {
		t.Fatalf("expected restic forget --prune call in docker log:\n%s", out)
	}
}
