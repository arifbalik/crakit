package cli

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	trailingWSRe = regexp.MustCompile(`[ \t]+$`)
	personalRe   = regexp.MustCompile(`10\.10\.10\.|(?i)cra_box`)
	homePathRe   = regexp.MustCompile(`/home/([A-Za-z0-9._-]+)/`)
	hygieneExts  = map[string]bool{
		".md": true, ".yml": true, ".yaml": true, ".tmpl": true,
		".sh": true, ".json": true, ".go": true,
	}
)

func hasPersonalRef(line string) bool {
	if personalRe.MatchString(line) {
		return true
	}
	for _, m := range homePathRe.FindAllStringSubmatch(line, -1) {
		if m[1] != "step" {
			return true
		}
	}
	return false
}

var allProfiles = []string{
	"local-ca", "oscrat", "oscrat-worker", "gitea", "gitlab", "ota",
	"observability", "vpn", "sso", "signing", "backup",
}

func RunClean(root string) error {
	targets := []string{
		"crakit",
		"config/traefik/dynamic.yml",
		"config/headscale/config.yaml",
		"config/authelia/configuration.yml",
		"config/grafana/provisioning/dashboards/crakit-overview.json",
	}
	for _, t := range targets {
		if err := os.RemoveAll(filepath.Join(root, t)); err != nil {
			return err
		}
	}
	fmt.Println("Cleaned build and rendered artifacts.")
	return nil
}

func RunCheck(root string) error {
	// 1. Shell syntax checks
	allSh, _ := filepath.Glob(filepath.Join(root, "host", "*.sh"))
	if len(allSh) > 0 {
		args := append([]string{"-n"}, allSh...)
		if err := runCmd(root, false, nil, "bash", args...); err != nil {
			return fmt.Errorf("bash -n failed: %w", err)
		}
	}
	if err := runCmd(root, false, nil, "sh", "-n", filepath.Join(root, "host", "with-secrets.sh")); err != nil {
		return fmt.Errorf("sh -n failed: %w", err)
	}
	fmt.Printf("OK shell (%d scripts)\n", len(allSh))

	// 2. JSON validation (native Go, no jq required)
	jsonFiles := []string{
		filepath.Join(root, "host", "daemon.json"),
		filepath.Join(root, "config", "grafana", "provisioning", "dashboards", "crakit-overview.json.tmpl"),
	}
	for _, f := range jsonFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("read %s: %w", f, err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("invalid JSON in %s: %w", f, err)
		}
	}
	fmt.Printf("OK json (%d files)\n", len(jsonFiles))

	// 3. Docker Compose validation across all profiles
	dcArgs := []string{"compose"}
	for _, p := range allProfiles {
		dcArgs = append(dcArgs, "--profile", p)
	}
	dcArgs = append(dcArgs, "config", "-q")
	if err := runCmd(root, false, nil, "docker", dcArgs...); err != nil {
		return fmt.Errorf("docker compose config failed: %w", err)
	}
	fmt.Println("OK compose")

	// 4. Go vet + unit tests with race detector
	if err := runCmd(root, false, nil, "go", "vet", "./..."); err != nil {
		return fmt.Errorf("go vet failed: %w", err)
	}
	if err := runCmd(root, false, nil, "go", "test", "-race", "./..."); err != nil {
		return fmt.Errorf("go test failed: %w", err)
	}
	fmt.Println("OK go vet & test -race")

	// 5. Hygiene: executable bits, trailing whitespace, personal paths/IPs
	for _, f := range allSh {
		info, err := os.Stat(f)
		if err != nil || info.Mode()&0o111 == 0 {
			return fmt.Errorf("not executable: %s", f)
		}
	}

	out, err := exec.Command("git", "-C", root, "ls-files").Output()
	if err != nil {
		return fmt.Errorf("git ls-files: %w", err)
	}
	for _, rel := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if rel == "" {
			continue
		}
		ext := filepath.Ext(rel)
		base := filepath.Base(rel)
		if !hygieneExts[ext] && base != "Dockerfile" {
			continue
		}
		full := filepath.Join(root, rel)
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if trailingWSRe.MatchString(line) {
				return fmt.Errorf("trailing whitespace at %s:%d", rel, i+1)
			}
			if rel != "internal/cli/check.go" && hasPersonalRef(line) {
				return fmt.Errorf("personal path or LAN IP at %s:%d", rel, i+1)
			}
		}
	}
	fmt.Println("OK hygiene")
	return nil
}
