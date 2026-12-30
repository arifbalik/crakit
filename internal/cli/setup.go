package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/arifbalik/crakit/internal/triage"
)

var (
	slugRe          = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	bucketRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	oscratInstallRe = regexp.MustCompile(`curl -sSfL ([^|\n]+) \| sh -s -- ([^\n]+)`)
)

const (
	oscratCommit         = "c2e4eeb89f4a9469eda259a51e4f79e1f71b1c24"
	oscratTarballURL     = "https://codeload.github.com/UnicisTech/OSCRAT/tar.gz/" + oscratCommit
	oscratTarballSHA256  = "bcb2062c3870f687814ce5d8be06d898ad3503013b85448a85c3fbe847b1e5e3"
	oscratFrontendLocal  = "oscrat-frontend:local"
	oscratJobrunnerLocal = "oscrat-jobrunner:local"
)

func hasProfile(profiles, target string) bool {
	for _, p := range strings.Split(profiles, ",") {
		if strings.TrimSpace(p) == target {
			return true
		}
	}
	return false
}

func missingLocalOSCRATImages(env map[string]string, activeProfiles string, exists func(string) bool) (frontend, jobrunner bool) {
	fe := strings.TrimSpace(env["OSCRAT_FRONTEND_IMAGE"])
	if fe == "" {
		fe = oscratFrontendLocal
	}
	if fe == oscratFrontendLocal && !exists(fe) {
		frontend = true
	}
	jr := strings.TrimSpace(env["OSCRAT_JOBRUNNER_IMAGE"])
	if jr == "" {
		jr = oscratJobrunnerLocal
	}
	if hasProfile(activeProfiles, "oscrat-worker") && jr == oscratJobrunnerLocal && !exists(jr) {
		jobrunner = true
	}
	return frontend, jobrunner
}

func patchJobrunnerDockerfile(src string) (string, error) {
	installCount := 0
	patched := oscratInstallRe.ReplaceAllStringFunc(src, func(match string) string {
		installCount++
		parts := oscratInstallRe.FindStringSubmatch(match)
		return fmt.Sprintf("curl -sSfL --retry 5 --retry-delay 2 --retry-all-errors %s -o /tmp/install.sh && sh /tmp/install.sh %s && rm -f /tmp/install.sh", parts[1], parts[2])
	})
	if installCount < 2 {
		return "", fmt.Errorf("expected at least 2 installer curl lines in Dockerfile.jobrunner, matched %d", installCount)
	}
	const oldCmd = `CMD ["./node_modules/.bin/tsx"`
	if strings.Count(patched, oldCmd) != 1 {
		return "", fmt.Errorf("expected exactly 1 tsx CMD line in Dockerfile.jobrunner, matched %d", strings.Count(patched, oldCmd))
	}
	const tsxInstall = `RUN npm install --no-save --prefix /opt/tsx tsx@4.20.3 && mkdir -p ./node_modules/.bin && ln -sf /opt/tsx/node_modules/.bin/tsx ./node_modules/.bin/tsx`
	patched = strings.Replace(patched, oldCmd, tsxInstall+"\n\n"+oldCmd, 1)
	return patched, nil
}

func fetchOSCRATSource(tmpDir string) (string, error) {
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(oscratTarballURL)
	if err != nil {
		return "", fmt.Errorf("download OSCRAT %s: %w", oscratCommit[:7], err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download OSCRAT %s: HTTP %d", oscratCommit[:7], resp.StatusCode)
	}

	tarPath := filepath.Join(tmpDir, "oscrat.tar.gz")
	f, err := os.Create(tarPath)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		f.Close()
		return "", fmt.Errorf("save OSCRAT tarball: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != oscratTarballSHA256 {
		return "", fmt.Errorf("OSCRAT tarball sha256 mismatch: got %s, want %s", got, oscratTarballSHA256)
	}

	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		return "", err
	}
	cmd := exec.Command("tar", "-xzf", tarPath, "--strip-components=1", "-C", srcDir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("extract OSCRAT tarball: %w", err)
	}
	return srcDir, nil
}

func ensureLocalOSCRATImages(root string, env map[string]string, activeProfiles string, dryRun bool) (string, func(), error) {
	noop := func() {}
	needFE, needJR := missingLocalOSCRATImages(env, activeProfiles, func(img string) bool {
		return exec.Command("docker", "image", "inspect", img).Run() == nil
	})
	if !needFE && !needJR {
		return "", noop, nil
	}

	srcDir := strings.TrimSpace(env["OSCRAT_SRC"])
	if srcDir == "" {
		srcDir = "../OSCRAT"
	}
	if !filepath.IsAbs(srcDir) {
		srcDir = filepath.Join(root, srcDir)
	}
	hasLocalSrc := true
	if needFE {
		if _, err := os.Stat(filepath.Join(srcDir, "Dockerfile.frontend")); err != nil {
			hasLocalSrc = false
		}
	}
	if needJR {
		if _, err := os.Stat(filepath.Join(srcDir, "Dockerfile.jobrunner")); err != nil {
			hasLocalSrc = false
		}
	}

	if dryRun {
		if !hasLocalSrc {
			fmt.Printf("[dry-run] fetch %s (sha256 %s)\n", oscratTarballURL, oscratTarballSHA256[:12])
			srcDir = "<temp-oscrat-src>"
		}
		if needFE {
			fmt.Printf("[dry-run] docker build --network=host -f %s/Dockerfile.frontend --build-arg NEXT_PUBLIC_MATOMO_URL= --build-arg NEXT_PUBLIC_MATOMO_SITE_ID= -t %s %s\n", srcDir, oscratFrontendLocal, srcDir)
		}
		if needJR {
			fmt.Printf("[dry-run] docker build --network=host -f <patched-Dockerfile.jobrunner> -t %s %s\n", oscratJobrunnerLocal, srcDir)
		}
		return srcDir, noop, nil
	}

	tmpDir, err := os.MkdirTemp("", "crakit-oscrat-*")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	if !hasLocalSrc {
		fmt.Printf("Fetching pinned OSCRAT source (%s)...\n", oscratCommit[:7])
		srcDir, err = fetchOSCRATSource(tmpDir)
		if err != nil {
			cleanup()
			return "", noop, err
		}
	}

	if needFE {
		fmt.Printf("Building %s from %s...\n", oscratFrontendLocal, srcDir)
		feFile := filepath.Join(srcDir, "Dockerfile.frontend")
		if err := runCmd(root, false, []string{"DOCKER_BUILDKIT=0"}, "docker", "build",
			"--network=host",
			"-f", feFile,
			"--build-arg", "NEXT_PUBLIC_MATOMO_URL=",
			"--build-arg", "NEXT_PUBLIC_MATOMO_SITE_ID=",
			"-t", oscratFrontendLocal,
			srcDir); err != nil {
			cleanup()
			return "", noop, fmt.Errorf("build %s: %w", oscratFrontendLocal, err)
		}
	}

	if needJR {
		fmt.Printf("Building %s from %s...\n", oscratJobrunnerLocal, srcDir)
		raw, err := os.ReadFile(filepath.Join(srcDir, "Dockerfile.jobrunner"))
		if err != nil {
			cleanup()
			return "", noop, err
		}
		patched, err := patchJobrunnerDockerfile(string(raw))
		if err != nil {
			cleanup()
			return "", noop, err
		}
		jrFile := filepath.Join(tmpDir, "Dockerfile.jobrunner")
		if err := os.WriteFile(jrFile, []byte(patched), 0o600); err != nil {
			cleanup()
			return "", noop, err
		}
		if err := runCmd(root, false, []string{"DOCKER_BUILDKIT=0"}, "docker", "build",
			"--network=host",
			"-f", jrFile,
			"-t", oscratJobrunnerLocal,
			srcDir); err != nil {
			cleanup()
			return "", noop, fmt.Errorf("build %s: %w", oscratJobrunnerLocal, err)
		}
	}
	return srcDir, cleanup, nil
}

func shouldFallbackLoopback(host, domain string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	return d != "" && (h == d || strings.HasSuffix(h, "."+d))
}

func pullableServices(root, activeProfiles string, env map[string]string) []string {
	args := []string{"compose"}
	for _, p := range strings.Split(activeProfiles, ",") {
		if p = strings.TrimSpace(p); p != "" {
			args = append(args, "--profile", p)
		}
	}
	args = append(args, "config", "--services")
	cmd := exec.Command("docker", args...)
	cmd.Dir = root
	raw, err := cmd.Output()
	if err != nil {
		return nil
	}
	skip := map[string]bool{
		"triage-bridge":   true,
		"crakit-exporter": true,
	}
	fe := strings.TrimSpace(env["OSCRAT_FRONTEND_IMAGE"])
	if fe == "" || fe == oscratFrontendLocal {
		skip["oscrat-frontend"] = true
	}
	jr := strings.TrimSpace(env["OSCRAT_JOBRUNNER_IMAGE"])
	if jr == "" || jr == oscratJobrunnerLocal {
		skip["oscrat-jobrunner"] = true
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		svc := strings.TrimSpace(line)
		if svc != "" && !skip[svc] {
			out = append(out, svc)
		}
	}
	return out
}

func ensureOSCRATSchema(root, oscratSrc string, env map[string]string, dryRun bool) error {
	if dryRun {
		fmt.Println("[dry-run] apply OSCRAT Prisma migrations if WorkerJob table is missing")
		return nil
	}
	checkOut, err := exec.Command("docker", "compose", "exec", "-T", "oscrat-db",
		"psql", "-U", "oscrat", "-d", "oscrat", "-tAc", `SELECT to_regclass('public."WorkerJob"')`).Output()
	if err == nil && strings.Contains(string(checkOut), "WorkerJob") {
		return nil
	}

	prismaDir := ""
	tmpDir := ""
	defer func() {
		if tmpDir != "" {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	for _, cand := range []string{oscratSrc, strings.TrimSpace(env["OSCRAT_SRC"]), filepath.Join(root, "..", "OSCRAT")} {
		if cand == "" {
			continue
		}
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(root, cand)
		}
		if _, err := os.Stat(filepath.Join(cand, "packages", "model", "prisma", "schema.prisma")); err == nil {
			prismaDir = filepath.Join(cand, "packages", "model", "prisma")
			break
		}
	}
	if prismaDir == "" {
		tmpDir, err = os.MkdirTemp("", "crakit-prisma-src-*")
		if err != nil {
			return err
		}
		src, ferr := fetchOSCRATSource(tmpDir)
		if ferr != nil {
			return ferr
		}
		prismaDir = filepath.Join(src, "packages", "model", "prisma")
	}

	const nodeToolImg = "node:22.23.4-bookworm-slim"
	cacheDir := filepath.Join(os.TempDir(), "crakit-prisma-cli")
	if os.Geteuid() == 0 {
		cacheDir = "/var/cache/crakit/prisma-cli"
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "node_modules", ".bin", "prisma")); err != nil {
		fmt.Println("Installing prisma@6.7.0 CLI for OSCRAT schema migration...")
		if err := runCmd(root, false, nil, "docker", "run", "--rm", "--network=host",
			"-v", cacheDir+":/prisma-cli",
			nodeToolImg,
			"sh", "-eu", "-c", "CHECKPOINT_DISABLE=1 npm --prefix /prisma-cli install --no-save --no-audit --no-fund prisma@6.7.0"); err != nil {
			return fmt.Errorf("install prisma CLI: %w", err)
		}
	}

	netRaw, err := exec.Command("docker", "compose", "exec", "-T", "oscrat-db", "hostname").Output()
	_ = netRaw
	if err != nil {
		return fmt.Errorf("oscrat-db not ready for migration: %w", err)
	}
	dbIDRaw, err := exec.Command("docker", "compose", "ps", "-q", "oscrat-db").Output()
	if err != nil || strings.TrimSpace(string(dbIDRaw)) == "" {
		return fmt.Errorf("could not find oscrat-db container ID")
	}
	netNameRaw, err := exec.Command("docker", "inspect", strings.TrimSpace(string(dbIDRaw)),
		"--format", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}").Output()
	netName := strings.TrimSpace(string(netNameRaw))
	if err != nil || netName == "" {
		netName = "crakit_oscrat_internal"
	}

	fmt.Println("Applying OSCRAT Prisma migrations...")
	return runCmd(root, false, nil, "docker", "run", "--rm",
		"--network", netName,
		"-v", cacheDir+":/prisma-cli:ro",
		"-v", prismaDir+":/prisma:ro",
		"-v", filepath.Join(root, "secrets", "oscrat-db.pass")+":/run/secrets/oscrat-db.pass:ro",
		nodeToolImg,
		"sh", "-eu", "-c", `pw=$(tr -d "\r\n" < /run/secrets/oscrat-db.pass); export DATABASE_URL="postgresql://oscrat:${pw}@oscrat-db:5432/oscrat" CHECKPOINT_DISABLE=1; /prisma-cli/node_modules/.bin/prisma migrate deploy --schema=/prisma/schema.prisma`)
}

func LoadEnv(path string) map[string]string {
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
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

func runCmd(root string, dryRun bool, extraEnv []string, name string, args ...string) error {
	if dryRun {
		fmt.Printf("[dry-run] %s %s\n", name, strings.Join(args, " "))
		return nil
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Env = append(os.Environ(), extraEnv...)
	return cmd.Run()
}

func httpClientWithCA(root string) *http.Client {
	domain := LoadEnv(filepath.Join(root, ".env"))["CRA_DOMAIN"]
	if domain == "" {
		domain = "cra.local"
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caBytes, err := os.ReadFile(filepath.Join(root, "secrets", "tls", "ca.crt")); err == nil {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(caBytes)
		tlsCfg.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err == nil {
					return conn, nil
				}
				var dnsErr *net.DNSError
				host, port, splitErr := net.SplitHostPort(addr)
				if splitErr == nil && errors.As(err, &dnsErr) && shouldFallbackLoopback(host, domain) {
					return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
				}
				return nil, err
			},
		},
	}
}

func dtLogin(client *http.Client, apiURL, password string) string {
	form := url.Values{"username": {"admin"}, "password": {password}}
	req, _ := http.NewRequest(http.MethodPost, apiURL+"/api/v1/user/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ""
	}
	b, _ := io.ReadAll(resp.Body)
	return strings.TrimSpace(string(b))
}

const (
	dtrackWebhookRuleName   = "crakit-triage-bridge"
	dtrackWebhookSecretName = "CRAKIT_TRIAGE_WEBHOOK_SECRET"
)

func ensureDTrackWebhookSecret(client *http.Client, apiURL, jwt, secret string) error {
	createBody, err := json.Marshal(map[string]string{
		"name":        dtrackWebhookSecretName,
		"description": "crakit triage-bridge webhook token",
		"value":       secret,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, apiURL+"/api/v2/secrets", bytes.NewReader(createBody))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("create secret request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	case http.StatusConflict:
		patchBody, err := json.Marshal(map[string]string{
			"value": secret,
		})
		if err != nil {
			return err
		}
		preq, err := http.NewRequest(http.MethodPatch, apiURL+"/api/v2/secrets/"+dtrackWebhookSecretName, bytes.NewReader(patchBody))
		if err != nil {
			return err
		}
		preq.Header.Set("Authorization", "Bearer "+jwt)
		preq.Header.Set("Content-Type", "application/json")
		presp, err := client.Do(preq)
		if err != nil {
			return fmt.Errorf("update secret request failed: %w", err)
		}
		_, _ = io.Copy(io.Discard, presp.Body)
		presp.Body.Close()
		switch presp.StatusCode {
		case http.StatusOK, http.StatusNoContent, http.StatusNotModified:
			return nil
		default:
			return fmt.Errorf("update secret HTTP %d", presp.StatusCode)
		}
	default:
		return fmt.Errorf("create secret HTTP %d", resp.StatusCode)
	}
}

func provisionDTrackWebhook(client *http.Client, apiURL, jwt, root string) {
	secRaw, err := os.ReadFile(filepath.Join(root, "secrets", "triage-webhook.secret"))
	if err != nil || strings.TrimSpace(string(secRaw)) == "" {
		return
	}
	webhookSecret := strings.TrimSpace(string(secRaw))
	apiURL = strings.TrimRight(apiURL, "/")

	// Secret Manager first: DT v5 accepts schema-valid authHeaderValue secret names even if missing, then fails at runtime.
	if err := ensureDTrackWebhookSecret(client, apiURL, jwt, webhookSecret); err != nil {
		fmt.Printf("WARN: could not provision Dependency-Track secret %s (%v); skipping webhook rule creation.\n", dtrackWebhookSecretName, err)
		return
	}

	// Check if rule already exists.
	req, _ := http.NewRequest(http.MethodGet, apiURL+"/api/v1/notification/rule", nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("WARN: could not list Dependency-Track webhook rules (%v).\n", err)
		return
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Printf("WARN: could not list Dependency-Track webhook rules (HTTP %d).\n", resp.StatusCode)
		return
	}
	var rules []struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&rules)
	resp.Body.Close()
	for _, r := range rules {
		if r.Name == dtrackWebhookRuleName {
			fmt.Println("Dependency-Track webhook rule 'crakit-triage-bridge' already configured.")
			return
		}
	}

	// Find Webhook publisher UUID (DT v5 uses extensionName == "webhook").
	preq, _ := http.NewRequest(http.MethodGet, apiURL+"/api/v1/notification/publisher", nil)
	preq.Header.Set("Authorization", "Bearer "+jwt)
	presp, err := client.Do(preq)
	if err != nil {
		fmt.Printf("WARN: could not list Dependency-Track notification publishers (%v).\n", err)
		return
	}
	if presp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, presp.Body)
		presp.Body.Close()
		fmt.Printf("WARN: could not list Dependency-Track notification publishers (HTTP %d).\n", presp.StatusCode)
		return
	}
	var pubs []struct {
		UUID          string `json:"uuid"`
		Name          string `json:"name"`
		ExtensionName string `json:"extensionName"`
	}
	_ = json.NewDecoder(presp.Body).Decode(&pubs)
	presp.Body.Close()
	var pubUUID, fallbackUUID string
	for _, p := range pubs {
		if p.ExtensionName == "webhook" {
			pubUUID = p.UUID
			break
		}
		if fallbackUUID == "" && p.Name == "Webhook" {
			fallbackUUID = p.UUID
		}
	}
	if pubUUID == "" {
		pubUUID = fallbackUUID
	}
	if pubUUID == "" {
		fmt.Println("WARN: Dependency-Track webhook notification publisher not found.")
		return
	}

	// Create rule, then update with destinationUrl and Secret Manager reference.
	createBody, _ := json.Marshal(map[string]any{
		"name":      dtrackWebhookRuleName,
		"scope":     "PORTFOLIO",
		"level":     "INFORMATIONAL",
		"publisher": map[string]string{"uuid": pubUUID},
	})
	creq, _ := http.NewRequest(http.MethodPut, apiURL+"/api/v1/notification/rule", bytes.NewReader(createBody))
	creq.Header.Set("Authorization", "Bearer "+jwt)
	creq.Header.Set("Content-Type", "application/json")
	cresp, err := client.Do(creq)
	if err != nil {
		fmt.Printf("WARN: could not create Dependency-Track webhook rule (%v).\n", err)
		return
	}
	var created map[string]any
	_ = json.NewDecoder(cresp.Body).Decode(&created)
	cresp.Body.Close()
	ruleUUID, _ := created["uuid"].(string)
	if (cresp.StatusCode != http.StatusOK && cresp.StatusCode != http.StatusCreated) || ruleUUID == "" {
		fmt.Printf("WARN: could not create Dependency-Track webhook rule (HTTP %d).\n", cresp.StatusCode)
		return
	}
	pubCfg, _ := json.Marshal(struct {
		DestinationURL  string `json:"destinationUrl"`
		AuthHeaderName  string `json:"authHeaderName"`
		AuthHeaderValue string `json:"authHeaderValue"`
	}{
		DestinationURL:  "http://triage-bridge:8090/webhook/dtrack",
		AuthHeaderName:  "X-Triage-Token",
		AuthHeaderValue: dtrackWebhookSecretName,
	})
	updBody, _ := json.Marshal(struct {
		UUID                 string   `json:"uuid"`
		Name                 string   `json:"name"`
		Enabled              bool     `json:"enabled"`
		NotifyChildren       bool     `json:"notifyChildren"`
		LogSuccessfulPublish bool     `json:"logSuccessfulPublish"`
		Scope                string   `json:"scope"`
		Level                string   `json:"level"`
		NotifyOn             []string `json:"notifyOn"`
		PublisherConfig      string   `json:"publisherConfig"`
	}{
		UUID:                 ruleUUID,
		Name:                 dtrackWebhookRuleName,
		Enabled:              true,
		NotifyChildren:       true,
		LogSuccessfulPublish: false,
		Scope:                "PORTFOLIO",
		Level:                "INFORMATIONAL",
		NotifyOn:             []string{"NEW_VULNERABILITY", "NEW_VULNERABLE_DEPENDENCY", "PROJECT_AUDIT_CHANGE"},
		PublisherConfig:      string(pubCfg),
	})
	ureq, _ := http.NewRequest(http.MethodPost, apiURL+"/api/v1/notification/rule", bytes.NewReader(updBody))
	ureq.Header.Set("Authorization", "Bearer "+jwt)
	ureq.Header.Set("Content-Type", "application/json")
	uresp, err := client.Do(ureq)
	if err != nil {
		fmt.Printf("WARN: could not update Dependency-Track webhook rule (%v).\n", err)
		return
	}
	_, _ = io.Copy(io.Discard, uresp.Body)
	uresp.Body.Close()
	if uresp.StatusCode == http.StatusOK || uresp.StatusCode == http.StatusCreated {
		fmt.Println("Configured Dependency-Track -> triage-bridge webhook rule (crakit-triage-bridge).")
	} else {
		fmt.Printf("WARN: could not update Dependency-Track webhook rule (HTTP %d).\n", uresp.StatusCode)
	}
}

func ensureDTrackOIDCAdminMapping(client *http.Client, apiURL, jwt string) {
	doJSON := func(method, path, body string) (int, []byte) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, apiURL+path, r)
		req.Header.Set("Authorization", "Bearer "+jwt)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	var groupUUID string
	code, body := doJSON(http.MethodPut, "/api/v1/oidc/group", `{"name":"admins"}`)
	if code == http.StatusOK || code == http.StatusCreated {
		var g struct {
			UUID string `json:"uuid"`
		}
		_ = json.Unmarshal(body, &g)
		groupUUID = g.UUID
	} else {
		_, gb := doJSON(http.MethodGet, "/api/v1/oidc/group", "")
		var groups []struct {
			Name string `json:"name"`
			UUID string `json:"uuid"`
		}
		_ = json.Unmarshal(gb, &groups)
		for _, g := range groups {
			if g.Name == "admins" {
				groupUUID = g.UUID
				break
			}
		}
	}
	if groupUUID == "" {
		return
	}
	_, tb := doJSON(http.MethodGet, "/api/v1/team", "")
	var teams []struct {
		Name string `json:"name"`
		UUID string `json:"uuid"`
	}
	_ = json.Unmarshal(tb, &teams)
	for _, t := range teams {
		if t.Name == "Administrators" && t.UUID != "" {
			payload := fmt.Sprintf(`{"team":"%s","group":"%s"}`, t.UUID, groupUUID)
			_, _ = doJSON(http.MethodPut, "/api/v1/oidc/mapping", payload)
			break
		}
	}
}

var dtrackAutomationPermissions = []string{
	"VIEW_PORTFOLIO",
	"VIEW_VULNERABILITY",
	"VIEW_POLICY_VIOLATION",
	"VULNERABILITY_ANALYSIS",
	"VULNERABILITY_ANALYSIS_READ",
	"VULNERABILITY_ANALYSIS_UPDATE",
	"BOM_UPLOAD",
	"PROJECT_CREATION_UPLOAD",
	"PORTFOLIO_MANAGEMENT_CREATE",
}

func grantDTrackTeamPermissions(client *http.Client, apiURL, jwt, teamUUID string) {
	for _, perm := range dtrackAutomationPermissions {
		preq, _ := http.NewRequest(http.MethodPost, apiURL+"/api/v1/permission/"+perm+"/team/"+teamUUID, nil)
		preq.Header.Set("Authorization", "Bearer "+jwt)
		if pr, err := client.Do(preq); err == nil {
			_, _ = io.Copy(io.Discard, pr.Body)
			pr.Body.Close()
		}
	}
}

func ensureDTrackAutomationPermissions(client *http.Client, apiURL, jwt string) {
	req, _ := http.NewRequest(http.MethodGet, apiURL+"/api/v1/team", nil)
	req.Header.Set("Authorization", "Bearer "+jwt)
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return
	}
	var teams []struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
	}
	if json.NewDecoder(resp.Body).Decode(&teams) != nil {
		return
	}
	for _, t := range teams {
		if t.Name == "crakit-automation" && t.UUID != "" {
			grantDTrackTeamPermissions(client, apiURL, jwt, t.UUID)
			return
		}
	}
}

func provisionDTrackAPIKey(root, domain string, dryRun bool) bool {
	if dryRun {
		fmt.Println("[dry-run] would mint Dependency-Track automation API key and configure triage-bridge webhook")
		return false
	}
	pwBytes, err := os.ReadFile(filepath.Join(root, "secrets", "dtrack-admin.pass"))
	if err != nil {
		return false
	}
	client := httpClientWithCA(root)
	apiURL := "https://sbom-api." + domain
	var jwt string
	for i := 0; i < 36; i++ {
		if jwt = dtLogin(client, apiURL, strings.TrimSpace(string(pwBytes))); jwt != "" {
			break
		}
		time.Sleep(5 * time.Second)
	}
	if jwt == "" {
		fmt.Println("WARN: Dependency-Track not ready for automatic API key/webhook provisioning; re-run 'crakit setup' once up.")
		return false
	}

	provisionDTrackWebhook(client, apiURL, jwt, root)
	ensureDTrackOIDCAdminMapping(client, apiURL, jwt)

	keyPath := filepath.Join(root, "secrets", "dtrack-metrics.key")
	if b, err := os.ReadFile(keyPath); err == nil && strings.TrimSpace(string(b)) != "" {
		ensureDTrackAutomationPermissions(client, apiURL, jwt)
		fmt.Println("Dependency-Track API key already populated in secrets/dtrack-metrics.key.")
		return false
	}
	req, _ := http.NewRequest(http.MethodPut, apiURL+"/api/v1/team", strings.NewReader(`{"name":"crakit-automation"}`))
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("WARN: Could not create DT team (%v).\n", err)
		return false
	}
	if resp.StatusCode == http.StatusConflict {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		ensureDTrackAutomationPermissions(client, apiURL, jwt)
		fmt.Println("Dependency-Track team 'crakit-automation' already exists; populate secrets/dtrack-metrics.key if needed.")
		return false
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Printf("WARN: Could not create DT team (HTTP %d).\n", resp.StatusCode)
		return false
	}
	var team struct {
		UUID string `json:"uuid"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&team)
	resp.Body.Close()
	if team.UUID == "" {
		return false
	}
	grantDTrackTeamPermissions(client, apiURL, jwt, team.UUID)
	kreq, _ := http.NewRequest(http.MethodPut, apiURL+"/api/v1/team/"+team.UUID+"/key", nil)
	kreq.Header.Set("Authorization", "Bearer "+jwt)
	kresp, err := client.Do(kreq)
	if err != nil {
		return false
	}
	var kout struct {
		Key string `json:"key"`
	}
	_ = json.NewDecoder(kresp.Body).Decode(&kout)
	kresp.Body.Close()
	if kout.Key != "" {
		tmpPath := keyPath + ".tmp"
		if err := os.WriteFile(tmpPath, []byte(kout.Key+"\n"), 0o444); err != nil {
			fmt.Printf("WARN: Could not write secrets/dtrack-metrics.key (%v).\n", err)
			return false
		}
		if err := os.Chmod(tmpPath, 0o444); err != nil {
			_ = os.Remove(tmpPath)
			fmt.Printf("WARN: Could not chmod secrets/dtrack-metrics.key (%v).\n", err)
			return false
		}
		if err := os.Rename(tmpPath, keyPath); err != nil {
			_ = os.Remove(tmpPath)
			fmt.Printf("WARN: Could not replace secrets/dtrack-metrics.key (%v).\n", err)
			return false
		}
		fmt.Println("Minted Dependency-Track automation API key into secrets/dtrack-metrics.key.")
		return true
	}
	return false
}

func setEnvKey(envFile, key, val string) {
	raw, err := os.ReadFile(envFile)
	if err != nil {
		return
	}
	re := regexp.MustCompile(`(?m)^#?\s*` + regexp.QuoteMeta(key) + `=.*$`)
	text := string(raw)
	if re.MatchString(text) {
		text = re.ReplaceAllString(text, key+"="+val)
	} else {
		text = strings.TrimRight(text, "\n") + "\n" + key + "=" + val + "\n"
	}
	_ = os.WriteFile(envFile, []byte(text), 0o600)
}

func writeAutheliaUsersFile(usersPath, domain, hash string) error {
	content := fmt.Sprintf("users:\n  admin:\n    displayname: \"CRA Admin\"\n    email: \"admin@%s\"\n    groups: [\"admins\", \"ROLE_TENANT_ADMIN\"]\n    password: %q\n", domain, hash)
	tmpPath := usersPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0o444); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o444); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, usersPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func provisionAutheliaAdmin(root, domain string, env map[string]string, dryRun bool) {
	usersPath := filepath.Join(root, "secrets", "authelia-users.yml")
	cur, _ := os.ReadFile(usersPath)
	if len(cur) > 0 && !strings.Contains(string(cur), "REPLACE_ME_WITH_REAL_HASH") {
		return
	}
	if dryRun {
		fmt.Println("[dry-run] hash secrets/sso-admin.pass into secrets/authelia-users.yml via Authelia")
		return
	}
	pwPath := filepath.Join(root, "secrets", "sso-admin.pass")
	if _, err := os.Stat(pwPath); err != nil {
		return
	}
	img := env["AUTHELIA_IMAGE"]
	if img == "" {
		img = "authelia/authelia:4.38.18"
	}
	out, err := exec.Command(
		"docker", "run", "--rm",
		"-v", pwPath+":/run/pw:ro",
		img, "sh", "-c", `authelia crypto hash generate argon2 --password "$(tr -d '\r\n' < /run/pw)"`,
	).Output()
	if err != nil {
		fmt.Printf("WARN: could not hash Authelia admin password (%v); update secrets/authelia-users.yml manually.\n", err)
		return
	}
	var hash string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Digest:") {
			hash = strings.TrimSpace(strings.TrimPrefix(line, "Digest:"))
			break
		}
		if strings.HasPrefix(line, "$argon2") {
			hash = line
			break
		}
	}
	if hash == "" {
		fmt.Println("WARN: unexpected output from authelia crypto hash generate; update secrets/authelia-users.yml manually.")
		return
	}
	if err := writeAutheliaUsersFile(usersPath, domain, hash); err != nil {
		fmt.Printf("WARN: could not write secrets/authelia-users.yml (%v); update it manually.\n", err)
		return
	}
	fmt.Println("Provisioned Authelia admin user in secrets/authelia-users.yml (password in secrets/sso-admin.pass).")
}

func RunSetup(root string, args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	domainFlag := fs.String("domain", "", "Override CRA_DOMAIN in .env")
	profiles := fs.String("profiles", "", "Comma-separated optional Compose profiles")
	nonInteractive := fs.Bool("non-interactive", false, "Do not prompt for domain or password")
	dryRun := fs.Bool("dry-run", false, "Print actions without executing them")
	_ = fs.Parse(args)

	envFile := filepath.Join(root, ".env")
	if _, err := os.Stat(envFile); os.IsNotExist(err) {
		if *dryRun {
			fmt.Println("[dry-run] copy .env.example -> .env")
		} else {
			raw, err := os.ReadFile(filepath.Join(root, ".env.example"))
			if err != nil {
				return err
			}
			if err := os.WriteFile(envFile, raw, 0o600); err != nil {
				return err
			}
			fmt.Println("Created .env from .env.example.")
		}
	}

	env := LoadEnv(envFile)
	domain := *domainFlag
	if domain == "" {
		domain = env["CRA_DOMAIN"]
	}
	if domain == "" {
		domain = "cra.local"
	}
	if !*nonInteractive && *domainFlag == "" {
		fmt.Printf("CRA domain [%s]: ", domain)
		sc := bufio.NewScanner(os.Stdin)
		if sc.Scan() {
			if entered := strings.TrimSpace(sc.Text()); entered != "" {
				domain = entered
			}
		}
	}

	if _, err := os.Stat(envFile); err == nil && domain != env["CRA_DOMAIN"] {
		if *dryRun {
			fmt.Printf("[dry-run] set CRA_DOMAIN=%s in .env\n", domain)
			if env["OSCRAT_AUTH_EMAIL"] == "" || env["OSCRAT_AUTH_EMAIL"] == "admin@cra.local" {
				fmt.Printf("[dry-run] set OSCRAT_AUTH_EMAIL=admin@%s in .env\n", domain)
			}
		} else {
			setEnvKey(envFile, "CRA_DOMAIN", domain)
			if env["OSCRAT_AUTH_EMAIL"] == "" || env["OSCRAT_AUTH_EMAIL"] == "admin@cra.local" {
				setEnvKey(envFile, "OSCRAT_AUTH_EMAIL", "admin@"+domain)
			}
		}
	}

	if *profiles != "" {
		if *dryRun {
			fmt.Printf("[dry-run] set COMPOSE_PROFILES=%s in .env\n", *profiles)
		} else {
			setEnvKey(envFile, "COMPOSE_PROFILES", *profiles)
		}
	}

	env = LoadEnv(envFile)
	activeProfiles := *profiles
	if activeProfiles == "" {
		activeProfiles = env["COMPOSE_PROFILES"]
	}
	useSSO := hasProfile(activeProfiles, "sso")
	if *dryRun {
		fmt.Printf("[dry-run] set SSO_ENABLED=%t in .env\n", useSSO)
	} else {
		setEnvKey(envFile, "SSO_ENABLED", strconv.FormatBool(useSSO))
	}

	if *dryRun {
		fmt.Println("[dry-run] crakit init (secrets + render configs)")
	} else if err := RunInit(root); err != nil {
		return err
	}

	if useSSO {
		provisionAutheliaAdmin(root, domain, env, *dryRun)
	}

	// Pull upstream images concurrently with local image builds to cut fresh-host bootstrap time.
	var oscratSrc string
	oscratCleanup := func() {}
	defer func() { oscratCleanup() }()

	if *dryRun {
		if _, err := os.Stat(filepath.Join(root, "secrets", "tls", "tls.crt")); os.IsNotExist(err) {
			_ = runCmd(root, true, nil, "docker", "compose", "--profile", "local-ca", "up", "-d", "step-ca")
			fmt.Println("[dry-run] crakit bootstrap-tls")
		}
		if exec.Command("docker", "image", "inspect", "crakit:local").Run() != nil {
			_ = runCmd(root, true, []string{"DOCKER_BUILDKIT=0"}, "docker", "build", "-t", "crakit:local", ".")
		}
		_, _, _ = ensureLocalOSCRATImages(root, env, activeProfiles, true)
	} else {
		// Build crakit:local before bulk pulls so golang:1.24-alpine does not contend for TLS handshakes.
		if exec.Command("docker", "image", "inspect", "crakit:local").Run() != nil {
			var err error
			for attempt := 1; attempt <= 2; attempt++ {
				if err = runCmd(root, false, []string{"DOCKER_BUILDKIT=0"}, "docker", "build", "-t", "crakit:local", "."); err == nil {
					break
				}
				if attempt < 2 {
					fmt.Printf("WARN: crakit:local build failed (attempt %d/2): %v; retrying...\n", attempt, err)
					time.Sleep(3 * time.Second)
				}
			}
			if err != nil {
				return err
			}
		}

		pullCh := make(chan error, 1)
		go func() {
			svcs := pullableServices(root, activeProfiles, env)
			if len(svcs) == 0 {
				pullCh <- nil
				return
			}
			pArgs := []string{"compose"}
			for _, p := range strings.Split(activeProfiles, ",") {
				if p = strings.TrimSpace(p); p != "" {
					pArgs = append(pArgs, "--profile", p)
				}
			}
			pArgs = append(pArgs, "pull", "-q")
			pArgs = append(pArgs, svcs...)
			start := time.Now()
			fmt.Printf("Pulling %d images (parallel limit 4)...\n", len(svcs))
			var err error
			for attempt := 1; attempt <= 2; attempt++ {
				cmd := exec.Command("docker", pArgs...)
				cmd.Dir = root
				cmd.Env = append(os.Environ(), "COMPOSE_PARALLEL_LIMIT=4")
				var buf bytes.Buffer
				cmd.Stdout = &buf
				cmd.Stderr = &buf
				if err = cmd.Run(); err == nil {
					fmt.Printf("Pulled %d images in %s.\n", len(svcs), time.Since(start).Round(time.Second))
					break
				}
				fmt.Print(buf.String())
				if attempt < 2 {
					fmt.Printf("WARN: docker compose pull failed (attempt %d/2); retrying...\n", attempt)
					time.Sleep(3 * time.Second)
				}
			}
			if err != nil {
				pullCh <- fmt.Errorf("docker compose pull: %w", err)
				return
			}
			pullCh <- nil
		}()

		src, cleanup, buildErr := ensureLocalOSCRATImages(root, env, activeProfiles, false)
		oscratSrc = src
		oscratCleanup = cleanup
		pullErr := <-pullCh
		if pullErr != nil {
			return pullErr
		}
		if buildErr != nil {
			return buildErr
		}

		if _, err := os.Stat(filepath.Join(root, "secrets", "tls", "tls.crt")); os.IsNotExist(err) {
			if err := runCmd(root, false, nil, "docker", "compose", "--profile", "local-ca", "up", "-d", "step-ca"); err != nil {
				return err
			}
			if err := RunBootstrapTLS(root); err != nil {
				return err
			}
		}
	}

	dcArgs := []string{"compose"}
	for _, p := range strings.Split(activeProfiles, ",") {
		if p = strings.TrimSpace(p); p != "" {
			dcArgs = append(dcArgs, "--profile", p)
		}
	}
	dcArgs = append(dcArgs, "up", "-d")
	if err := runCmd(root, *dryRun, nil, "docker", dcArgs...); err != nil {
		return err
	}
	const fwScript = "/usr/local/sbin/crakit-apply-firewall.sh"
	if os.Geteuid() == 0 {
		if _, err := os.Stat(fwScript); err == nil {
			if err := runCmd(root, *dryRun, nil, fwScript); err != nil {
				return fmt.Errorf("apply DOCKER-USER firewall: %w", err)
			}
		}
	}
	if err := ensureOSCRATSchema(root, oscratSrc, env, *dryRun); err != nil {
		fmt.Printf("WARN: OSCRAT schema migration failed (%v).\n", err)
	}
	if *dryRun {
		fmt.Println("[dry-run] crakit render")
		fmt.Println("[dry-run] crakit bootstrap-oscrat")
		fmt.Println("[dry-run] crakit bootstrap-dtrack")
	} else {
		if err := RunRenderAll(root); err != nil {
			return err
		}
		bootstrapOSCRATWithRetry(root, false)
		for i := 0; i < 36; i++ {
			err := RunBootstrapDTrack(root)
			if err == nil {
				break
			}
			msg := err.Error()
			if !strings.Contains(msg, "unreachable") &&
				!strings.Contains(msg, "HTTP 502") &&
				!strings.Contains(msg, "HTTP 503") &&
				!strings.Contains(msg, "HTTP 504") &&
				!strings.Contains(msg, "HTTP 404") {
				fmt.Printf("WARN: Dependency-Track bootstrap stopped (%v).\n", err)
				break
			}
			if i == 0 || (i+1)%6 == 0 {
				fmt.Printf("Waiting for Dependency-Track (%d/36): %v\n", i+1, err)
			}
			if i < 35 {
				time.Sleep(5 * time.Second)
			}
		}
	}
	if provisionDTrackAPIKey(root, domain, *dryRun) && !*dryRun {
		restartArgs := []string{"compose"}
		for _, p := range strings.Split(activeProfiles, ",") {
			if p = strings.TrimSpace(p); p != "" {
				restartArgs = append(restartArgs, "--profile", p)
			}
		}
		restartArgs = append(restartArgs, "restart", "triage-bridge")
		if hasProfile(activeProfiles, "observability") {
			restartArgs = append(restartArgs, "crakit-exporter")
		}
		if err := runCmd(root, false, nil, "docker", restartArgs...); err != nil {
			fmt.Printf("WARN: could not restart triage-bridge/crakit-exporter after minting Dependency-Track API key (%v).\n", err)
		}
	}
	if err := ensureSeaweedBucket(root, env["S3_BUCKET"], *dryRun); err != nil {
		fmt.Printf("WARN: could not ensure SeaweedFS bucket (%v).\n", err)
	}
	if useSSO {
		fmt.Printf("\nSetup complete. Sign in via Authelia SSO at https://auth.%s, https://oscrat.%s, or https://sbom.%s.\n", domain, domain, domain)
	} else {
		fmt.Printf("\nSetup complete. Open https://oscrat.%s, https://sbom.%s, or run 'crakit doctor'.\n", domain, domain)
	}
	fmt.Println("Run 'sudo crakit logins' to view service URLs and generated passwords.")
	return nil
}

func ensureSeaweedBucket(root, bucket string, dryRun bool) error {
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		bucket = "cra-evidence"
	}
	if !bucketRe.MatchString(bucket) {
		return fmt.Errorf("invalid S3_BUCKET name: %q", bucket)
	}
	if dryRun {
		fmt.Printf("[dry-run] ensure SeaweedFS bucket %q via weed shell\n", bucket)
		return nil
	}
	var lastOut string
	var lastErr error
	for i := 0; i < 30; i++ {
		cmd := exec.Command("docker", "compose", "exec", "-T", "seaweedfs", "weed", "shell")
		cmd.Dir = root
		cmd.Stdin = strings.NewReader("s3.bucket.create -name " + bucket + "\nexit\n")
		out, err := cmd.CombinedOutput()
		text := strings.TrimSpace(string(out))
		lower := strings.ToLower(text)
		if strings.Contains(lower, "already exists") || (err == nil && !strings.Contains(lower, "error")) {
			fmt.Printf("Ensured SeaweedFS bucket '%s'.\n", bucket)
			return nil
		}
		lastOut, lastErr = text, err
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("%w: %s", lastErr, lastOut)
}

func defaultAcronym(slug string) string {
	var b strings.Builder
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	acr := strings.ToUpper(b.String())
	if len(acr) > 10 {
		acr = acr[:10]
	}
	if len(acr) < 2 {
		return "PRD"
	}
	return acr
}

func RunProductAdd(root string, args []string) error {
	fs := flag.NewFlagSet("product add", flag.ExitOnError)
	nameFlag := fs.String("name", "", "Human-readable display name")
	acronymFlag := fs.String("acronym", "", "OSCRAT product acronym (2..10 chars)")
	typeFlag := fs.String("type", "CONNECTED_DEVICE", "OSCRAT product type")
	categoryFlag := fs.String("category", "DEFAULT", "OSCRAT product category")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: crakit product add <slug> [--name \"Display Name\"] [--acronym ACR] [--type CONNECTED_DEVICE] [--category DEFAULT]")
	}
	slug := strings.TrimSpace(fs.Arg(0))
	if fs.NArg() > 1 {
		// Go's flag package stops at the first positional argument, so parse trailing flags too.
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return err
		}
	}
	if !slugRe.MatchString(slug) {
		return fmt.Errorf("invalid product slug: %q", slug)
	}
	displayName := *nameFlag
	if displayName == "" {
		displayName = slug
	}
	acronym := strings.TrimSpace(*acronymFlag)
	if acronym == "" {
		acronym = defaultAcronym(slug)
	}
	prodType := strings.TrimSpace(*typeFlag)
	if prodType == "" {
		prodType = "CONNECTED_DEVICE"
	}
	category := strings.TrimSpace(*categoryFlag)
	if category == "" {
		category = "DEFAULT"
	}

	env := LoadEnv(filepath.Join(root, ".env"))
	domain := env["CRA_DOMAIN"]
	if domain == "" {
		domain = "cra.local"
	}
	client := httpClientWithCA(root)

	if keyBytes, err := os.ReadFile(filepath.Join(root, "secrets", "dtrack-metrics.key")); err != nil {
		fmt.Printf("SKIP: could not read secrets/dtrack-metrics.key (%v); run with sudo if root-owned.\n", err)
	} else if strings.TrimSpace(string(keyBytes)) != "" {
		body, _ := json.Marshal(map[string]any{"name": slug, "description": displayName, "active": true})
		req, _ := http.NewRequest(http.MethodPut, "https://sbom-api."+domain+"/api/v1/project", bytes.NewReader(body))
		req.Header.Set("X-Api-Key", strings.TrimSpace(string(keyBytes)))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := client.Do(req); err != nil {
			fmt.Printf("WARN: Dependency-Track unreachable (%v).\n", err)
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 409 {
				fmt.Printf("Dependency-Track parent project '%s': already exists.\n", slug)
			} else if resp.StatusCode >= 400 {
				return fmt.Errorf("Dependency-Track parent project '%s' failed: HTTP %d", slug, resp.StatusCode)
			} else {
				fmt.Printf("Dependency-Track parent project '%s': HTTP %d.\n", slug, resp.StatusCode)
			}
		}
	} else {
		fmt.Println("SKIP: secrets/dtrack-metrics.key is empty; skipping Dependency-Track parent project creation.")
	}

	if oc, cfg, err := oscratClientFromRoot(root); err == nil {
		_, created, perr := oc.EnsureProduct(slug, triage.ProductMeta{
			DisplayName: displayName,
			Acronym:     acronym,
			Description: "CRA product " + slug,
			Type:        prodType,
			Category:    category,
		})
		if perr != nil {
			return fmt.Errorf("OSCRAT product '%s' (team %s) failed: %w", displayName, cfg.OscratTeamSlug, perr)
		}
		if created {
			fmt.Printf("OSCRAT product '%s' (team %s): created.\n", displayName, cfg.OscratTeamSlug)
		} else {
			fmt.Printf("OSCRAT product '%s' (team %s): already exists.\n", displayName, cfg.OscratTeamSlug)
		}
	}

	fmt.Printf("\nCI release upload snippet (add CRA_INGEST_TOKEN from secrets/ingest.token and optional CRA_SIGN_TOKEN from secrets/sign.token):\n\n"+
		"# GitHub Actions:\n"+
		"# - uses: arifbalik/crakit/actions/sign@main\n"+
		"#   id: sign\n"+
		"#   with: { url: \"https://sign.%s\", token: \"${{ secrets.CRA_SIGN_TOKEN }}\", key: \"%s\", file: \"artifacts/%s.raucb\" }\n"+
		"# - uses: arifbalik/crakit/actions/release@main\n"+
		"#   with: { url: \"https://ingest.%s\", token: \"${{ secrets.CRA_INGEST_TOKEN }}\", product: \"%s\", version: \"${{ github.ref_name }}\", sbom: \"artifacts/%s.cdx.json\", firmware: \"artifacts/%s.raucb\", signature: \"${{ steps.sign.outputs.signature-file }}\" }\n\n"+
		"curl -sfS -X POST \"https://ingest.%s/v1/release\" \\\n"+
		"  -H \"Authorization: Bearer ${CRA_INGEST_TOKEN}\" \\\n"+
		"  -F \"product=%s\" \\\n"+
		"  -F \"version=${CI_COMMIT_TAG#v}\" \\\n"+
		"  -F \"sbom=@artifacts/%s.cdx.json\" \\\n"+
		"  -F \"firmware=@artifacts/%s.raucb\"\n", domain, slug, slug, domain, slug, slug, slug, domain, slug, slug, slug)
	return nil
}

func RunDoctor(root string) int {
	ok := true
	check := func(label string, passed bool, detail string) {
		if !passed {
			ok = false
		}
		tag := "OK  "
		if !passed {
			tag = "FAIL"
		}
		if detail != "" {
			fmt.Printf("[%s] %s (%s)\n", tag, label, detail)
		} else {
			fmt.Printf("[%s] %s\n", tag, label)
		}
	}

	_, err := exec.LookPath("docker")
	check("docker binary", err == nil, "")
	out, err := exec.Command("docker", "compose", "version").CombinedOutput()
	check("docker compose v2", err == nil, strings.TrimSpace(string(out)))
	_, err = os.Stat(filepath.Join(root, ".env"))
	check(".env present", err == nil, "")
	_, err = os.Stat(filepath.Join(root, "secrets"))
	check("secrets/ directory", err == nil, "")
	_, err = os.Stat(filepath.Join(root, "secrets", "tls", "tls.crt"))
	check("TLS certificate", err == nil, "")
	_, err = os.Stat(filepath.Join(root, "config", "traefik", "dynamic.yml"))
	check("rendered Traefik config", err == nil, "")
	_, err = os.Stat(filepath.Join(root, "config", "grafana", "provisioning", "dashboards", "crakit-overview.json"))
	check("rendered Grafana dashboard", err == nil, "")

	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err == nil {
		freeGB := float64(st.Bavail*uint64(st.Bsize)) / (1024 * 1024 * 1024)
		check("disk free >= 20 GiB", freeGB >= 20.0, fmt.Sprintf("%.1f GiB free", freeGB))
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var swapKB int64
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "SwapTotal:") {
				f := strings.Fields(line)
				if len(f) >= 2 {
					swapKB, _ = strconv.ParseInt(f[1], 10, 64)
				}
			}
		}
		check("swap configured", swapKB > 0, fmt.Sprintf("%.1f GiB", float64(swapKB)/1024/1024))
	}
	if !ok {
		return 1
	}
	return 0
}

func readSecretValue(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "(missing)"
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "(empty)"
	}
	return val
}

func readHawkbitAdminPass(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "(missing)"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(k) == "hawkbit.security.user.admin.password" {
			pw := strings.TrimPrefix(strings.TrimSpace(v), "{noop}")
			if pw == "" {
				return "(empty)"
			}
			return pw
		}
	}
	return "(missing)"
}

func RunLogins(root string, out io.Writer) error {
	secDir := filepath.Join(root, "secrets")
	if _, err := os.ReadDir(secDir); err != nil {
		return fmt.Errorf("cannot read %s (%w); run with sudo if root-owned", secDir, err)
	}
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := strings.TrimSpace(env["CRA_DOMAIN"])
	if domain == "" {
		domain = "cra.local"
	}
	profiles := env["COMPOSE_PROFILES"]
	oscratEmail := strings.TrimSpace(env["OSCRAT_AUTH_EMAIL"])
	if oscratEmail == "" {
		oscratEmail = "admin@" + domain
	}

	type loginRow struct {
		service  string
		url      string
		user     string
		password string
	}
	var rows []loginRow
	if hasProfile(profiles, "sso") {
		rows = append(rows, loginRow{"Authelia (SSO)", "https://auth." + domain, "admin", readSecretValue(filepath.Join(secDir, "sso-admin.pass"))})
	}
	if hasProfile(profiles, "observability") {
		rows = append(rows, loginRow{"Grafana", "https://grafana." + domain, "admin", readSecretValue(filepath.Join(secDir, "grafana-admin.pass"))})
	}
	rows = append(rows,
		loginRow{"Admin UI", "https://admin." + domain, "admin", readSecretValue(filepath.Join(secDir, "admin-ui.pass"))},
		loginRow{"Dependency-Track", "https://sbom." + domain, "admin", readSecretValue(filepath.Join(secDir, "dtrack-admin.pass"))},
		loginRow{"OSCRAT", "https://oscrat." + domain, oscratEmail, readSecretValue(filepath.Join(secDir, "oscrat-admin.pass"))},
	)
	if hasProfile(profiles, "gitlab") {
		rows = append(rows, loginRow{"GitLab", "https://git." + domain, "root", readSecretValue(filepath.Join(secDir, "gitlab-root.pass"))})
	}
	if hasProfile(profiles, "ota") {
		rows = append(rows, loginRow{"hawkBit", "https://ota-ui." + domain, "admin", readHawkbitAdminPass(filepath.Join(secDir, "hawkbit.properties"))})
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVICE\tURL\tUSER\tPASSWORD")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.service, r.url, r.user, r.password)
	}
	return tw.Flush()
}
