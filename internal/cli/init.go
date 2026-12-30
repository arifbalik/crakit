package cli

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var domainRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeSecretIfMissing(path, content string, mode os.FileMode) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func RunInit(root string) error {
	for _, dir := range []struct {
		rel  string
		mode os.FileMode
	}{
		{"data/pg_dumps", 0o700},
		{"data/box-sbom", 0o755},
		{"data/run", 0o755},
		{"secrets", 0o700},
		{"secrets/tls", 0o700},
	} {
		full := filepath.Join(root, dir.rel)
		if err := os.MkdirAll(full, dir.mode); err != nil {
			return err
		}
		_ = os.Chmod(full, dir.mode)
	}

	envFile := filepath.Join(root, ".env")
	if _, err := os.Stat(envFile); os.IsNotExist(err) {
		raw, err := os.ReadFile(filepath.Join(root, ".env.example"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(envFile, raw, 0o600); err != nil {
			return err
		}
		fmt.Println("Created .env from .env.example (mode 0600).")
	}

	sec := func(name string) string { return filepath.Join(root, "secrets", name) }
	simpleSecrets := []struct {
		name string
		val  string
		mode os.FileMode
	}{
		{"dtrack-db.pass", randHex(24), 0o444},
		{"dtrack-admin.pass", randHex(24), 0o444},
		{"triage-webhook.secret", randHex(32), 0o444},
		{"oscrat-db.pass", randHex(24), 0o444},
		{"gitea-db.pass", randHex(24), 0o444},
		{"woodpecker-agent.secret", randHex(32), 0o444},
		{"hawkbit-db.pass", randHex(24), 0o444},
		{"step-ca-init-password", randHex(24), 0o444},
		{"woodpecker-gitea.client", "REPLACE_WITH_GITEA_OAUTH_CLIENT_ID", 0o444},
		{"woodpecker-gitea.secret", "REPLACE_WITH_GITEA_OAUTH_CLIENT_SECRET", 0o444},
		{"oscrat-admin.pass", "Cra!" + randHex(12) + "A9", 0o444},
		{"grafana-admin.pass", randHex(16), 0o444},
		{"gitlab-root.pass", randHex(16), 0o400},
		{"ingest.token", randHex(32), 0o444},
		{"sign.token", randHex(32), 0o444},
		{"admin-ui.pass", randHex(16), 0o444},
		{"backup-agent.token", randHex(32), 0o444},
		{"authelia-jwt.secret", randHex(32), 0o444},
		{"authelia-session.secret", randHex(32), 0o444},
		{"authelia-storage.key", randHex(32), 0o444},
		{"authelia-oidc-hmac.secret", randHex(32), 0o444},
		{"sso-admin.pass", randHex(16), 0o444},
		{"dtrack-metrics.key", "", 0o644},
		{"openbao-signer.token", "", 0o644},
		{"tls/ca.crt", "", 0o444},
	}
	for _, s := range simpleSecrets {
		if err := writeSecretIfMissing(sec(s.name), s.val, s.mode); err != nil {
			return err
		}
	}

	if _, err := os.Stat(sec("authelia-oidc.key")); os.IsNotExist(err) {
		if k, err := rsa.GenerateKey(rand.Reader, 2048); err == nil {
			pemBytes := pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: x509.MarshalPKCS1PrivateKey(k),
			})
			if err := writeSecretIfMissing(sec("authelia-oidc.key"), string(pemBytes), 0o444); err != nil {
				return err
			}
		}
	}

	autheliaUsers := `users:
  admin:
    displayname: "CRA Admin"
    email: "admin@cra.local"
    groups: ["admins", "ROLE_TENANT_ADMIN"]
    # Generate a real Argon2id hash with: docker run --rm authelia/authelia:4.39.28 authelia crypto hash generate argon2
    password: "$argon2id$v=19$m=65536,t=3,p=4$REPLACE_ME_WITH_REAL_HASH"
`
	if err := writeSecretIfMissing(sec("authelia-users.yml"), autheliaUsers, 0o444); err != nil {
		return err
	}

	oscratDBPw, _ := os.ReadFile(sec("oscrat-db.pass"))
	oscratEnv := fmt.Sprintf("DATABASE_URL=postgresql://oscrat:%s@oscrat-db:5432/oscrat\nNEXTAUTH_SECRET=%s\nTOKEN_ENCRYPTION_KEY=%s\n",
		strings.TrimSpace(string(oscratDBPw)), randHex(32), randHex(32))
	if err := writeSecretIfMissing(sec("oscrat.env"), oscratEnv, 0o444); err != nil {
		return err
	}
	oscratJobEnv := fmt.Sprintf("DATABASE_URL=postgresql://oscrat:%s@oscrat-db:5432/oscrat\n", strings.TrimSpace(string(oscratDBPw)))
	if err := writeSecretIfMissing(sec("oscrat-jobrunner.env"), oscratJobEnv, 0o444); err != nil {
		return err
	}

	hbDBPw, _ := os.ReadFile(sec("hawkbit-db.pass"))
	hbAdminPw := randHex(24)
	hbProps := fmt.Sprintf("spring.datasource.password=%s\nhawkbit.security.user.admin.tenant=DEFAULT\nhawkbit.security.user.admin.password={noop}%s\nhawkbit.security.user.admin.roles=TENANT_ADMIN\nspring.servlet.multipart.max-file-size=256MB\nspring.servlet.multipart.max-request-size=256MB\nspring.jpa.open-in-view=false\nspringdoc.api-docs.enabled=false\nspringdoc.swagger-ui.enabled=false\n",
		strings.TrimSpace(string(hbDBPw)), hbAdminPw)
	if err := writeSecretIfMissing(sec("hawkbit.properties"), hbProps, 0o444); err != nil {
		return err
	}

	seaweedJSON := fmt.Sprintf(`{
  "identities": [
    {
      "name": "cra-archive",
      "credentials": [
        {
          "accessKey": "cra-%s",
          "secretKey": "%s"
        }
      ],
      "actions": ["Read", "List", "Tagging", "Write"]
    }
  ]
}
`, randHex(8), randHex(24))
	if err := writeSecretIfMissing(sec("seaweed-s3.json"), seaweedJSON, 0o444); err != nil {
		return err
	}

	fmt.Println("Initialized ./secrets/ and data directories.")
	return RunRenderAll(root)
}

func RunBootstrapTLS(root string) error {
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := env["CRA_DOMAIN"]
	if domain == "" {
		domain = "cra.local"
	}
	if !domainRe.MatchString(domain) {
		return fmt.Errorf("invalid CRA_DOMAIN: %q", domain)
	}
	out, err := exec.Command("docker", "compose", "--profile", "local-ca", "ps", "-q", "step-ca").Output()
	container := strings.TrimSpace(string(out))
	if err != nil || container == "" {
		return fmt.Errorf("step-ca is not running; start it with: docker compose --profile local-ca up -d step-ca")
	}
	fmt.Println("Waiting for step-ca to become ready...")
	for i := 0; i < 30; i++ {
		if exec.Command(
			"docker", "exec", container,
			"step", "ca", "health",
			"--ca-url", "https://localhost:9000",
			"--root", "/home/step/certs/root_ca.crt",
		).Run() == nil {
			break
		}
		time.Sleep(time.Second)
	}

	tlsDir := filepath.Join(root, "secrets", "tls")
	_ = os.MkdirAll(tlsDir, 0o700)
	_ = os.Chmod(tlsDir, 0o700)

	issueCmd := fmt.Sprintf(`set -eu
rm -rf /tmp/out && mkdir -p /tmp/out
step ca certificate '%s' /tmp/out/tls.crt /tmp/out/tls.key \
  --ca-url 'https://localhost:9000' \
  --root /home/step/certs/root_ca.crt \
  --san '%s' --san '*.%s' \
  --provisioner-password-file /run/secrets/step_ca_init_password \
  --force
cp /home/step/certs/root_ca.crt /tmp/out/ca.crt`, domain, domain, domain)
	if err := runCmd(root, false, nil, "docker", "exec", container, "sh", "-c", issueCmd); err != nil {
		return err
	}
	for _, f := range []string{"tls.crt", "tls.key", "ca.crt"} {
		if err := runCmd(root, false, nil, "docker", "cp", container+":/tmp/out/"+f, filepath.Join(tlsDir, f)); err != nil {
			return err
		}
	}
	_ = runCmd(root, false, nil, "docker", "exec", container, "rm", "-rf", "/tmp/out")
	_ = os.Chmod(filepath.Join(tlsDir, "tls.key"), 0o400)
	_ = os.Chmod(filepath.Join(tlsDir, "tls.crt"), 0o444)
	_ = os.Chmod(filepath.Join(tlsDir, "ca.crt"), 0o444)
	fmt.Println("Issued internal TLS cert/CA (0444) and key (0400) into ./secrets/tls/.")
	return nil
}

func RunBootstrapDTrack(root string) error {
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := env["CRA_DOMAIN"]
	if domain == "" {
		domain = "cra.local"
	}
	pwRaw, err := os.ReadFile(filepath.Join(root, "secrets", "dtrack-admin.pass"))
	if err != nil {
		return fmt.Errorf("missing secrets/dtrack-admin.pass: %w", err)
	}
	newPw := strings.TrimSpace(string(pwRaw))
	apiURL := "https://sbom-api." + domain
	client := httpClientWithCA(root)

	postForm := func(path string, vals url.Values) (int, string, error) {
		req, _ := http.NewRequest(http.MethodPost, apiURL+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), nil
	}

	code, body, err := postForm("/api/v1/user/login", url.Values{"username": {"admin"}, "password": {"admin"}})
	if err != nil {
		return fmt.Errorf("Dependency-Track unreachable at %s: %w", apiURL, err)
	}
	if code == 200 || (code == 401 && strings.Contains(body, "FORCE_PASSWORD_CHANGE")) {
		cc, _, cerr := postForm("/api/v1/user/forceChangePassword", url.Values{
			"username":        {"admin"},
			"password":        {"admin"},
			"newPassword":     {newPw},
			"confirmPassword": {newPw},
		})
		if cerr != nil || (cc != 200 && cc != 204) {
			return fmt.Errorf("failed to rotate Dependency-Track admin password (HTTP %d, err=%v)", cc, cerr)
		}
		fmt.Println("Rotated Dependency-Track admin password successfully.")
		return nil
	}
	rc, _, rerr := postForm("/api/v1/user/login", url.Values{"username": {"admin"}, "password": {newPw}})
	if rerr == nil && rc == 200 {
		fmt.Println("Dependency-Track admin password already rotated.")
		return nil
	}
	return fmt.Errorf("neither default nor rotated Dependency-Track password worked (HTTP %d / %d)", code, rc)
}
