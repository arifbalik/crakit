package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type hubLink struct {
	title    string
	subtitle string
	url      string
}

func activeServices() []string {
	if ov := strings.TrimSpace(os.Getenv("CRA_ACTIVE_SERVICES")); ov != "" {
		var out []string
		for _, s := range strings.Split(ov, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	raw, err := exec.Command("docker", "ps", "--format", "{{.Names}}").Output()
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func hasSvc(svcs []string, needle string) bool {
	for _, s := range svcs {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func RenderGrafanaHub(root, tmplPath, outPath string) error {
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := strings.TrimSpace(os.Getenv("CRA_DOMAIN"))
	if domain == "" {
		domain = env["CRA_DOMAIN"]
	}
	if domain == "" {
		domain = "cra.local"
	}
	svcs := activeServices()

	var links []hubLink
	if len(svcs) == 0 || hasSvc(svcs, "triage-bridge") {
		links = append(links, hubLink{"CRA Compliance", "DoC, Annex VII Dossiers & ENISA SRP", "https://compliance." + domain})
	}
	if hasSvc(svcs, "oscrat") || (len(svcs) == 0 && hasProfile(env["COMPOSE_PROFILES"], "oscrat")) {
		links = append(links, hubLink{"OSCRAT", "CRA Compliance & Annex VII", "https://oscrat." + domain})
	}
	if len(svcs) == 0 || hasSvc(svcs, "dtrack") {
		links = append(links, hubLink{"Dependency-Track", "SBOM, CVEs, KEV & VEX", "https://sbom." + domain})
	}
	if hasSvc(svcs, "gitlab") {
		links = append(links, hubLink{"GitLab", "Repositories & CI/CD", "https://git." + domain})
	} else if hasSvc(svcs, "gitea") {
		links = append(links, hubLink{"Gitea", "Repositories", "https://git." + domain})
	}
	if hasSvc(svcs, "woodpecker") {
		links = append(links, hubLink{"Woodpecker CI", "Automated Builds", "https://ci." + domain})
	}
	if hasSvc(svcs, "hawkbit-ui") {
		links = append(links, hubLink{"hawkBit", "OTA Fleet & Rollouts", "https://ota-ui." + domain})
	}
	if hasSvc(svcs, "headscale") {
		links = append(links, hubLink{"Headscale", "Remote Ops VPN", "https://vpn." + domain})
	}

	raw, err := os.ReadFile(tmplPath)
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}

	hdrs := make([]string, len(links))
	seps := make([]string, len(links))
	descs := make([]string, len(links))
	opens := make([]string, len(links))
	dashLinks := make([]map[string]any, 0, len(links))
	for i, l := range links {
		hdrs[i] = "**" + l.title + "**"
		seps[i] = ":---:"
		descs[i] = l.subtitle
		opens[i] = fmt.Sprintf("[Open ↗](%s)", l.url)
		dashLinks = append(dashLinks, map[string]any{
			"title":       l.title,
			"url":         l.url,
			"type":        "link",
			"targetBlank": true,
		})
	}
	md := fmt.Sprintf("| %s |\n| %s |\n| %s |\n| %s |\n",
		strings.Join(hdrs, " | "),
		strings.Join(seps, " | "),
		strings.Join(descs, " | "),
		strings.Join(opens, " | "),
	)

	if panels, ok := doc["panels"].([]any); ok {
		for _, item := range panels {
			p, _ := item.(map[string]any)
			if id, _ := p["id"].(float64); int(id) == 100 {
				p["options"] = map[string]any{"mode": "markdown", "content": md}
				break
			}
		}
	}
	doc["links"] = dashLinks
	rendered, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outPath, append(rendered, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(outPath, 0o644); err != nil {
		return err
	}
	fmt.Printf("updated %s for domain=%s (%d cards)\n", outPath, domain, len(links))
	return nil
}

func ssoEnabled(env map[string]string) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SSO_ENABLED")), "true") ||
		strings.EqualFold(strings.TrimSpace(env["SSO_ENABLED"]), "true") {
		return true
	}
	for _, p := range strings.Split(env["COMPOSE_PROFILES"], ",") {
		if strings.TrimSpace(p) == "sso" {
			return true
		}
	}
	return false
}

func RunRenderAll(root string) error {
	env := LoadEnv(filepath.Join(root, ".env"))
	domain := strings.TrimSpace(os.Getenv("CRA_DOMAIN"))
	if domain == "" {
		domain = env["CRA_DOMAIN"]
	}
	if domain == "" {
		domain = "cra.local"
	}
	if !domainRe.MatchString(domain) {
		return fmt.Errorf("invalid CRA_DOMAIN: %q", domain)
	}
	ssoMw := ""
	if ssoEnabled(env) {
		ssoMw = `, "authelia-auth"`
	}
	pairs := [][2]string{
		{"config/traefik/dynamic.yml.tmpl", "config/traefik/dynamic.yml"},
		{"config/headscale/config.yaml.tmpl", "config/headscale/config.yaml"},
		{"config/authelia/configuration.yml.tmpl", "config/authelia/configuration.yml"},
	}
	for _, pair := range pairs {
		raw, err := os.ReadFile(filepath.Join(root, pair[0]))
		if err != nil {
			return err
		}
		out := strings.ReplaceAll(string(raw), "${CRA_DOMAIN}", domain)
		out = strings.ReplaceAll(out, "${SSO_MIDDLEWARE}", ssoMw)
		outPath := filepath.Join(root, pair[1])
		if err := os.WriteFile(outPath, []byte(out), 0o644); err != nil {
			return err
		}
		if err := os.Chmod(outPath, 0o644); err != nil {
			return err
		}
		fmt.Printf("Rendered %s (CRA_DOMAIN=%s)\n", pair[1], domain)
	}
	return RenderGrafanaHub(
		root,
		filepath.Join(root, "config/grafana/provisioning/dashboards/crakit-overview.json.tmpl"),
		filepath.Join(root, "config/grafana/provisioning/dashboards/crakit-overview.json"),
	)
}
