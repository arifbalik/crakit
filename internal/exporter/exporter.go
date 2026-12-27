package exporter

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type probe struct {
	name string
	url  string
}

var defaultProbes = []probe{
	{"traefik", "https://traefik:443/"},
	{"dtrack-api", "http://dtrack-apiserver:8080/api/version"},
	{"oscrat", "http://oscrat-frontend:4002/api/health"},
	{"triage-bridge", "http://triage-bridge:8090/health"},
	{"hawkbit", "http://hawkbit:8080/actuator/health"},
	{"git", "http://gitea:3000/"},
}

func tcpProbe(rawURL string, timeout time.Duration) (int, float64) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, 0
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), timeout)
	ms := float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		return 0, ms
	}
	conn.Close()
	return 1, ms
}

func tlsDaysRemaining(certPath, host string) float64 {
	if raw, err := os.ReadFile(certPath); err == nil {
		if blk, _ := pem.Decode(raw); blk != nil {
			if cert, err := x509.ParseCertificate(blk.Bytes); err == nil {
				days := time.Until(cert.NotAfter).Hours() / 24.0
				return math.Round(days*10) / 10
			}
		}
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, "443"), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err != nil {
		return -1
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return -1
	}
	days := time.Until(certs[0].NotAfter).Hours() / 24.0
	return math.Round(days*10) / 10
}

func hostMetrics() []string {
	var lines []string
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		mem := map[string]int64{}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				if v, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					mem[strings.TrimSuffix(f[0], ":")] = v * 1024
				}
			}
		}
		if total := mem["MemTotal"]; total > 0 {
			avail := mem["MemAvailable"]
			pct := (1.0 - float64(avail)/float64(total)) * 100.0
			lines = append(lines,
				"# HELP cra_host_memory_total_bytes Total host memory in bytes.",
				"# TYPE cra_host_memory_total_bytes gauge",
				fmt.Sprintf("cra_host_memory_total_bytes %d", total),
				"# HELP cra_host_memory_available_bytes Available host memory in bytes.",
				"# TYPE cra_host_memory_available_bytes gauge",
				fmt.Sprintf("cra_host_memory_available_bytes %d", avail),
				"# HELP cra_host_memory_used_pct Host memory usage percentage.",
				"# TYPE cra_host_memory_used_pct gauge",
				fmt.Sprintf("cra_host_memory_used_pct %.2f", pct),
			)
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			lines = append(lines,
				"# HELP cra_host_load1 1-minute load average.",
				"# TYPE cra_host_load1 gauge",
				"cra_host_load1 "+f[0],
				"# HELP cra_host_load5 5-minute load average.",
				"# TYPE cra_host_load5 gauge",
				"cra_host_load5 "+f[1],
				"# HELP cra_host_load15 15-minute load average.",
				"# TYPE cra_host_load15 gauge",
				"cra_host_load15 "+f[2],
			)
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		total := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		used := total - (st.Bfree * uint64(st.Bsize))
		pct := float64(used) / float64(total) * 100.0
		lines = append(lines,
			"# HELP cra_host_disk_total_bytes Root filesystem size in bytes.",
			"# TYPE cra_host_disk_total_bytes gauge",
			fmt.Sprintf("cra_host_disk_total_bytes %d", total),
			"# HELP cra_host_disk_free_bytes Root filesystem free bytes.",
			"# TYPE cra_host_disk_free_bytes gauge",
			fmt.Sprintf("cra_host_disk_free_bytes %d", free),
			"# HELP cra_host_disk_used_pct Root filesystem used percentage.",
			"# TYPE cra_host_disk_used_pct gauge",
			fmt.Sprintf("cra_host_disk_used_pct %.2f", pct),
		)
	}
	return lines
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func triageMetrics(client *http.Client) []string {
	secretFile := envOr("TRIAGE_SECRET_FILE", "/run/secrets/triage_webhook_secret")
	rawTok, err := os.ReadFile(secretFile)
	if err != nil {
		return nil
	}
	req, err := http.NewRequest(http.MethodGet, envOr("TRIAGE_URL", "http://triage-bridge:8090/deadlines"), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-Triage-Token", strings.TrimSpace(string(rawTok)))
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var data map[string]any
	if json.Unmarshal(body, &data) != nil {
		return nil
	}
	total := 0
	if inc, ok := data["incidents"].([]any); ok {
		total = len(inc)
	} else if dl, ok := data["deadlines"].([]any); ok {
		total = len(dl)
	}
	return []string{
		"# HELP cra_triage_incidents_total Active Art. 14 tracked incidents in triage-bridge.",
		"# TYPE cra_triage_incidents_total gauge",
		fmt.Sprintf("cra_triage_incidents_total %d", total),
	}
}

func hawkbitMetrics(client *http.Client) []string {
	raw, err := os.ReadFile(envOr("HAWKBIT_PROPS_FILE", "/run/secrets/hawkbit_properties"))
	if err != nil {
		return nil
	}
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
	user, pw := "admin", strings.TrimPrefix(kv["hawkbit.security.user.admin.password"], "{noop}")
	if pw == "" {
		user, pw = "cra-admin", strings.TrimPrefix(kv["hawkbit.security.user.cra-admin.password"], "{noop}")
	}
	if pw == "" {
		pw = strings.TrimPrefix(kv["spring.security.user.password"], "{noop}")
		user = kv["spring.security.user.name"]
		if user == "" {
			user = "admin"
		}
	}
	if pw == "" {
		return nil
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
	base := strings.TrimRight(envOr("HAWKBIT_URL", "http://hawkbit:8080"), "/")
	specs := []struct{ metric, path, help string }{
		{"cra_hawkbit_targets_total", "/rest/v1/targets?limit=1", "Total targets registered in hawkBit."},
		{"cra_hawkbit_distribution_sets_total", "/rest/v1/distributionsets?limit=1", "Total distribution sets in hawkBit."},
		{"cra_hawkbit_software_modules_total", "/rest/v1/softwaremodules?limit=1", "Total software modules in hawkBit."},
	}
	var out []string
	for _, sp := range specs {
		req, _ := http.NewRequest(http.MethodGet, base+sp.path, nil)
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		var d struct {
			Total int `json:"total"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		out = append(out, "# HELP "+sp.metric+" "+sp.help, "# TYPE "+sp.metric+" gauge", fmt.Sprintf("%s %d", sp.metric, d.Total))
	}
	return out
}

func dtrackMetrics(client *http.Client) []string {
	rawKey, err := os.ReadFile(envOr("DT_API_KEY_FILE", "/run/secrets/dtrack_metrics_key"))
	if err != nil {
		return nil
	}
	key := strings.TrimSpace(string(rawKey))
	if key == "" {
		return nil
	}
	base := strings.TrimRight(envOr("DT_URL", "http://dtrack-apiserver:8080"), "/")
	get := func(path string, dst any) error {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Header.Set("X-Api-Key", key)
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return json.NewDecoder(resp.Body).Decode(dst)
	}

	var port struct {
		Projects              int     `json:"projects"`
		Components            int     `json:"components"`
		FindingsTotal         int     `json:"findingsTotal"`
		Critical              int     `json:"critical"`
		High                  int     `json:"high"`
		Medium                int     `json:"medium"`
		Low                   int     `json:"low"`
		PolicyViolationsTotal int     `json:"policyViolationsTotal"`
		InheritedRiskScore    float64 `json:"inheritedRiskScore"`
	}
	if err := get("/api/v1/metrics/portfolio/current", &port); err != nil {
		return nil
	}
	lines := []string{
		"# HELP cra_dtrack_projects_total Total projects in Dependency-Track.",
		"# TYPE cra_dtrack_projects_total gauge",
		fmt.Sprintf("cra_dtrack_projects_total %d", port.Projects),
		"# HELP cra_dtrack_components_total Total components in Dependency-Track.",
		"# TYPE cra_dtrack_components_total gauge",
		fmt.Sprintf("cra_dtrack_components_total %d", port.Components),
		"# HELP cra_dtrack_vulnerabilities_total Total open findings in Dependency-Track.",
		"# TYPE cra_dtrack_vulnerabilities_total gauge",
		fmt.Sprintf("cra_dtrack_vulnerabilities_total %d", port.FindingsTotal),
		"# HELP cra_dtrack_critical_total Critical vulnerabilities in Dependency-Track.",
		"# TYPE cra_dtrack_critical_total gauge",
		fmt.Sprintf("cra_dtrack_critical_total %d", port.Critical),
		"# HELP cra_dtrack_high_total High vulnerabilities in Dependency-Track.",
		"# TYPE cra_dtrack_high_total gauge",
		fmt.Sprintf("cra_dtrack_high_total %d", port.High),
		"# HELP cra_dtrack_medium_total Medium vulnerabilities in Dependency-Track.",
		"# TYPE cra_dtrack_medium_total gauge",
		fmt.Sprintf("cra_dtrack_medium_total %d", port.Medium),
		"# HELP cra_dtrack_low_total Low vulnerabilities in Dependency-Track.",
		"# TYPE cra_dtrack_low_total gauge",
		fmt.Sprintf("cra_dtrack_low_total %d", port.Low),
		"# HELP cra_dtrack_policy_violations_total Total policy violations in Dependency-Track.",
		"# TYPE cra_dtrack_policy_violations_total gauge",
		fmt.Sprintf("cra_dtrack_policy_violations_total %d", port.PolicyViolationsTotal),
		"# HELP cra_dtrack_risk_score Inherited portfolio risk score in Dependency-Track.",
		"# TYPE cra_dtrack_risk_score gauge",
		fmt.Sprintf("cra_dtrack_risk_score %.1f", port.InheritedRiskScore),
	}

	var projects []struct {
		Name                   string  `json:"name"`
		Version                string  `json:"version"`
		LastInheritedRiskScore float64 `json:"lastInheritedRiskScore"`
		Metrics                struct {
			Components            int `json:"components"`
			Critical              int `json:"critical"`
			High                  int `json:"high"`
			Medium                int `json:"medium"`
			Low                   int `json:"low"`
			PolicyViolationsTotal int `json:"policyViolationsTotal"`
		} `json:"metrics"`
	}
	if err := get("/api/v1/project?pageSize=50", &projects); err != nil {
		return lines
	}
	type spec struct {
		name string
		help string
		val  func(i int) string
	}
	specs := []spec{
		{"cra_dtrack_project_risk_score", "Risk score per Dependency-Track project version.", func(i int) string { return fmt.Sprintf("%.1f", projects[i].LastInheritedRiskScore) }},
		{"cra_dtrack_project_components", "SBOM component count per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.Components) }},
		{"cra_dtrack_project_critical", "Critical CVEs per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.Critical) }},
		{"cra_dtrack_project_high", "High CVEs per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.High) }},
		{"cra_dtrack_project_medium", "Medium CVEs per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.Medium) }},
		{"cra_dtrack_project_low", "Low CVEs per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.Low) }},
		{"cra_dtrack_project_policy_violations", "Policy violations per project version.", func(i int) string { return strconv.Itoa(projects[i].Metrics.PolicyViolationsTotal) }},
	}
	for _, sp := range specs {
		lines = append(lines, "# HELP "+sp.name+" "+sp.help, "# TYPE "+sp.name+" gauge")
		for i, p := range projects {
			if p.Version == "" {
				continue
			}
			n := strings.ReplaceAll(p.Name, `"`, "")
			v := strings.ReplaceAll(p.Version, `"`, "")
			lines = append(lines, fmt.Sprintf(`%s{project="%s",version="%s"} %s`, sp.name, n, v, sp.val(i)))
		}
	}
	return lines
}

func RenderMetrics() string {
	lines := []string{
		"# HELP cra_service_up Whether a crakit service port responds (1=up, 0=down).",
		"# TYPE cra_service_up gauge",
		"# HELP cra_service_latency_ms TCP probe latency in milliseconds.",
		"# TYPE cra_service_latency_ms gauge",
	}
	probes := defaultProbes
	if raw := strings.TrimSpace(os.Getenv("CRA_PROBES")); raw != "" {
		probes = nil
		for _, item := range strings.Split(raw, ",") {
			if n, u, ok := strings.Cut(item, "="); ok {
				probes = append(probes, probe{strings.TrimSpace(n), strings.TrimSpace(u)})
			}
		}
	}
	for _, p := range probes {
		up, lat := tcpProbe(p.url, 2*time.Second)
		lines = append(lines,
			fmt.Sprintf(`cra_service_up{service="%s"} %d`, p.name, up),
			fmt.Sprintf(`cra_service_latency_ms{service="%s"} %.2f`, p.name, lat),
		)
	}
	days := tlsDaysRemaining(envOr("CRA_TLS_CERT", "/run/secrets/tls.crt"), envOr("CRA_TLS_HOST", "traefik"))
	lines = append(lines,
		"# HELP cra_tls_cert_days_remaining Days until the active edge TLS certificate expires (-1 if unknown).",
		"# TYPE cra_tls_cert_days_remaining gauge",
		fmt.Sprintf("cra_tls_cert_days_remaining %.1f", days),
	)
	client := &http.Client{Timeout: 2500 * time.Millisecond}
	lines = append(lines, hostMetrics()...)
	lines = append(lines, triageMetrics(client)...)
	lines = append(lines, hawkbitMetrics(client)...)
	lines = append(lines, dtrackMetrics(client)...)
	return strings.Join(lines, "\n") + "\n"
}

func Serve() error {
	port := envOr("EXPORTER_PORT", "9108")
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(RenderMetrics()))
	})
	srv := &http.Server{Addr: ":" + port, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintf(os.Stderr, "crakit exporter listening on :%s\n", port)
	return srv.ListenAndServe()
}
