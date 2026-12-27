package exporter

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderMetricsWithMocks(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deadlines":
			_, _ = w.Write([]byte(`{"incidents":[{"event_id":"e1"}]}`))
		case "/api/v1/metrics/portfolio/current":
			_, _ = w.Write([]byte(`{"projects":2,"components":168,"findingsTotal":10,"critical":2,"high":3,"medium":4,"low":1,"policyViolationsTotal":1,"inheritedRiskScore":50}`))
		case "/api/v1/project":
			_, _ = w.Write([]byte(`[{"name":"demo","version":"1.0.0","lastInheritedRiskScore":50,"metrics":{"components":10,"critical":2,"high":3,"medium":4,"low":1,"policyViolationsTotal":1}}]`))
		default:
			_, _ = w.Write([]byte(`{"total":3}`))
		}
	}))
	defer mock.Close()

	dir := t.TempDir()
	tokFile := filepath.Join(dir, "tok")
	dtFile := filepath.Join(dir, "dt")
	hbFile := filepath.Join(dir, "hb")
	_ = os.WriteFile(tokFile, []byte("secret"), 0o600)
	_ = os.WriteFile(dtFile, []byte("dt-key"), 0o600)
	_ = os.WriteFile(hbFile, []byte("spring.security.user.password=pw\n"), 0o600)

	t.Setenv("CRA_PROBES", "mock="+mock.URL)
	t.Setenv("CRA_TLS_CERT", filepath.Join(dir, "missing.crt"))
	t.Setenv("TRIAGE_SECRET_FILE", tokFile)
	t.Setenv("TRIAGE_URL", mock.URL+"/deadlines")
	t.Setenv("DT_API_KEY_FILE", dtFile)
	t.Setenv("DT_URL", mock.URL)
	t.Setenv("HAWKBIT_PROPS_FILE", hbFile)
	t.Setenv("HAWKBIT_URL", mock.URL)

	out := RenderMetrics()
	for _, want := range []string{
		`cra_service_up{service="mock"} 1`,
		`cra_triage_incidents_total 1`,
		`cra_hawkbit_targets_total 3`,
		`cra_dtrack_critical_total 2`,
		`cra_dtrack_project_critical{project="demo",version="1.0.0"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in metrics output:\n%s", want, out)
		}
	}
}
