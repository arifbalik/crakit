package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
)

type dtMockState struct {
	mu                 sync.Mutex
	expectedJWT        string
	secrets            map[string]string
	secretDescriptions map[string]string
	secretCreateErr    int
	secretPatchErr     int
	secretPatchStatus  int
	publishers         []map[string]any
	rules              []map[string]any
	createdRuleUUID    string
	secretPostCount    int
	secretPatchCount   int
	rulePutCount       int
	rulePostCount      int
	lastPutRule        map[string]any
	lastPostRule       map[string]any
}

func newDTMockServer(t *testing.T, st *dtMockState) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+st.expectedJWT {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		st.mu.Lock()
		defer st.mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/secrets":
			st.secretPostCount++
			if st.secretCreateErr != 0 {
				w.WriteHeader(st.secretCreateErr)
				return
			}
			var body struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Value       string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, exists := st.secrets[body.Name]; exists {
				w.WriteHeader(http.StatusConflict)
				return
			}
			st.secrets[body.Name] = body.Value
			st.secretDescriptions[body.Name] = body.Description
			w.WriteHeader(http.StatusCreated)

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v2/secrets/"):
			st.secretPatchCount++
			if st.secretPatchErr != 0 {
				w.WriteHeader(st.secretPatchErr)
				return
			}
			name := strings.TrimPrefix(r.URL.Path, "/api/v2/secrets/")
			var body struct {
				Value string `json:"value"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, exists := st.secrets[name]; !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			prev := st.secrets[name]
			st.secrets[name] = body.Value
			if st.secretPatchStatus != 0 {
				w.WriteHeader(st.secretPatchStatus)
				return
			}
			if prev == body.Value {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/notification/rule":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(st.rules)

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/notification/publisher":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(st.publishers)

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/notification/rule":
			st.rulePutCount++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			st.lastPutRule = body
			rule := map[string]any{
				"uuid":  st.createdRuleUUID,
				"name":  body["name"],
				"scope": body["scope"],
				"level": body["level"],
			}
			st.rules = append(st.rules, rule)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rule)

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/notification/rule":
			st.rulePostCount++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			st.lastPostRule = body
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(body)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func writeWebhookSecretFile(t *testing.T, root, secret string) {
	t.Helper()
	secDir := filepath.Join(root, "secrets")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "triage-webhook.secret"), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProvisionDTrackWebhookV5FlowAndIdempotency(t *testing.T) {
	root := t.TempDir()
	const secretVal = "triage-secret-v5-abcdef"
	const pubUUID = "11111111-2222-3333-4444-555555555555"
	const ruleUUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	writeWebhookSecretFile(t, root, secretVal)

	st := &dtMockState{
		expectedJWT:        "test-jwt-token",
		secrets:            map[string]string{},
		secretDescriptions: map[string]string{},
		publishers: []map[string]any{
			{"uuid": "00000000-0000-0000-0000-000000000001", "name": "Slack", "extensionName": "slack"},
			{"uuid": pubUUID, "name": "Outbound Webhook", "extensionName": "webhook"},
		},
		createdRuleUUID: ruleUUID,
	}
	srv := newDTMockServer(t, st)
	defer srv.Close()

	// First run: creates secret, matches extensionName == "webhook", PUTs rule with level, POSTs exact UpdateNotificationRuleRequest.
	provisionDTrackWebhook(srv.Client(), srv.URL, st.expectedJWT, root)

	st.mu.Lock()
	if st.secretPostCount != 1 || st.secretPatchCount != 0 {
		t.Fatalf("expected 1 secret POST and 0 PATCH, got post=%d patch=%d", st.secretPostCount, st.secretPatchCount)
	}
	if st.secrets[dtrackWebhookSecretName] != secretVal {
		t.Fatalf("secret value mismatch: got %q", st.secrets[dtrackWebhookSecretName])
	}
	if st.secretDescriptions[dtrackWebhookSecretName] != "crakit triage-bridge webhook token" {
		t.Fatalf("secret description mismatch: got %q", st.secretDescriptions[dtrackWebhookSecretName])
	}
	if st.rulePutCount != 1 || st.rulePostCount != 1 {
		t.Fatalf("expected 1 PUT and 1 POST rule call, got put=%d post=%d", st.rulePutCount, st.rulePostCount)
	}
	if st.lastPutRule["name"] != dtrackWebhookRuleName || st.lastPutRule["scope"] != "PORTFOLIO" || st.lastPutRule["level"] != "INFORMATIONAL" {
		t.Fatalf("unexpected PUT rule payload: %#v", st.lastPutRule)
	}
	if _, hasOldLevel := st.lastPutRule["notificationLevel"]; hasOldLevel {
		t.Fatalf("PUT rule payload must not use v4 notificationLevel: %#v", st.lastPutRule)
	}
	pubRef, _ := st.lastPutRule["publisher"].(map[string]any)
	if pubRef["uuid"] != pubUUID {
		t.Fatalf("expected publisher uuid %s, got %#v", pubUUID, st.lastPutRule["publisher"])
	}

	gotPost := st.lastPostRule
	if gotPost["uuid"] != ruleUUID ||
		gotPost["name"] != dtrackWebhookRuleName ||
		gotPost["enabled"] != true ||
		gotPost["notifyChildren"] != true ||
		gotPost["logSuccessfulPublish"] != false ||
		gotPost["scope"] != "PORTFOLIO" ||
		gotPost["level"] != "INFORMATIONAL" {
		t.Fatalf("unexpected POST rule payload: %#v", gotPost)
	}
	wantNotifyOn := []any{"NEW_VULNERABILITY", "NEW_VULNERABLE_DEPENDENCY", "PROJECT_AUDIT_CHANGE"}
	if !reflect.DeepEqual(gotPost["notifyOn"], wantNotifyOn) {
		t.Fatalf("unexpected notifyOn: got %#v want %#v", gotPost["notifyOn"], wantNotifyOn)
	}
	pubCfgRaw, ok := gotPost["publisherConfig"].(string)
	if !ok {
		t.Fatalf("publisherConfig must be a JSON string, got %T", gotPost["publisherConfig"])
	}
	if strings.Contains(pubCfgRaw, secretVal) {
		t.Fatalf("publisherConfig must reference secret name, not raw token: %s", pubCfgRaw)
	}
	var pubCfg map[string]any
	if err := json.Unmarshal([]byte(pubCfgRaw), &pubCfg); err != nil {
		t.Fatalf("invalid publisherConfig JSON: %v", err)
	}
	if pubCfg["destinationUrl"] != "http://triage-bridge:8090/webhook/dtrack" ||
		pubCfg["authHeaderName"] != "X-Triage-Token" ||
		pubCfg["authHeaderValue"] != dtrackWebhookSecretName {
		t.Fatalf("unexpected publisherConfig fields: %#v", pubCfg)
	}
	st.mu.Unlock()

	// Second run: secret POST returns 409 -> PATCH returns 304 (unchanged), rule already exists -> idempotent (no new PUT/POST).
	provisionDTrackWebhook(srv.Client(), srv.URL, st.expectedJWT, root)

	st.mu.Lock()
	if st.secretPostCount != 2 || st.secretPatchCount != 1 {
		t.Fatalf("expected secret 409->PATCH on re-run, got post=%d patch=%d", st.secretPostCount, st.secretPatchCount)
	}
	if st.rulePutCount != 1 || st.rulePostCount != 1 {
		t.Fatalf("expected idempotent re-run not to recreate rule, got put=%d post=%d", st.rulePutCount, st.rulePostCount)
	}
	st.mu.Unlock()

	// Third run with rotated secret: 409 -> PATCH updates secret (204), rule still idempotent.
	const rotatedVal = "triage-secret-v5-rotated"
	writeWebhookSecretFile(t, root, rotatedVal)
	provisionDTrackWebhook(srv.Client(), srv.URL, st.expectedJWT, root)

	st.mu.Lock()
	if st.secretPostCount != 3 || st.secretPatchCount != 2 {
		t.Fatalf("expected secret 409->PATCH on rotation, got post=%d patch=%d", st.secretPostCount, st.secretPatchCount)
	}
	if st.secrets[dtrackWebhookSecretName] != rotatedVal {
		t.Fatalf("expected rotated secret to be updated via PATCH, got %q", st.secrets[dtrackWebhookSecretName])
	}
	if st.rulePutCount != 1 || st.rulePostCount != 1 {
		t.Fatalf("expected rule calls to remain 1/1, got put=%d post=%d", st.rulePutCount, st.rulePostCount)
	}
	st.mu.Unlock()
}

func TestProvisionDTrackWebhook409PatchCreatesRuleAndFallbackPublisher(t *testing.T) {
	root := t.TempDir()
	const secretVal = "triage-secret-existing"
	const pubUUID = "22222222-3333-4444-5555-666666666666"
	const ruleUUID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	writeWebhookSecretFile(t, root, secretVal)

	st := &dtMockState{
		expectedJWT:        "jwt-2",
		secrets:            map[string]string{dtrackWebhookSecretName: "old-secret"},
		secretDescriptions: map[string]string{},
		publishers: []map[string]any{
			{"uuid": pubUUID, "name": "Webhook"},
		},
		createdRuleUUID: ruleUUID,
	}
	srv := newDTMockServer(t, st)
	defer srv.Close()

	provisionDTrackWebhook(srv.Client(), srv.URL, st.expectedJWT, root)

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.secretPostCount != 1 || st.secretPatchCount != 1 {
		t.Fatalf("expected 409->PATCH, got post=%d patch=%d", st.secretPostCount, st.secretPatchCount)
	}
	if st.secrets[dtrackWebhookSecretName] != secretVal {
		t.Fatalf("expected updated secret, got %q", st.secrets[dtrackWebhookSecretName])
	}
	if st.rulePutCount != 1 || st.rulePostCount != 1 {
		t.Fatalf("expected rule creation after 409->PATCH, got put=%d post=%d", st.rulePutCount, st.rulePostCount)
	}
	pubRef, _ := st.lastPutRule["publisher"].(map[string]any)
	if pubRef["uuid"] != pubUUID {
		t.Fatalf("expected fallback publisher uuid %s, got %#v", pubUUID, st.lastPutRule["publisher"])
	}
}

func TestProvisionDTrackWebhookAbortsOnSecretManagerFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		createErr int
		patchErr  int
		preSeed   bool
	}{
		{name: "create_500", createErr: http.StatusInternalServerError},
		{name: "conflict_patch_500", patchErr: http.StatusInternalServerError, preSeed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeWebhookSecretFile(t, root, "secret-value")
			secrets := map[string]string{}
			if tc.preSeed {
				secrets[dtrackWebhookSecretName] = "existing"
			}
			st := &dtMockState{
				expectedJWT:        "jwt-fail",
				secrets:            secrets,
				secretDescriptions: map[string]string{},
				secretCreateErr:    tc.createErr,
				secretPatchErr:     tc.patchErr,
				publishers: []map[string]any{
					{"uuid": "pub-1", "name": "Webhook", "extensionName": "webhook"},
				},
				createdRuleUUID: "rule-should-not-exist",
			}
			srv := newDTMockServer(t, st)
			defer srv.Close()

			provisionDTrackWebhook(srv.Client(), srv.URL, st.expectedJWT, root)

			st.mu.Lock()
			defer st.mu.Unlock()
			if st.rulePutCount != 0 || st.rulePostCount != 0 {
				t.Fatalf("must not create notification rule when secret provisioning fails: put=%d post=%d", st.rulePutCount, st.rulePostCount)
			}
		})
	}
}

func TestMissingLocalOSCRATImages(t *testing.T) {
	none := func(string) bool { return false }
	fe, jr := missingLocalOSCRATImages(map[string]string{}, "ota,sso", none)
	if !fe || jr {
		t.Fatalf("default without oscrat-worker: got fe=%t jr=%t, want true false", fe, jr)
	}

	fe, jr = missingLocalOSCRATImages(map[string]string{}, "ota,oscrat-worker,sso", none)
	if !fe || !jr {
		t.Fatalf("default with oscrat-worker: got fe=%t jr=%t, want true true", fe, jr)
	}

	fe, jr = missingLocalOSCRATImages(map[string]string{
		"OSCRAT_FRONTEND_IMAGE":  "ghcr.io/example/oscrat-frontend:v1",
		"OSCRAT_JOBRUNNER_IMAGE": "ghcr.io/example/oscrat-jobrunner:v1",
	}, "oscrat-worker", none)
	if fe || jr {
		t.Fatalf("registry images should not trigger local build: got fe=%t jr=%t", fe, jr)
	}

	present := func(img string) bool { return img == oscratFrontendLocal }
	fe, jr = missingLocalOSCRATImages(map[string]string{}, "oscrat-worker", present)
	if fe || !jr {
		t.Fatalf("existing frontend with missing jobrunner: got fe=%t jr=%t, want false true", fe, jr)
	}
}

func TestPatchJobrunnerDockerfile(t *testing.T) {
	src := strings.Join([]string{
		"RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin",
		"RUN curl -sSfL https://raw.githubusercontent.com/anchore/grype/v0.116.0/install.sh | sh -s -- -b /usr/local/bin v0.116.0",
		`CMD ["./node_modules/.bin/tsx", "dist/apps/jobrunner/src/index.js"]`,
	}, "\n")

	out, err := patchJobrunnerDockerfile(src)
	if err != nil {
		t.Fatalf("patchJobrunnerDockerfile failed: %v", err)
	}
	if strings.Count(out, "--retry-all-errors") != 2 {
		t.Fatalf("expected 2 retry-all-errors installer lines, got:\n%s", out)
	}
	if !strings.Contains(out, "tsx@4.20.3") || !strings.Contains(out, `CMD ["./node_modules/.bin/tsx"`) {
		t.Fatalf("expected tsx@4.20.3 install before CMD, got:\n%s", out)
	}

	if _, err := patchJobrunnerDockerfile("FROM node:22\n"); err == nil {
		t.Fatalf("expected error on unmatched Dockerfile.jobrunner")
	}
}

func TestShouldFallbackLoopback(t *testing.T) {
	cases := []struct {
		host, domain string
		want         bool
	}{
		{"cra.local", "cra.local", true},
		{"sbom-api.cra.local", "cra.local", true},
		{"SBOM-API.CRA.LOCAL.", "cra.local", true},
		{"evilcra.local", "cra.local", false},
		{"example.com", "cra.local", false},
		{"sbom-api.cra.local", "", false},
	}
	for _, tc := range cases {
		if got := shouldFallbackLoopback(tc.host, tc.domain); got != tc.want {
			t.Fatalf("shouldFallbackLoopback(%q, %q) = %t, want %t", tc.host, tc.domain, got, tc.want)
		}
	}
}

func TestRenderAllPermissionsUnderUmask077(t *testing.T) {
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)
	root := t.TempDir()
	files := map[string]string{
		"config/traefik/dynamic.yml.tmpl":                                  "domain: ${CRA_DOMAIN}\n",
		"config/headscale/config.yaml.tmpl":                                "server_url: https://vpn.${CRA_DOMAIN}\n",
		"config/authelia/configuration.yml.tmpl":                           "issuer: ${CRA_DOMAIN}\n",
		"config/grafana/provisioning/dashboards/crakit-overview.json.tmpl": `{"panels":[{"id":100}]}`,
		".env": "CRA_DOMAIN=cra.local\n",
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CRA_ACTIVE_SERVICES", "oscrat,dtrack")
	if err := RunRenderAll(root); err != nil {
		t.Fatalf("RunRenderAll failed: %v", err)
	}
	for _, rel := range []string{
		"config/traefik/dynamic.yml",
		"config/headscale/config.yaml",
		"config/authelia/configuration.yml",
		"config/grafana/provisioning/dashboards/crakit-overview.json",
	} {
		fi, err := os.Stat(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %o, want 644", rel, fi.Mode().Perm())
		}
	}
}

func TestRunLogins(t *testing.T) {
	root := t.TempDir()
	sec := filepath.Join(root, "secrets")
	if err := os.MkdirAll(sec, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".env":                       "CRA_DOMAIN=cra.test\nCOMPOSE_PROFILES=sso,observability,gitlab,ota\nOSCRAT_AUTH_EMAIL=ops@cra.test\n",
		"secrets/sso-admin.pass":     "sso-pw\n",
		"secrets/grafana-admin.pass": "graf-pw\n",
		"secrets/dtrack-admin.pass":  "dt-pw\n",
		"secrets/oscrat-admin.pass":  "osc-pw\n",
		"secrets/gitlab-root.pass":   "gl-pw\n",
		"secrets/hawkbit.properties": "spring.datasource.password=db\nhawkbit.security.user.admin.password={noop}hb-pw\n",
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	if err := RunLogins(root, &buf); err != nil {
		t.Fatalf("RunLogins failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"https://auth.cra.test", "sso-pw",
		"https://grafana.cra.test", "graf-pw",
		"https://sbom.cra.test", "dt-pw",
		"https://oscrat.cra.test", "ops@cra.test", "osc-pw",
		"https://git.cra.test", "root", "gl-pw",
		"https://ota-ui.cra.test", "hb-pw",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "{noop}") {
		t.Fatalf("expected {noop} stripped from hawkBit password:\n%s", out)
	}
}

func TestRunBootstrapOSCRATAndSyncBackupCLI(t *testing.T) {
	var (
		mu          sync.Mutex
		joined      bool
		teamCreated bool
		backupDoc   string
	)
	mockOscrat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/join":
			joined = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"user":{"id":"u1"}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"csrfToken":"tok"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			if !joined {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"url":"/auth/login?error=invalid-credentials"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "s1", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"url":"/"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/session":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"user":{"id":"u1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams":
			if teamCreated {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"data":[{"id":"t1","slug":"cra-lab"}]}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams":
			teamCreated = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"id":"t1","slug":"cra-lab"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/data":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			payloadStr, ok := body["payload"].(string)
			if !ok || !json.Valid([]byte(payloadStr)) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"Payload must be valid JSON"}}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/documentation":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/documentation":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			backupDoc, _ = body["content"].(string)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"data":{"id":"doc1"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockOscrat.Close()

	root := t.TempDir()
	sec := filepath.Join(root, "secrets")
	if err := os.MkdirAll(sec, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, ".env"), []byte("CRA_DOMAIN=cra.test\nOSCRAT_TEAM_SLUG=cra-lab\nOSCRAT_AUTH_EMAIL=admin@cra.test\n"), 0o600)
	_ = os.WriteFile(filepath.Join(sec, "oscrat-admin.pass"), []byte("Cra!TestPass9\n"), 0o600)
	t.Setenv("OSCRAT_API_URL", mockOscrat.URL)

	if err := RunBootstrapOSCRAT(root); err != nil {
		t.Fatalf("RunBootstrapOSCRAT failed: %v", err)
	}
	if err := RunSyncOSCRAT(root, []string{
		"--backup-status", "ok",
		"--backup-scheme", "s3",
		"--backup-verified",
		"--backup-dbs", "dtrack-db,oscrat-db",
	}); err != nil {
		t.Fatalf("RunSyncOSCRAT --backup-status failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !joined || !teamCreated {
		t.Fatalf("expected bootstrap to join and create team: joined=%t team=%t", joined, teamCreated)
	}
	if !strings.Contains(backupDoc, "dtrack-db, oscrat-db") || !strings.Contains(backupDoc, "`s3`") {
		t.Fatalf("unexpected backup doc content: %s", backupDoc)
	}
}

func TestAutheliaTemplateRendersOscratOIDCClient(t *testing.T) {
	tmplBytes, err := os.ReadFile(filepath.Join("..", "..", "config", "authelia", "configuration.yml.tmpl"))
	if err != nil {
		t.Fatalf("read authelia template: %v", err)
	}
	root := t.TempDir()
	files := map[string]string{
		"config/traefik/dynamic.yml.tmpl":                                  "domain: ${CRA_DOMAIN}\n",
		"config/headscale/config.yaml.tmpl":                                "server_url: https://vpn.${CRA_DOMAIN}\n",
		"config/authelia/configuration.yml.tmpl":                           string(tmplBytes),
		"config/grafana/provisioning/dashboards/crakit-overview.json.tmpl": `{"panels":[{"id":100}]}`,
		".env": "CRA_DOMAIN=lab.example\nCOMPOSE_PROFILES=sso\nSSO_ENABLED=true\n",
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CRA_ACTIVE_SERVICES", "oscrat,dtrack")
	if err := RunRenderAll(root); err != nil {
		t.Fatalf("RunRenderAll failed: %v", err)
	}
	rendered, err := os.ReadFile(filepath.Join(root, "config", "authelia", "configuration.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(rendered)
	for _, want := range []string{
		`client_id: "oscrat"`,
		`https://oscrat.lab.example/api/auth/callback/oidc`,
		`claims_policy: "cra_apps"`,
		`token_endpoint_auth_method: "none"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered authelia config missing %q", want)
		}
	}
}

func TestWriteAutheliaUsersFileReplacesReadOnlyPlaceholder(t *testing.T) {
	dir := t.TempDir()
	usersPath := filepath.Join(dir, "authelia-users.yml")
	if err := os.WriteFile(usersPath, []byte("password: REPLACE_ME_WITH_REAL_HASH\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	const fakeHash = "$argon2id$v=19$m=65536,t=3,p=4$dGVzdHNhbHQ$dGVzdGhhc2g"
	if err := writeAutheliaUsersFile(usersPath, "lab.example", fakeHash); err != nil {
		t.Fatalf("writeAutheliaUsersFile failed on 0444 file: %v", err)
	}
	raw, err := os.ReadFile(usersPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "REPLACE_ME_WITH_REAL_HASH") {
		t.Fatalf("placeholder was not replaced: %s", text)
	}
	if !strings.Contains(text, fakeHash) || !strings.Contains(text, `email: "admin@lab.example"`) {
		t.Fatalf("unexpected authelia-users.yml content: %s", text)
	}
	info, err := os.Stat(usersPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("expected mode 0444, got %o", info.Mode().Perm())
	}
}

func TestRenderAdminRouteAndAutheliaPolicy(t *testing.T) {
	traefikTmpl, err := os.ReadFile(filepath.Join("..", "..", "config", "traefik", "dynamic.yml.tmpl"))
	if err != nil {
		t.Fatal(err)
	}
	autheliaTmpl, err := os.ReadFile(filepath.Join("..", "..", "config", "authelia", "configuration.yml.tmpl"))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	files := map[string]string{
		"config/traefik/dynamic.yml.tmpl":                                  string(traefikTmpl),
		"config/headscale/config.yaml.tmpl":                                "server_url: https://vpn.${CRA_DOMAIN}\n",
		"config/authelia/configuration.yml.tmpl":                           string(autheliaTmpl),
		"config/grafana/provisioning/dashboards/crakit-overview.json.tmpl": `{"panels":[{"id":100}]}`,
		".env": "CRA_DOMAIN=lab.example\nCOMPOSE_PROFILES=sso\nSSO_ENABLED=true\n",
	}
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CRA_ACTIVE_SERVICES", "triage-bridge,oscrat,dtrack")
	if err := RunRenderAll(root); err != nil {
		t.Fatalf("RunRenderAll failed: %v", err)
	}
	dyn, err := os.ReadFile(filepath.Join(root, "config", "traefik", "dynamic.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Host(`admin.lab.example`)",
		`"admin-allowlist"`,
		`"authelia-auth"`,
	} {
		if !strings.Contains(string(dyn), want) {
			t.Fatalf("rendered dynamic.yml missing %q", want)
		}
	}
	authCfg, err := os.ReadFile(filepath.Join(root, "config", "authelia", "configuration.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(authCfg), `domain: "admin.lab.example"`) || !strings.Contains(string(authCfg), `subject: "group:admins"`) {
		t.Fatalf("rendered authelia config missing admin group rule")
	}
}

func TestEnsureDTrackAutomationPermissions(t *testing.T) {
	var granted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/team":
			_, _ = w.Write([]byte(`[{"uuid":"team-auto-1","name":"crakit-automation"}]`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/permission/"):
			rest := strings.TrimPrefix(r.URL.Path, "/api/v1/permission/")
			perm, team, _ := strings.Cut(rest, "/team/")
			if team == "team-auto-1" {
				granted = append(granted, perm)
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ensureDTrackAutomationPermissions(srv.Client(), srv.URL, "jwt")
	got := strings.Join(granted, ",")
	for _, want := range []string{"VIEW_POLICY_VIOLATION", "VULNERABILITY_ANALYSIS_UPDATE", "VULNERABILITY_ANALYSIS"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected permission %q to be granted, got %q", want, got)
		}
	}
}
