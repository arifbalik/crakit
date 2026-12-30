package triage

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type mockOscratSyncState struct {
	mu           sync.Mutex
	vulns        []map[string]any
	docs         []map[string]any
	tasks        []map[string]any
	attachments  []map[string]any
	deletedAtts  []string
	uploadedAtts int
}

func newMockOscratSyncServer(t *testing.T, st *mockOscratSyncState) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			_, _ = w.Write([]byte(`{"csrfToken":"tok"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "s1", Path: "/"})
			_, _ = w.Write([]byte(`{"url":"/"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/session":
			_, _ = w.Write([]byte(`{"user":{"id":"u1"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams":
			_, _ = w.Write([]byte(`{"data":[{"id":"t1","slug":"cra-lab"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
			_, _ = w.Write([]byte(`{"data":[{"id":"p1","name":"demo-gw","acronym":"DEMOGW"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions":
			_, _ = w.Write([]byte(`{"data":[{"id":"v1","version":"1.0.0"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/vulnerabilities":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st.vulns})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/vulnerabilities":
			w.WriteHeader(http.StatusConflict)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/products/p1/versions/v1/vulnerabilities/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/products/p1/versions/v1/vulnerabilities/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, v := range st.vulns {
				if asString(v["id"]) == id {
					if s := asString(body["status"]); s != "" {
						v["status"] = s
					}
				}
			}
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/documentation":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st.docs})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/documentation":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "doc-1"
			st.docs = append(st.docs, body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": body})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/documentation/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/documentation/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			for _, d := range st.docs {
				if asString(d["id"]) == id {
					d["content"] = body["content"]
				}
			}
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/tasks":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st.tasks})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/tasks":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.tasks = append(st.tasks, body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": body})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/attachments":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": st.attachments})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/attachments":
			id := r.URL.Query().Get("id")
			st.deletedAtts = append(st.deletedAtts, id)
			kept := st.attachments[:0]
			for _, a := range st.attachments {
				if asString(a["id"]) != id {
					kept = append(kept, a)
				}
			}
			st.attachments = kept
			_, _ = w.Write([]byte(`{"data":{}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/attachments":
			mr, err := r.MultipartReader()
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var filename, desc string
			for {
				p, perr := mr.NextPart()
				if perr == io.EOF {
					break
				}
				if perr != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if p.FileName() != "" {
					filename = p.FileName()
					_, _ = io.Copy(io.Discard, p)
				} else if p.FormName() == "description" {
					b, _ := io.ReadAll(p)
					desc = string(b)
				}
				_ = p.Close()
			}
			st.uploadedAtts++
			att := map[string]any{
				"id":          "att-" + string(rune('0'+st.uploadedAtts)),
				"name":        filename,
				"description": desc,
			}
			st.attachments = append(st.attachments, att)
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestSyncOscratVEXToDTrack(t *testing.T) {
	oscState := &mockOscratSyncState{
		vulns: []map[string]any{
			{
				"id":          "ov-1",
				"name":        "CVE-2026-10001",
				"cve":         "CVE-2026-10001",
				"status":      "POST_RELEASE",
				"severity":    "HIGH",
				"description": "Code not reachable in our firmware build.",
			},
			{
				"id":          "ov-2",
				"name":        "CVE-2026-10002",
				"cve":         "CVE-2026-10002",
				"status":      "POST_RELEASE",
				"severity":    "MEDIUM",
				"description": "Confirmed false positive from CPE match.",
			},
			{
				"id":          "ov-3",
				"name":        "CVE-2026-10003",
				"cve":         "CVE-2026-10003",
				"status":      "RECEIPT",
				"severity":    "LOW",
				"description": "Initial intake only.",
			},
		},
	}
	oscSrv := newMockOscratSyncServer(t, oscState)
	defer oscSrv.Close()

	var (
		mu       sync.Mutex
		dtState  = map[string]string{}
		dtSupp   = map[string]bool{}
		putCalls []map[string]any
	)
	dtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/project"):
			_, _ = w.Write([]byte(`[{"uuid":"proj-1","name":"demo-gw","version":"1.0.0"}]`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/finding/project/proj-1"):
			findings := []map[string]any{
				{
					"component":     map[string]any{"uuid": "comp-1", "name": "libfoo", "version": "1.0", "purl": "pkg:generic/libfoo@1.0"},
					"vulnerability": map[string]any{"uuid": "vuln-1", "vulnId": "CVE-2026-10001"},
					"analysis":      map[string]any{"state": dtState["vuln-1"], "isSuppressed": dtSupp["vuln-1"]},
				},
				{
					"component":     map[string]any{"uuid": "comp-2", "name": "libbar", "version": "2.0", "purl": "pkg:generic/libbar@2.0"},
					"vulnerability": map[string]any{"uuid": "vuln-2", "vulnId": "CVE-2026-10002"},
					"analysis":      map[string]any{"state": dtState["vuln-2"], "isSuppressed": dtSupp["vuln-2"]},
				},
				{
					"component":     map[string]any{"uuid": "comp-3", "name": "libbaz", "version": "3.0", "purl": "pkg:generic/libbaz@3.0"},
					"vulnerability": map[string]any{"uuid": "vuln-3", "vulnId": "CVE-2026-10003"},
					"analysis":      map[string]any{"state": "NOT_AFFECTED", "isSuppressed": true},
				},
			}
			_ = json.NewEncoder(w).Encode(findings)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/analysis":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			putCalls = append(putCalls, body)
			vUUID := asString(body["vulnerability"])
			dtState[vUUID] = asString(body["analysisState"])
			dtSupp[vUUID] = asBool(body["isSuppressed"])
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dtSrv.Close()

	cfg := Config{
		OscratAPIURL:       oscSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.test",
		OscratAuthPassword: "pw",
		DTrackURL:          dtSrv.URL,
		DTrackAPIKey:       "dt-key",
	}
	oc := NewOscratClient(cfg)

	// First pass: pushes CVE-2026-10001 (NOT_AFFECTED/CODE_NOT_REACHABLE) and CVE-2026-10002 (FALSE_POSITIVE);
	// leaves CVE-2026-10003 alone because DT is already ahead of OSCRAT RECEIPT.
	n, status := SyncOscratVEXToDTrack(cfg, oc)
	if status != "ok" || n != 2 {
		t.Fatalf("expected 2 reverse VEX updates (ok), got n=%d status=%q", n, status)
	}
	if len(putCalls) != 2 {
		t.Fatalf("expected 2 PUT /api/v1/analysis calls, got %d", len(putCalls))
	}
	if putCalls[0]["analysisState"] != "NOT_AFFECTED" || putCalls[0]["analysisJustification"] != "CODE_NOT_REACHABLE" || putCalls[0]["isSuppressed"] != true {
		t.Fatalf("unexpected first analysis payload: %#v", putCalls[0])
	}
	if putCalls[1]["analysisState"] != "FALSE_POSITIVE" || putCalls[1]["isSuppressed"] != true {
		t.Fatalf("unexpected second analysis payload: %#v", putCalls[1])
	}

	// Second pass: idempotent (0 new PUTs).
	n2, status2 := SyncOscratVEXToDTrack(cfg, oc)
	if status2 != "ok" || n2 != 0 {
		t.Fatalf("expected idempotent 0 updates on second pass, got n=%d status=%q", n2, status2)
	}
}

func TestSyncDTrackPolicyViolations(t *testing.T) {
	oscState := &mockOscratSyncState{}
	oscSrv := newMockOscratSyncServer(t, oscState)
	defer oscSrv.Close()

	var (
		mu         sync.Mutex
		violations = []map[string]any{
			{
				"uuid": "pv-1", "type": "LICENSE", "text": "License violation",
				"component":       map[string]any{"name": "gpl-lib", "version": "1.2.0"},
				"policyCondition": map[string]any{"subject": "LICENSE_GROUP", "operator": "IS", "value": "Copyleft", "policy": map[string]any{"name": "No-AGPL-Shipping", "violationState": "FAIL"}},
				"analysis":        map[string]any{"suppressed": false},
			},
			{
				"uuid": "pv-2", "type": "SECURITY", "text": "High CVSS",
				"component":       map[string]any{"name": "old-ssl", "version": "1.0.2"},
				"policyCondition": map[string]any{"subject": "SEVERITY", "operator": "IS", "value": "HIGH", "policy": map[string]any{"name": "High-Risk-Warn", "violationState": "WARN"}},
				"analysis":        map[string]any{"suppressed": false},
			},
			{
				"uuid": "pv-3", "type": "LICENSE", "text": "Suppressed violation",
				"component":       map[string]any{"name": "suppressed-lib", "version": "0.1"},
				"policyCondition": map[string]any{"subject": "LICENSE", "operator": "IS", "value": "GPL-3.0", "policy": map[string]any{"name": "No-AGPL-Shipping", "violationState": "FAIL"}},
				"analysis":        map[string]any{"suppressed": true},
			},
		}
	)
	dtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/project"):
			_, _ = w.Write([]byte(`[{"uuid":"proj-1","name":"demo-gw","version":"1.0.0"}]`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/violation/project/proj-1"):
			_ = json.NewEncoder(w).Encode(violations)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dtSrv.Close()

	cfg := Config{
		OscratAPIURL:       oscSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.test",
		OscratAuthPassword: "pw",
		DTrackURL:          dtSrv.URL,
		DTrackAPIKey:       "dt-key",
	}
	oc := NewOscratClient(cfg)

	vc, tc, status := SyncDTrackPolicyViolations(cfg, oc)
	if status != "ok" || vc != 3 || tc != 2 {
		t.Fatalf("expected 3 violations and 2 unsuppressed tasks, got vc=%d tc=%d status=%q", vc, tc, status)
	}
	if len(oscState.docs) != 1 || !strings.Contains(asString(oscState.docs[0]["content"]), "No-AGPL-Shipping") {
		t.Fatalf("expected policy violation doc in OSCRAT, got %#v", oscState.docs)
	}

	// Second run: 0 duplicate tasks.
	_, tc2, status2 := SyncDTrackPolicyViolations(cfg, oc)
	if status2 != "ok" || tc2 != 0 {
		t.Fatalf("expected 0 duplicate tasks on rerun, got tc=%d status=%q", tc2, status2)
	}

	// When violations clear to 0, existing doc updates cleanly.
	mu.Lock()
	violations = []map[string]any{}
	mu.Unlock()
	vc3, _, status3 := SyncDTrackPolicyViolations(cfg, oc)
	if status3 != "ok" || vc3 != 0 {
		t.Fatalf("expected 0 violations after clear, got vc=%d status=%q", vc3, status3)
	}
	if !strings.Contains(asString(oscState.docs[0]["content"]), "all policy checks passing") {
		t.Fatalf("expected cleared doc text, got %q", asString(oscState.docs[0]["content"]))
	}
}

func TestSyncDTrackVEXBundlesContentHashAndReplacement(t *testing.T) {
	oscState := &mockOscratSyncState{}
	oscSrv := newMockOscratSyncServer(t, oscState)
	defer oscSrv.Close()

	var (
		mu      sync.Mutex
		vexBody = `{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:1111","metadata":{"timestamp":"2026-12-30T10:00:00Z"},"vulnerabilities":[{"id":"CVE-2026-10001","analysis":{"state":"in_triage"}}]}`
	)
	dtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/project"):
			_, _ = w.Write([]byte(`[{"uuid":"proj-1","name":"demo-gw","version":"1.0.0"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vex/cyclonedx/project/proj-1":
			if !strings.Contains(r.Header.Get("Accept"), "application/vnd.cyclonedx+json") {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			_, _ = w.Write([]byte(vexBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dtSrv.Close()

	cfg := Config{
		OscratAPIURL:       oscSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.test",
		OscratAuthPassword: "pw",
		DTrackURL:          dtSrv.URL,
		DTrackAPIKey:       "dt-key",
	}
	oc := NewOscratClient(cfg)

	// 1. Initial upload.
	n1, st1 := SyncDTrackVEXBundles(cfg, oc)
	if st1 != "ok" || n1 != 1 || oscState.uploadedAtts != 1 {
		t.Fatalf("expected 1 VEX upload, got n=%d st=%q uploads=%d", n1, st1, oscState.uploadedAtts)
	}

	// 2. Different serialNumber & timestamp, same VEX content -> skipped!
	mu.Lock()
	vexBody = `{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:2222","metadata":{"timestamp":"2026-12-30T11:00:00Z"},"vulnerabilities":[{"id":"CVE-2026-10001","analysis":{"state":"in_triage"}}]}`
	mu.Unlock()
	n2, st2 := SyncDTrackVEXBundles(cfg, oc)
	if st2 != "ok" || n2 != 0 || oscState.uploadedAtts != 1 || len(oscState.deletedAtts) != 0 {
		t.Fatalf("expected unchanged VEX content to be skipped, got n=%d st=%q uploads=%d deletes=%d", n2, st2, oscState.uploadedAtts, len(oscState.deletedAtts))
	}

	// 3. Analysis state changes -> old attachment deleted and new VEX uploaded!
	mu.Lock()
	vexBody = `{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:3333","metadata":{"timestamp":"2026-12-30T12:00:00Z"},"vulnerabilities":[{"id":"CVE-2026-10001","analysis":{"state":"not_affected"}}]}`
	mu.Unlock()
	n3, st3 := SyncDTrackVEXBundles(cfg, oc)
	if st3 != "ok" || n3 != 1 || oscState.uploadedAtts != 2 || len(oscState.deletedAtts) != 1 {
		t.Fatalf("expected replaced VEX attachment on content change, got n=%d st=%q uploads=%d deletes=%d", n3, st3, oscState.uploadedAtts, len(oscState.deletedAtts))
	}
}
