package triage

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type mockOscratState struct {
	mu                sync.Mutex
	users             map[string]string // email -> password
	teams             []map[string]any
	products          []map[string]any
	versions          map[string][]map[string]any // productId -> versions
	vulns             map[string][]map[string]any // versionId -> vulns
	incidents         map[string][]map[string]any // versionId -> incidents
	attachments       map[string][]map[string]any // versionId -> attachments
	sbomReports       map[string][]map[string]any // versionId -> sbomReports
	configScanReports map[string][]map[string]any // versionId -> configScanReports
	repositories      map[string]map[string]any   // versionId -> repository
	docs              []map[string]any
	tasks             []map[string]any
	teamData          map[string]any
	joinCalls         int
	teamCreateCalls   int
	productPutCalls   int
	versionPutCalls   int
	repoPostCalls     int
	repoPutCalls      int
	sbomImportCalls   int
	configImportCalls int
	vulnPutCalls      int
	docPutCalls       int
}

func newMockOscratServer(t *testing.T, st *mockOscratState) *httptest.Server {
	t.Helper()
	if st.users == nil {
		st.users = map[string]string{}
	}
	if st.versions == nil {
		st.versions = map[string][]map[string]any{}
	}
	if st.vulns == nil {
		st.vulns = map[string][]map[string]any{}
	}
	if st.incidents == nil {
		st.incidents = map[string][]map[string]any{}
	}
	if st.attachments == nil {
		st.attachments = map[string][]map[string]any{}
	}
	if st.sbomReports == nil {
		st.sbomReports = map[string][]map[string]any{}
	}
	if st.configScanReports == nil {
		st.configScanReports = map[string][]map[string]any{}
	}
	if st.repositories == nil {
		st.repositories = map[string]map[string]any{}
	}
	if st.teamData == nil {
		st.teamData = map[string]any{}
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/join":
			st.joinCalls++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			email := asString(body["email"])
			pw := asString(body["password"])
			if _, exists := st.users[email]; exists {
				writeJSON(w, 400, map[string]any{"error": map[string]string{"message": "An user with this email already exists."}})
				return
			}
			st.users[email] = pw
			writeJSON(w, 201, map[string]any{"data": map[string]any{"user": map[string]string{"id": "user-1", "email": email}}})
			return

		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			writeJSON(w, 200, map[string]string{"csrfToken": "csrf-1"})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			_ = r.ParseForm()
			email := r.FormValue("email")
			pw := r.FormValue("password")
			if stored, ok := st.users[email]; !ok || stored != pw {
				writeJSON(w, 200, map[string]string{"url": "http://oscrat/auth/login?error=invalid-credentials"})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "__Secure-next-auth.session-token", Value: "sess-ok", Path: "/", Secure: true})
			writeJSON(w, 200, map[string]string{"url": "/"})
			return
		}

		// Require session cookie for authenticated routes.
		ck, err := r.Cookie("__Secure-next-auth.session-token")
		if err != nil || ck.Value != "sess-ok" {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/session":
			writeJSON(w, 200, map[string]any{"user": map[string]string{"id": "user-1", "name": "CRA Admin", "email": "admin@cra.local"}})

		case r.Method == http.MethodGet && r.URL.Path == "/api/teams":
			writeJSON(w, 200, map[string]any{"data": st.teams})

		case r.Method == http.MethodPost && r.URL.Path == "/api/teams":
			st.teamCreateCalls++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			slug := strings.ToLower(asString(body["name"]))
			team := map[string]any{"id": "team-1", "name": body["name"], "slug": slug}
			st.teams = append(st.teams, team)
			writeJSON(w, 200, map[string]any{"data": team})

		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
			writeJSON(w, 200, map[string]any{"data": st.products})

		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := "prod_" + normKey(asString(body["name"]))
			p := map[string]any{
				"id":              id,
				"name":            body["name"],
				"acronym":         body["acronym"],
				"description":     body["description"],
				"type":            body["type"],
				"productCategory": body["productCategory"],
			}
			st.products = append(st.products, p)
			writeJSON(w, 201, map[string]any{"data": p})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/products/") && len(strings.Split(r.URL.Path, "/")) == 6:
			pid := strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/products/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.productPutCalls++
			for _, p := range st.products {
				if asString(p["id"]) == pid {
					for k, v := range body {
						p[k] = v
					}
					writeJSON(w, 200, map[string]any{"data": p})
					return
				}
			}
			writeJSON(w, 404, map[string]string{"error": "not_found"})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/products/") && strings.HasSuffix(r.URL.Path, "/versions"):
			pid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/products/"), "/versions")
			writeJSON(w, 200, map[string]any{"data": st.versions[pid]})

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/products/") && strings.HasSuffix(r.URL.Path, "/versions"):
			pid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/products/"), "/versions")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			vid := "ver_" + normKey(asString(body["version"]))
			v := map[string]any{
				"id":             vid,
				"version":        body["version"],
				"status":         body["status"],
				"releaseDate":    body["releaseDate"],
				"supportEndDate": body["supportEndDate"],
			}
			st.versions[pid] = append(st.versions[pid], v)
			writeJSON(w, 201, map[string]any{"data": v})

		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/versions/") && len(strings.Split(r.URL.Path, "/")) == 8:
			parts := strings.Split(r.URL.Path, "/")
			pid, vid := parts[5], parts[7]
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.versionPutCalls++
			for _, v := range st.versions[pid] {
				if asString(v["id"]) == vid {
					for k, val := range body {
						v[k] = val
					}
					writeJSON(w, 200, map[string]any{"data": v})
					return
				}
			}
			writeJSON(w, 404, map[string]string{"error": "not_found"})

		case strings.Contains(r.URL.Path, "/repositories"):
			parts := strings.Split(r.URL.Path, "/")
			vid := parts[7]
			if r.Method == http.MethodGet && len(parts) == 9 {
				writeJSON(w, 200, map[string]any{"data": st.repositories[vid]})
				return
			}
			if r.Method == http.MethodPost && len(parts) == 9 {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if st.repositories[vid] != nil {
					writeJSON(w, 400, map[string]string{"error": "already_exists"})
					return
				}
				if _, ok := parseOscratRepository(asString(body["repositoryUrl"])); !ok {
					writeJSON(w, 400, map[string]string{"error": "invalid_repo_url"})
					return
				}
				if tc := asString(body["targetCommit"]); tc != "" && !oscratCommitSHARe.MatchString(tc) {
					writeJSON(w, 400, map[string]string{"error": "invalid_commit"})
					return
				}
				st.repoPostCalls++
				body["id"] = "repo_" + vid
				st.repositories[vid] = body
				writeJSON(w, 201, map[string]any{"data": body})
				return
			}
			if r.Method == http.MethodPut && len(parts) == 10 {
				repoID := parts[9]
				existing := st.repositories[vid]
				if existing == nil || asString(existing["id"]) != repoID {
					writeJSON(w, 404, map[string]string{"error": "not_found"})
					return
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				st.repoPutCalls++
				body["id"] = repoID
				st.repositories[vid] = body
				writeJSON(w, 200, map[string]any{"data": body})
				return
			}

		case strings.Contains(r.URL.Path, "/sbom-reports"):
			parts := strings.Split(r.URL.Path, "/")
			vid := parts[7]
			if r.Method == http.MethodGet && len(parts) == 9 {
				writeJSON(w, 200, map[string]any{"data": st.sbomReports[vid]})
				return
			}
			if r.Method == http.MethodPost && len(parts) == 10 && parts[9] == "import" {
				mr, err := r.MultipartReader()
				if err != nil {
					writeJSON(w, 400, map[string]string{"error": "bad_multipart"})
					return
				}
				var filename, content, ctype string
				for {
					p, err := mr.NextPart()
					if err == io.EOF {
						break
					}
					if err != nil {
						writeJSON(w, 400, map[string]string{"error": "part_err"})
						return
					}
					b, _ := io.ReadAll(p)
					if fn := p.FileName(); fn != "" {
						filename = fn
						content = string(b)
						ctype = p.Header.Get("Content-Type")
					}
					p.Close()
				}
				if !strings.HasSuffix(strings.ToLower(filename), ".xml") && ctype != "application/xml" && ctype != "text/xml" {
					writeJSON(w, 400, map[string]string{"error": "Only XML files are supported for SBOM import"})
					return
				}
				st.sbomImportCalls++
				rec := map[string]any{
					"id":          "sbomrep_" + vid,
					"status":      "PENDING",
					"filename":    filename,
					"content":     content,
					"contentType": ctype,
				}
				st.sbomReports[vid] = append(st.sbomReports[vid], rec)
				writeJSON(w, 201, map[string]any{"data": rec})
				return
			}

		case strings.Contains(r.URL.Path, "/configuration-scan-reports"):
			parts := strings.Split(r.URL.Path, "/")
			vid := parts[7]
			if r.Method == http.MethodGet && len(parts) == 9 {
				writeJSON(w, 200, map[string]any{"data": st.configScanReports[vid]})
				return
			}
			if r.Method == http.MethodPost && len(parts) == 10 && parts[9] == "import" {
				mr, err := r.MultipartReader()
				if err != nil {
					writeJSON(w, 400, map[string]string{"error": "bad_multipart"})
					return
				}
				var filename, content string
				for {
					p, err := mr.NextPart()
					if err == io.EOF {
						break
					}
					if err != nil {
						writeJSON(w, 400, map[string]string{"error": "part_err"})
						return
					}
					b, _ := io.ReadAll(p)
					if fn := p.FileName(); fn != "" {
						filename = fn
						content = string(b)
					}
					p.Close()
				}
				if !strings.HasSuffix(strings.ToLower(filename), ".xml") {
					writeJSON(w, 400, map[string]string{"error": "Only XML files are supported"})
					return
				}
				st.configImportCalls++
				rec := map[string]any{"id": "cfgrep_" + vid, "status": "PENDING", "filename": filename, "content": content}
				st.configScanReports[vid] = append(st.configScanReports[vid], rec)
				writeJSON(w, 201, map[string]any{"data": rec})
				return
			}

		case strings.Contains(r.URL.Path, "/vulnerabilities"):
			parts := strings.Split(r.URL.Path, "/")
			// /api/teams/cra-lab/products/{pid}/versions/{vid}/vulnerabilities[/{vulnId}]
			vid := parts[7]
			if r.Method == http.MethodGet && len(parts) == 9 {
				writeJSON(w, 200, map[string]any{"data": st.vulns[vid]})
				return
			}
			if r.Method == http.MethodPost && len(parts) == 9 {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				name := asString(body["name"])
				// Enforce OSCRAT's cveSchema if cve field is present.
				if cveVal := asString(body["cve"]); cveVal != "" && !isOscratCVEFormat(cveVal) {
					writeJSON(w, 400, map[string]string{"error": "invalid_cve_format"})
					return
				}
				for _, existing := range st.vulns[vid] {
					if strings.EqualFold(asString(existing["name"]), name) {
						writeJSON(w, 409, map[string]string{"error": "conflict"})
						return
					}
				}
				body["id"] = "vuln_" + normKey(name)
				st.vulns[vid] = append(st.vulns[vid], body)
				writeJSON(w, 201, map[string]any{"data": body})
				return
			}
			if r.Method == http.MethodPut && len(parts) == 10 {
				vulnID := parts[9]
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				st.vulnPutCalls++
				for _, existing := range st.vulns[vid] {
					if asString(existing["id"]) == vulnID {
						for k, v := range body {
							existing[k] = v
						}
						writeJSON(w, 200, map[string]any{"data": existing})
						return
					}
				}
				writeJSON(w, 404, map[string]string{"error": "not_found"})
				return
			}

		case strings.Contains(r.URL.Path, "/incidents"):
			parts := strings.Split(r.URL.Path, "/")
			vid := parts[7]
			if r.Method == http.MethodPost {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if asString(body["reporterId"]) == "" {
					writeJSON(w, 400, map[string]string{"error": "missing_reporterId"})
					return
				}
				name := asString(body["name"])
				for _, existing := range st.incidents[vid] {
					if strings.EqualFold(asString(existing["name"]), name) {
						writeJSON(w, 409, map[string]string{"error": "conflict"})
						return
					}
				}
				body["id"] = "inc_" + normKey(name)
				st.incidents[vid] = append(st.incidents[vid], body)
				writeJSON(w, 201, map[string]any{"data": body})
				return
			}

		case strings.HasSuffix(r.URL.Path, "/attachments"):
			parts := strings.Split(r.URL.Path, "/")
			vid := parts[7]
			if r.Method == http.MethodGet {
				writeJSON(w, 200, map[string]any{"data": st.attachments[vid]})
				return
			}
			if r.Method == http.MethodPost {
				mr, err := r.MultipartReader()
				if err != nil {
					writeJSON(w, 400, map[string]string{"error": "bad_multipart"})
					return
				}
				rec := map[string]any{}
				for {
					p, err := mr.NextPart()
					if err == io.EOF {
						break
					}
					if err != nil {
						writeJSON(w, 400, map[string]string{"error": "part_err"})
						return
					}
					b, _ := io.ReadAll(p)
					if fn := p.FileName(); fn != "" {
						rec["name"] = fn
						rec["content"] = string(b)
						rec["contentType"] = p.Header.Get("Content-Type")
					} else {
						rec[p.FormName()] = string(b)
					}
					p.Close()
				}
				st.attachments[vid] = append(st.attachments[vid], rec)
				writeJSON(w, 200, map[string]any{"data": rec})
				return
			}

		case r.URL.Path == "/api/teams/cra-lab/tasks":
			if r.Method == http.MethodGet {
				writeJSON(w, 200, map[string]any{"data": st.tasks})
				return
			}
			if r.Method == http.MethodPost {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				st.tasks = append(st.tasks, body)
				writeJSON(w, 200, map[string]any{"data": body})
				return
			}

		case r.URL.Path == "/api/teams/cra-lab/documentation":
			if r.Method == http.MethodGet {
				writeJSON(w, 200, map[string]any{"data": st.docs})
				return
			}
			if r.Method == http.MethodPost {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				body["id"] = "doc_" + normKey(asString(body["title"]))
				st.docs = append(st.docs, body)
				writeJSON(w, 201, map[string]any{"data": body})
				return
			}

		case strings.HasPrefix(r.URL.Path, "/api/teams/cra-lab/documentation/") && r.Method == http.MethodPut:
			docID := strings.TrimPrefix(r.URL.Path, "/api/teams/cra-lab/documentation/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.docPutCalls++
			for _, d := range st.docs {
				if asString(d["id"]) == docID {
					for k, v := range body {
						d[k] = v
					}
					writeJSON(w, 200, map[string]any{"data": d})
					return
				}
			}
			writeJSON(w, 404, map[string]string{"error": "not_found"})

		case r.URL.Path == "/api/teams/cra-lab/data" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			payloadStr, ok := body["payload"].(string)
			if !ok || !json.Valid([]byte(payloadStr)) {
				writeJSON(w, 400, map[string]string{"error": "Payload must be valid JSON string"})
				return
			}
			st.teamData[asString(body["dataKey"])] = payloadStr
			writeJSON(w, 201, map[string]any{"data": body})

		default:
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	}))
}

func TestOscratBootstrapAutoJoinAndTeamCreation(t *testing.T) {
	st := &mockOscratState{}
	srv := newMockOscratServer(t, st)
	defer srv.Close()

	client := NewOscratClient(Config{
		OscratAPIURL:       srv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "Cra!SecretPassword9",
		OscratOrgAddress:   "1 Compliance Way, Brussels",
	})

	if err := client.Bootstrap(); err != nil {
		t.Fatalf("first Bootstrap failed: %v", err)
	}
	if err := client.Bootstrap(); err != nil {
		t.Fatalf("second idempotent Bootstrap failed: %v", err)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.joinCalls != 1 {
		t.Fatalf("expected 1 /api/auth/join call, got %d", st.joinCalls)
	}
	if st.teamCreateCalls != 1 || len(st.teams) != 1 || st.teams[0]["slug"] != "cra-lab" {
		t.Fatalf("expected 1 team created with slug cra-lab, got calls=%d teams=%v", st.teamCreateCalls, st.teams)
	}
}

func TestOscratAutoCreateProductVersionAndKEVIncidentTasks(t *testing.T) {
	st := &mockOscratState{}
	srv := newMockOscratServer(t, st)
	defer srv.Close()

	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		WebhookSecret:      testSecret,
		OscratAPIURL:       srv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "Cra!SecretPassword9",
	}
	handler := NewHandler(cfg, store)
	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. Send KEV webhook for a product that has NOT been pre-created in OSCRAT.
	kevBody, _ := json.Marshal(normEvent(map[string]any{
		"event_id":    "evt-auto-kev-1",
		"nonce":       "nonce-auto-kev-000001",
		"cve":         "CVE-2026-88888",
		"product":     "edge-sensor",
		"version":     "2.4.0+rc1",
		"kev":         true,
		"detected_at": "2026-05-01T10:00:00Z",
	}))
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/dtrack", bytes.NewReader(kevBody))
	req.Header.Set("X-Signature-256", sign(kevBody, testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if out["forward_status"] != "oscrat_created" {
		t.Fatalf("expected oscrat_created, got %v", out["forward_status"])
	}

	// 2. Send non-CVE RUSTSEC advisory (must populate advisoryId, not fail cve regex).
	rustsecPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-05-01T11:00:00Z",
			"subject": map[string]any{
				"project":       map[string]any{"name": "edge-sensor", "version": "2.4.0+rc1"},
				"component":     map[string]any{"name": "ring", "version": "0.16.20", "purl": "pkg:cargo/ring@0.16.20"},
				"vulnerability": map[string]any{"vulnId": "RUSTSEC-2025-0009", "cvssv3": 7.4},
			},
		},
	})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/dtrack", bytes.NewReader(rustsecPayload))
	req2.Header.Set("X-Signature-256", sign(rustsecPayload, testSecret))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != 201 {
		t.Fatalf("expected 201 for RUSTSEC, got %v %v", resp2, err)
	}
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	resp2.Body.Close()
	if out2["forward_status"] != "oscrat_created" {
		t.Fatalf("expected oscrat_created for RUSTSEC, got %v", out2["forward_status"])
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.products) != 1 || st.products[0]["name"] != "edge-sensor" {
		t.Fatalf("expected auto-created product edge-sensor, got %v", st.products)
	}
	pid := asString(st.products[0]["id"])
	if len(st.versions[pid]) != 1 || st.versions[pid][0]["version"] != "2.4.0-rc1" {
		t.Fatalf("expected sanitized version 2.4.0-rc1, got %v", st.versions[pid])
	}
	vid := asString(st.versions[pid][0]["id"])
	if len(st.vulns[vid]) != 2 {
		t.Fatalf("expected 2 vulns, got %v", st.vulns[vid])
	}
	if st.vulns[vid][0]["cve"] != "CVE-2026-88888" {
		t.Fatalf("expected CVE field set for CVE-2026-88888, got %v", st.vulns[vid][0])
	}
	if st.vulns[vid][1]["cve"] != nil || st.vulns[vid][1]["advisoryId"] != "RUSTSEC-2025-0009" {
		t.Fatalf("expected RUSTSEC in advisoryId only, got %v", st.vulns[vid][1])
	}
	if len(st.incidents[vid]) != 1 || st.incidents[vid][0]["name"] != "Art. 14 CVE-2026-88888" {
		t.Fatalf("expected 1 Art. 14 incident, got %v", st.incidents[vid])
	}
	if len(st.attachments[vid]) != 1 || st.attachments[vid][0]["name"] != "evt-auto-kev-1.json" {
		t.Fatalf("expected Art. 14 draft attached, got %v", st.attachments[vid])
	}
	if len(st.tasks) != 3 {
		t.Fatalf("expected 3 CRA deadline tasks (24h, 72h, 14d), got %d: %v", len(st.tasks), st.tasks)
	}
}

func TestOscratDTrackAuditChangeVEXUpdate(t *testing.T) {
	st := &mockOscratState{}
	srv := newMockOscratServer(t, st)
	defer srv.Close()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		WebhookSecret:      testSecret,
		OscratAPIURL:       srv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	}
	ts := httptest.NewServer(NewHandler(cfg, store))
	defer ts.Close()

	// Create initial vulnerability
	initPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-05-02T09:00:00Z",
			"subject": map[string]any{
				"project":       map[string]any{"name": "router-x", "version": "1.0.0"},
				"component":     map[string]any{"name": "curl", "version": "8.4.0", "purl": "pkg:deb/debian/curl@8.4.0"},
				"vulnerability": map[string]any{"vulnId": "CVE-2026-77777", "cvssv3": 7.5},
			},
		},
	})
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/dtrack", bytes.NewReader(initPayload))
	req1.Header.Set("X-Triage-Token", string(testSecret))
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil || resp1.StatusCode != 201 {
		t.Fatalf("initial webhook failed: %v %v", resp1, err)
	}
	resp1.Body.Close()

	// Send PROJECT_AUDIT_CHANGE setting VEX NOT_AFFECTED
	auditPayload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "PROJECT_AUDIT_CHANGE",
			"timestamp": "2026-05-02T10:00:00Z",
			"subject": map[string]any{
				"project":       map[string]any{"name": "router-x", "version": "1.0.0"},
				"component":     map[string]any{"name": "curl", "version": "8.4.0", "purl": "pkg:deb/debian/curl@8.4.0"},
				"vulnerability": map[string]any{"vulnId": "CVE-2026-77777", "cvssv3": 7.5},
				"analysis": map[string]any{
					"state":         "NOT_AFFECTED",
					"justification": "CODE_NOT_REACHABLE",
					"details":       "HTTP/3 disabled at build time",
					"suppressed":    true,
				},
			},
		},
	})
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/dtrack", bytes.NewReader(auditPayload))
	req2.Header.Set("X-Triage-Token", string(testSecret))
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil || resp2.StatusCode != 201 {
		t.Fatalf("audit webhook failed: %v %v", resp2, err)
	}
	var out2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&out2)
	resp2.Body.Close()
	if out2["forward_status"] != "oscrat_updated" {
		t.Fatalf("expected oscrat_updated, got %v", out2["forward_status"])
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.vulnPutCalls != 1 {
		t.Fatalf("expected 1 vulnerability PUT update, got %d", st.vulnPutCalls)
	}
	vid := asString(st.versions["prod_routerx"][0]["id"])
	v := st.vulns[vid][0]
	if v["status"] != "POST_RELEASE" {
		t.Fatalf("expected POST_RELEASE after NOT_AFFECTED VEX update, got %v", v["status"])
	}
	if !strings.Contains(asString(v["description"]), "CODE_NOT_REACHABLE") {
		t.Fatalf("expected VEX justification in description, got %v", v["description"])
	}
}

func TestOscratReleaseSyncSBOMSigningAndDocs(t *testing.T) {
	st := &mockOscratState{}
	oscratSrv := newMockOscratServer(t, st)
	defer oscratSrv.Close()

	// Mock DT, S3, hawkBit, and OpenBao Transit key read.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/smart-gw":
			writeJSON(w, 200, map[string]any{
				"data": map[string]any{
					"name":           "smart-gw",
					"type":           "ecdsa-p256",
					"latest_version": 2,
					"keys": map[string]any{
						"2": map[string]any{
							"public_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtest\n-----END PUBLIC KEY-----",
						},
					},
				},
			})
		case r.URL.Path == "/rest/v1/softwaremodules":
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, []map[string]int64{{"id": 99}})
		default:
			_, _ = io.Copy(io.Discard, r.Body)
			writeJSON(w, 201, map[string]bool{"ok": true})
		}
	}))
	defer backend.Close()

	srv := newTestServer(t, Config{
		WebhookSecret:      testSecret,
		IngestToken:        "tok-rel",
		DTrackURL:          backend.URL,
		DTrackAPIKey:       "dt-key",
		S3Endpoint:         backend.URL,
		S3AccessKey:        "ak",
		S3SecretKey:        "sk",
		S3Bucket:           "cra-evidence",
		HawkbitURL:         backend.URL,
		HawkbitUser:        "admin",
		HawkbitPassword:    "pw",
		OpenBaoURL:         backend.URL,
		OpenBaoToken:       "bao-tok",
		OscratAPIURL:       oscratSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	defer srv.Close()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("product", "smart-gw")
	_ = mw.WriteField("product_name", "Smart Gateway")
	_ = mw.WriteField("version", "1.5.0")
	_ = mw.WriteField("vendor", "Acme Embedded")
	_ = mw.WriteField("repository_url", "https://git.cra.local/acme/smart-gw")
	_ = mw.WriteField("commit_sha", "abcdef123456")
	_ = mw.WriteField("signing_key", "smart-gw")
	f1, _ := mw.CreateFormFile("sbom", "smart-gw.cdx.json")
	_, _ = f1.Write([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`))
	f2, _ := mw.CreateFormFile("firmware", "smart-gw-1.5.0.raucb")
	_, _ = f2.Write([]byte("FIRMWARE-BYTES"))
	f3, _ := mw.CreateFormFile("signature", "smart-gw-1.5.0.raucb.sig")
	_, _ = f3.Write([]byte("SIG-BYTES"))
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer tok-rel")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	results := out["results"].(map[string]any)
	if results["oscrat"] != "synced" {
		t.Fatalf("expected results.oscrat=synced, got %v", results)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.products) != 1 || st.products[0]["name"] != "Smart Gateway" {
		t.Fatalf("expected Smart Gateway product, got %v", st.products)
	}
	pid := asString(st.products[0]["id"])
	vid := asString(st.versions[pid][0]["id"])
	atts := st.attachments[vid]
	if len(atts) != 2 {
		t.Fatalf("expected 2 attachments (SBOM + release evidence JSON), got %d: %v", len(atts), atts)
	}
	if len(st.docs) != 1 {
		t.Fatalf("expected 1 release evidence doc, got %d", len(st.docs))
	}
	content := asString(st.docs[0]["content"])
	for _, want := range []string{
		"Smart Gateway", "1.5.0", "Acme Embedded",
		"s3://cra-evidence/smart-gw/v1.5.0/smart-gw.cdx.json",
		"ecdsa-p256", "BEGIN PUBLIC KEY", "smart-gw-1.5.0.raucb.sig",
	} {
		// Check product slug, version, vendor, S3 URI, signing metadata
		if want == "Smart Gateway" {
			want = "smart-gw"
		}
		if !strings.Contains(content, want) {
			t.Fatalf("release evidence doc missing %q:\n%s", want, content)
		}
	}
}

func TestOscratFullSyncDTrackHawkbitAndBackupEndpoint(t *testing.T) {
	st := &mockOscratState{}
	oscratSrv := newMockOscratServer(t, st)
	defer oscratSrv.Close()

	// Mock Dependency-Track and hawkBit read endpoints.
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/project":
			writeJSON(w, 200, []map[string]any{
				{"uuid": "proj-1", "name": "demo-gw", "version": "1.0.0"},
			})
		case "/api/v1/finding/project/proj-1":
			writeJSON(w, 200, []map[string]any{
				{
					"component": map[string]any{
						"name": "openssl", "version": "3.0.13", "purl": "pkg:deb/debian/openssl@3.0.13",
					},
					"vulnerability": map[string]any{
						"vulnId": "CVE-2026-44444", "cvssV3BaseScore": 8.6, "kev": false,
					},
					"analysis": map[string]any{
						"state": "RESOLVED", "justification": "PATCHED", "isSuppressed": false,
					},
				},
			})
		case "/rest/v1/distributionsets":
			writeJSON(w, 200, map[string]any{
				"content": []map[string]any{
					{"id": 10, "name": "demo-gw-release", "version": "1.0.0", "type": "os", "description": "Security patch"},
				},
			})
		case "/rest/v1/rollouts":
			writeJSON(w, 200, map[string]any{
				"content": []map[string]any{
					{
						"id": 20, "name": "demo-gw-1.0.0-fleet", "status": "FINISHED",
						"distributionSetId": 10, "totalTargets": 25,
						"totalTargetsPerStatus": map[string]int{"finished": 25, "error": 0},
					},
				},
			})
		default:
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	}))
	defer extSrv.Close()

	srv := newTestServer(t, Config{
		WebhookSecret:      testSecret,
		DTrackURL:          extSrv.URL,
		DTrackAPIKey:       "dt-key",
		HawkbitURL:         extSrv.URL,
		HawkbitUser:        "admin",
		HawkbitPassword:    "pw",
		OscratAPIURL:       oscratSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	defer srv.Close()

	// Unauthorized /v1/sync -> 401
	unauthResp, _ := http.Post(srv.URL+"/v1/sync", "application/json", nil)
	unauthResp.Body.Close()
	if unauthResp.StatusCode != 401 {
		t.Fatalf("expected 401 for unauth /v1/sync, got %d", unauthResp.StatusCode)
	}

	// Authorized /v1/sync -> 200 with DT findings and hawkBit rollout docs synced.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sync", nil)
	req.Header.Set("X-Triage-Token", string(testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected 200 from /v1/sync, got %v %v", resp, err)
	}
	var summary SyncSummary
	_ = json.NewDecoder(resp.Body).Decode(&summary)
	resp.Body.Close()

	if summary.DTrackProjects != 1 || summary.DTrackFindings != 1 || summary.DTrackSynced != 1 || summary.DTrackStatus != "ok" {
		t.Fatalf("unexpected DT sync summary: %+v", summary)
	}
	if summary.HawkbitProducts != 1 || summary.HawkbitDistSets != 1 || summary.HawkbitRollouts != 1 || summary.HawkbitStatus != "ok" {
		t.Fatalf("unexpected hawkBit sync summary: %+v", summary)
	}

	// Backup sync endpoint rejects unknown fields and accepts valid payload.
	badBackup, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sync/backup", strings.NewReader(`{"unknown":true}`))
	badBackup.Header.Set("X-Triage-Token", string(testSecret))
	badResp, _ := http.DefaultClient.Do(badBackup)
	badResp.Body.Close()
	if badResp.StatusCode != 400 {
		t.Fatalf("expected 400 for unknown field in /v1/sync/backup, got %d", badResp.StatusCode)
	}

	goodBody := `{"timestamp":"2026-05-03T02:00:00Z","status":"ok","repository_scheme":"s3","check_verified":true,"databases":["dtrack-db","oscrat-db"]}`
	goodReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sync/backup", strings.NewReader(goodBody))
	goodReq.Header.Set("X-Triage-Token", string(testSecret))
	goodResp, err := http.DefaultClient.Do(goodReq)
	if err != nil || goodResp.StatusCode != 200 {
		t.Fatalf("expected 200 for /v1/sync/backup, got %v %v", goodResp, err)
	}
	goodResp.Body.Close()

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.teamData["crakit_backup_status"] == nil {
		t.Fatalf("expected crakit_backup_status in TeamData")
	}
	foundOTA, foundBackup := false, false
	for _, d := range st.docs {
		title := asString(d["title"])
		if strings.Contains(title, "OTA Rollout and Patch History") && strings.Contains(asString(d["content"]), "demo-gw-1.0.0-fleet") {
			foundOTA = true
		}
		if title == "Backup and Evidence Retention Status" && strings.Contains(asString(d["content"]), "dtrack-db, oscrat-db") {
			foundBackup = true
		}
	}
	if !foundOTA {
		t.Fatalf("expected OTA Rollout and Patch History doc, got %v", st.docs)
	}
	if !foundBackup {
		t.Fatalf("expected Backup and Evidence Retention Status doc, got %v", st.docs)
	}
}

func TestOscratSanitizersAndSyncIntervalConfig(t *testing.T) {
	if got := oscratSanitizeVersion("1.2.3+build.20260501.abcdef"); len(got) > 20 || strings.Contains(got, "+") {
		t.Fatalf("unexpected sanitized version: %q", got)
	}
	if !isOscratCVEFormat("CVE-2026-12345") || !isOscratCVEFormat("GHSA-1234-abcd-5678") {
		t.Fatal("expected CVE and GHSA to match OSCRAT CVE format")
	}
	if isOscratCVEFormat("RUSTSEC-2025-0001") || isOscratCVEFormat("OSV-2026-42") {
		t.Fatal("expected RUSTSEC/OSV not to match OSCRAT CVE format")
	}
	if got := extractPURLVendor("pkg:deb/debian/openssl@3.0.13-1"); got != "debian" {
		t.Fatalf("expected debian vendor, got %q", got)
	}
	if got := mapVEXToOscratStatus("NOT_AFFECTED", false); got != "POST_RELEASE" {
		t.Fatalf("expected POST_RELEASE, got %q", got)
	}
	if got := mapVEXToOscratStatus("EXPLOITABLE", false); got != "REMEDIATION_DEVELOPMENT" {
		t.Fatalf("expected REMEDIATION_DEVELOPMENT, got %q", got)
	}

	dir := t.TempDir()
	sec := filepath.Join(dir, "secret")
	_ = os.WriteFile(sec, []byte("secret\n"), 0o600)
	t.Setenv("TRIAGE_WEBHOOK_SECRET_FILE", sec)
	t.Setenv("OSCRAT_SYNC_INTERVAL", "bad-duration")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("expected invalid OSCRAT_SYNC_INTERVAL to fail loudly")
	}
	t.Setenv("OSCRAT_SYNC_INTERVAL", "0")
	cfg, err := LoadConfigFromEnv()
	if err != nil || cfg.OscratSyncInterval != 0 {
		t.Fatalf("expected 0 sync interval, got %v err=%v", cfg.OscratSyncInterval, err)
	}
}

func TestCycloneDXJSONToXMLAndMetadataExtraction(t *testing.T) {
	cdx15 := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
		"version": 1,
		"metadata": {
			"timestamp": "2026-05-10T12:30:00Z",
			"tools": {
				"components": [
					{"type": "application", "author": "Anchore", "name": "syft", "version": "1.19.0"}
				]
			},
			"component": {
				"type": "firmware",
				"name": "edge-gw",
				"version": "2.0.0",
				"description": "Industrial edge gateway firmware",
				"supplier": {"name": "Acme Embedded GmbH"},
				"licenses": [{"license": {"id": "Apache-2.0"}}, {"expression": "MIT OR BSD-3-Clause"}]
			}
		},
		"components": [
			{
				"type": "library",
				"group": "debian",
				"name": "openssl",
				"version": "3.0.13",
				"purl": "pkg:deb/debian/openssl@3.0.13-1",
				"licenses": [{"license": {"id": "Apache-2.0"}}]
			},
			{
				"type": "library",
				"name": "zlib",
				"version": "1.3.1",
				"purl": "pkg:generic/zlib@1.3.1"
			}
		]
	}`)

	meta := extractSBOMMetadataFromBytes(cdx15)
	if meta.Format != "CycloneDX" || meta.SpecVersion != "1.5" || meta.ComponentCount != 2 {
		t.Fatalf("unexpected SBOM metadata: %+v", meta)
	}
	if meta.ComponentDesc != "Industrial edge gateway firmware" || meta.Supplier != "Acme Embedded GmbH" {
		t.Fatalf("unexpected desc/supplier: %+v", meta)
	}
	if len(meta.Licenses) != 2 || meta.Licenses[0] != "Apache-2.0" {
		t.Fatalf("unexpected licenses: %+v", meta.Licenses)
	}
	if len(meta.Tools) != 1 || meta.Tools[0] != "syft 1.19.0" {
		t.Fatalf("unexpected tools: %+v", meta.Tools)
	}

	xmlBytes, err := cyclonedxJSONToXML(cdx15)
	if err != nil {
		t.Fatalf("cyclonedxJSONToXML failed: %v", err)
	}
	xmlStr := string(xmlBytes)
	for _, want := range []string{
		`xmlns="http://cyclonedx.org/schema/bom/1.5"`,
		`<timestamp>2026-05-10T12:30:00Z</timestamp>`,
		`<name>syft</name>`,
		`<name>edge-gw</name>`,
		`<name>openssl</name>`,
		`<purl>pkg:deb/debian/openssl@3.0.13-1</purl>`,
		`<id>Apache-2.0</id>`,
		`<expression>MIT OR BSD-3-Clause</expression>`,
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("converted CycloneDX XML missing %q:\n%s", want, xmlStr)
		}
	}

	// Round-trip metadata extraction from the generated XML.
	xmlMeta := extractSBOMMetadataFromBytes(xmlBytes)
	if xmlMeta.ComponentCount != 2 || xmlMeta.Supplier != "Acme Embedded GmbH" || xmlMeta.ComponentDesc != "Industrial edge gateway firmware" {
		t.Fatalf("unexpected XML metadata round-trip: %+v", xmlMeta)
	}
}

func TestOscratFullAutoPopulationSbomReportRepoAndMetadata(t *testing.T) {
	st := &mockOscratState{}
	oscratSrv := newMockOscratServer(t, st)
	defer oscratSrv.Close()

	srv := newTestServer(t, Config{
		WebhookSecret:      testSecret,
		IngestToken:        "tok-full",
		OscratAPIURL:       oscratSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	defer srv.Close()

	// Reject invalid product_type, product_category, and support_end_date loudly (400).
	for _, bad := range []struct {
		key, val string
	}{
		{"product_type", "NOT_A_TYPE"},
		{"product_category", "NOT_A_CAT"},
		{"support_end_date", "not-a-date"},
	} {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		_ = mw.WriteField("product", "bad-check")
		_ = mw.WriteField("version", "1.0.0")
		_ = mw.WriteField(bad.key, bad.val)
		f, _ := mw.CreateFormFile("firmware", "fw.bin")
		_, _ = f.Write([]byte("FW"))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(b.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer tok-full")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("expected 400 for invalid %s=%s, got %d", bad.key, bad.val, resp.StatusCode)
		}
	}

	commitSHA := "0123456789abcdef0123456789abcdef01234567"
	cdxJSON := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"metadata": {
			"timestamp": "2026-06-01T08:00:00Z",
			"tools": [{"vendor": "Anchore", "name": "syft", "version": "1.20.0"}],
			"component": {
				"type": "firmware",
				"name": "sensor-hub",
				"version": "3.0.0",
				"description": "Smart sensor hub firmware",
				"supplier": {"name": "SensorCorp"},
				"licenses": [{"license": {"id": "MIT"}}]
			}
		},
		"components": [
			{"type": "library", "name": "mbedtls", "version": "3.6.0", "purl": "pkg:generic/mbedtls@3.6.0"}
		]
	}`)
	xccdfXML := []byte(`<?xml version="1.0" encoding="UTF-8"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b1"></Benchmark>`)

	postRelease := func(gitRef, gitRefType, sha string) map[string]any {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("product", "sensor-hub")
		_ = mw.WriteField("version", "3.0.0")
		_ = mw.WriteField("hawkbit_type", "app")
		_ = mw.WriteField("repository_url", "https://github.com/sensorcorp/sensor-hub.git")
		_ = mw.WriteField("git_ref", gitRef)
		_ = mw.WriteField("git_ref_type", gitRefType)
		_ = mw.WriteField("commit_sha", sha)
		_ = mw.WriteField("ci_workflow", "Release Pipeline")
		_ = mw.WriteField("ci_run_id", "98765")
		_ = mw.WriteField("ci_run_url", "https://github.com/sensorcorp/sensor-hub/actions/runs/98765")
		_ = mw.WriteField("support_end_date", "2031-06-01")
		f1, _ := mw.CreateFormFile("sbom", "sensor-hub.cdx.json")
		_, _ = f1.Write(cdxJSON)
		f2, _ := mw.CreateFormFile("firmware", "sensor-hub-3.0.0.bin")
		_, _ = f2.Write([]byte("FIRMWARE-DATA"))
		f3, _ := mw.CreateFormFile("config_scan", "sensor-hub-xccdf.xml")
		_, _ = f3.Write(xccdfXML)
		_ = mw.Close()

		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/release", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer tok-full")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 201 {
			t.Fatalf("expected 201, got %v %v", resp, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out["results"].(map[string]any)
	}

	res1 := postRelease("v3.0.0", "tag", commitSHA)
	if res1["oscrat"] != "synced" || res1["oscrat_sbom_report"] != "created" || res1["oscrat_repository"] != "created" || res1["oscrat_config_scan"] != "created" {
		t.Fatalf("unexpected first release results: %+v", res1)
	}

	// Second call must be idempotent for SbomReport/ConfigScan and update OscratRepository cleanly.
	commitSHA2 := "fedcba9876543210fedcba9876543210fedcba98"
	res2 := postRelease("release/3.0", "branch", commitSHA2)
	if res2["oscrat_sbom_report"] != "exists" || res2["oscrat_repository"] != "updated" || res2["oscrat_config_scan"] != "exists" {
		t.Fatalf("unexpected second release results: %+v", res2)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.products) != 1 {
		t.Fatalf("expected 1 product, got %d", len(st.products))
	}
	prod := st.products[0]
	// Firmware + hawkbit_type=app must infer CONNECTED_DEVICE (not APPLICATION_SOFTWARE).
	if prod["type"] != "CONNECTED_DEVICE" {
		t.Fatalf("expected inferred type CONNECTED_DEVICE, got %v", prod["type"])
	}
	desc := asString(prod["description"])
	for _, want := range []string{"Smart sensor hub firmware", "https://github.com/sensorcorp/sensor-hub", "SBOM: 1 components", "Licenses: MIT", "Firmware SHA256:"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("product description missing %q: %s", want, desc)
		}
	}

	pid := asString(prod["id"])
	ver := st.versions[pid][0]
	if ver["releaseDate"] != "2026-06-01T08:00:00Z" {
		t.Fatalf("expected releaseDate from SBOM timestamp, got %v", ver["releaseDate"])
	}
	if ver["supportEndDate"] != "2031-06-01T00:00:00Z" {
		t.Fatalf("expected supportEndDate 2031-06-01T00:00:00Z, got %v", ver["supportEndDate"])
	}

	vid := asString(ver["id"])
	if st.sbomImportCalls != 1 || len(st.sbomReports[vid]) != 1 {
		t.Fatalf("expected 1 idempotent SbomReport import, got calls=%d count=%d", st.sbomImportCalls, len(st.sbomReports[vid]))
	}
	if !strings.HasSuffix(asString(st.sbomReports[vid][0]["filename"]), ".cyclonedx.xml") ||
		!strings.Contains(asString(st.sbomReports[vid][0]["content"]), "<name>mbedtls</name>") {
		t.Fatalf("unexpected imported SBOM report: %+v", st.sbomReports[vid][0])
	}
	if st.repoPostCalls != 1 || st.repoPutCalls != 1 {
		t.Fatalf("expected 1 repo POST + 1 repo PUT, got post=%d put=%d", st.repoPostCalls, st.repoPutCalls)
	}
	repo := st.repositories[vid]
	if repo["provider"] != "GITHUB" || repo["user"] != "sensorcorp" || repo["name"] != "sensor-hub" ||
		repo["targetBranch"] != "release/3.0" || repo["targetCommit"] != commitSHA2 || repo["authType"] != "PUBLIC" {
		t.Fatalf("unexpected repository record: %+v", repo)
	}
	if st.configImportCalls != 1 {
		t.Fatalf("expected 1 idempotent config scan import, got %d", st.configImportCalls)
	}
}

func TestOscratRepoParsingAndProductEnrichmentPreservesHumanEdits(t *testing.T) {
	// SSH + HTTPS parsing for GitHub, GitLab, Bitbucket; self-hosted skipped gracefully.
	for _, tc := range []struct {
		raw      string
		wantOK   bool
		provider string
		user     string
		name     string
	}{
		{"https://github.com/acme/demo-gw.git", true, "GITHUB", "acme", "demo-gw"},
		{"git@gitlab.com:acme/firmware.git", true, "GITLAB", "acme", "firmware"},
		{"https://bitbucket.org/acme/device", true, "BITBUCKET", "acme", "device"},
		{"https://git.cra.local/acme/device", false, "", "", ""},
		{"http://github.com/acme/device", false, "", "", ""},
	} {
		got, ok := parseOscratRepository(tc.raw)
		if ok != tc.wantOK || (ok && (got.provider != tc.provider || got.user != tc.user || got.name != tc.name)) {
			t.Fatalf("parseOscratRepository(%q) = (%+v, %v), want ok=%v %s/%s/%s", tc.raw, got, ok, tc.wantOK, tc.provider, tc.user, tc.name)
		}
	}

	// Verify placeholder description is enriched on release, while custom human description is preserved.
	st := &mockOscratState{
		products: []map[string]any{
			{
				"id":              "prod_demogw",
				"name":            "Demo Gateway",
				"acronym":         "DEMOGW",
				"description":     "CRA product demo-gw",
				"type":            "CONNECTED_DEVICE",
				"productCategory": "DEFAULT",
			},
			{
				"id":              "prod_customgw",
				"name":            "Custom Gateway",
				"acronym":         "CUSTGW",
				"description":     "Hand-written legal product description",
				"type":            "IOT_DEVICE",
				"productCategory": "IMPORTANT_CLASS_I",
			},
		},
	}
	oscratSrv := newMockOscratServer(t, st)
	defer oscratSrv.Close()

	client := NewOscratClient(Config{
		OscratAPIURL:       oscratSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	_ = client.Bootstrap()
	st.mu.Lock()
	st.products = append([]map[string]any{}, st.products...)
	st.mu.Unlock()

	client.SyncRelease(ReleaseEvidence{
		Product:       "demo-gw",
		Version:       "1.0.0",
		RepositoryURL: "https://github.com/acme/demo-gw",
	})
	client.SyncRelease(ReleaseEvidence{
		Product:       "custom-gw",
		Version:       "1.0.0",
		RepositoryURL: "https://github.com/acme/custom-gw",
	})

	st.mu.Lock()
	defer st.mu.Unlock()
	if !strings.Contains(asString(st.products[0]["description"]), "https://github.com/acme/demo-gw") {
		t.Fatalf("expected placeholder description to be enriched, got %v", st.products[0]["description"])
	}
	if st.products[1]["description"] != "Hand-written legal product description" || st.products[1]["type"] != "IOT_DEVICE" {
		t.Fatalf("expected human-edited product metadata to be preserved, got %+v", st.products[1])
	}
}

func TestOscratVulnerabilityEnrichmentEPSSReferencesAndRemediation(t *testing.T) {
	st := &mockOscratState{}
	srv := newMockOscratServer(t, st)
	defer srv.Close()

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewHandler(Config{
		WebhookSecret:      testSecret,
		OscratAPIURL:       srv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	}, store))
	defer ts.Close()

	payload, _ := json.Marshal(map[string]any{
		"notification": map[string]any{
			"group":     "GROUP_NEW_VULNERABILITY",
			"timestamp": "2026-06-05T10:00:00Z",
			"subject": map[string]any{
				"project": map[string]any{"name": "edge-gw", "version": "1.2.0"},
				"component": map[string]any{
					"name":      "openssl",
					"publisher": "OpenSSL Project",
					"version":   "3.0.13",
					"purl":      "pkg:deb/debian/openssl@3.0.13-1",
				},
				"vulnerability": map[string]any{
					"vulnId":          "CVE-2026-55555",
					"cvssV3BaseScore": 9.1,
					"epssScore":       0.742,
					"epssPercentile":  0.98,
					"isKev":           true,
					"patchedVersions": ">= 3.0.14",
					"recommendation":  "Upgrade openssl to 3.0.14 or later",
					"references":      "* [Advisory](https://openssl.org/news/secadv/20260605.txt)",
				},
			},
		},
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/dtrack", bytes.NewReader(payload))
	req.Header.Set("X-Triage-Token", string(testSecret))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("expected 201, got %v %v", resp, err)
	}
	resp.Body.Close()

	st.mu.Lock()
	defer st.mu.Unlock()
	vid := asString(st.versions["prod_edgegw"][0]["id"])
	v := st.vulns[vid][0]
	if v["affectedVendor"] != "OpenSSL Project" {
		t.Fatalf("expected affectedVendor=OpenSSL Project, got %v", v["affectedVendor"])
	}
	desc := asString(v["description"])
	for _, want := range []string{"CVSS: 9.1", "EPSS: 0.742 (p98)", "Patched version: 3.0.14", "Upgrade openssl to 3.0.14"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("vuln description missing %q: %s", want, desc)
		}
	}
	refs, _ := v["references"].([]any)
	if len(refs) < 2 {
		t.Fatalf("expected canonical NVD + DT advisory references, got %v", v["references"])
	}
	inc := st.incidents[vid][0]
	if !strings.Contains(asString(inc["assetDetails"]), "pkg:deb/debian/openssl@3.0.13-1") {
		t.Fatalf("expected incident assetDetails to include PURL, got %v", inc["assetDetails"])
	}
}

func TestOscratSyncReleaseTriggersVulnScanReport(t *testing.T) {
	var scanRequests []string
	var scanExists bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/auth/csrf":
			writeJSON(w, 200, map[string]any{"csrfToken": "tok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/callback/credentials":
			http.SetCookie(w, &http.Cookie{Name: "next-auth.session-token", Value: "sess", Path: "/"})
			writeJSON(w, 200, map[string]any{"url": "/"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]any{"id": "p1", "name": "demo-gw"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]any{"id": "v1", "version": "1.0.0"}}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/sbom-reports":
			writeJSON(w, 200, map[string]any{"data": []any{
				map[string]any{"id": "sbom-1", "job": map[string]any{"status": "COMPLETED"}},
			}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/vulnerability-scan-reports":
			if scanExists {
				writeJSON(w, 200, map[string]any{"data": []any{
					map[string]any{"id": "scan-1", "job": map[string]any{"status": "COMPLETED"}},
				}})
				return
			}
			writeJSON(w, 200, map[string]any{"data": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/teams/cra-lab/products/p1/versions/v1/vulnerability-scan-reports/scan-sbom":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			scanRequests = append(scanRequests, asString(body["sbomReportId"]))
			scanExists = true
			writeJSON(w, 201, map[string]any{"data": map[string]any{"id": "scan-1"}})
		default:
			writeJSON(w, 200, map[string]any{"data": []any{}})
		}
	}))
	defer srv.Close()

	sbomPath := filepath.Join(t.TempDir(), "demo.cdx.json")
	if err := os.WriteFile(sbomPath, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	oc := NewOscratClient(Config{
		OscratAPIURL:       srv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})
	rel := ReleaseEvidence{
		Product: "demo-gw",
		Version: "1.0.0",
		SBOMFiles: []uploadedFile{{
			field: "sbom",
			name:  "demo.cdx.json",
			path:  sbomPath,
		}},
	}
	res1 := oc.SyncReleaseDetailed(rel)
	if res1.SbomReportStatus != "exists" || res1.VulnScanStatus != "created" {
		t.Fatalf("first sync: got sbom=%q vuln_scan=%q, want exists/created", res1.SbomReportStatus, res1.VulnScanStatus)
	}
	if len(scanRequests) != 1 || scanRequests[0] != "sbom-1" {
		t.Fatalf("expected 1 scan-sbom request for sbom-1, got %v", scanRequests)
	}
	res2 := oc.SyncReleaseDetailed(rel)
	if res2.VulnScanStatus != "exists" {
		t.Fatalf("second sync should be idempotent (exists), got %q", res2.VulnScanStatus)
	}
	if len(scanRequests) != 1 {
		t.Fatalf("expected no duplicate scan-sbom call, got %v", scanRequests)
	}
}

func TestOscratProductSlugMatchesCustomDisplayNameAndAcronym(t *testing.T) {
	st := &mockOscratState{}
	oscratSrv := newMockOscratServer(t, st)
	defer oscratSrv.Close()

	client := NewOscratClient(Config{
		OscratAPIURL:       oscratSrv.URL,
		OscratTeamSlug:     "cra-lab",
		OscratAuthEmail:    "admin@cra.local",
		OscratAuthPassword: "pw",
	})

	// 1. Release ingest creates product with custom DisplayName and Acronym differing from slug.
	res := client.SyncReleaseDetailed(ReleaseEvidence{
		Product: "cra-linux-demo",
		ProductMeta: ProductMeta{
			DisplayName: "CRA Linux Edge Demo",
			Acronym:     "CRALINUX",
			Description: "Minimal Debian 12 edge appliance",
			Type:        "CONNECTED_DEVICE",
			Category:    "DEFAULT",
		},
		Version: "0.1.1",
	})
	if res.Status != "synced" {
		t.Fatalf("expected release sync ok, got %+v", res)
	}

	// 2. Subsequent DT finding/webhook referencing only the slug must reuse the same product, not duplicate it.
	fwd := client.Forward(&StoredEvent{
		EventID:    "ev-slug-match-1",
		CVE:        "CVE-2026-42424",
		PURL:       "pkg:deb/debian/openssl@3.0.15-1",
		Product:    "cra-linux-demo",
		Version:    "0.1.1",
		DetectedAt: "2026-12-30T11:00:00Z",
	})
	if fwd != "oscrat_created" {
		t.Fatalf("expected vulnerability forwarded to existing product, got %q", fwd)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.products) != 1 {
		t.Fatalf("expected exactly 1 OSCRAT product (no duplicate), got %d: %+v", len(st.products), st.products)
	}
	if asString(st.products[0]["name"]) != "CRA Linux Edge Demo" {
		t.Fatalf("expected preserved display name, got %v", st.products[0]["name"])
	}
	if !strings.Contains(asString(st.products[0]["description"]), "(slug: cra-linux-demo)") {
		t.Fatalf("expected description to carry slug tag, got %v", st.products[0]["description"])
	}
}
