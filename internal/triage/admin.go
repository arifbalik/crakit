package triage

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed admin_ui/*
var adminUIFS embed.FS

const (
	adminCookieName     = "crakit_admin_session"
	adminSessionTTL     = 12 * time.Hour
	adminMaxAuditEvents = 200
	adminCSRFHeader     = "X-Requested-With"
	adminCSRFValue      = "crakit-admin"
	adminCSP            = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

type SigningAuditEntry struct {
	Timestamp     string   `json:"timestamp"`
	Action        string   `json:"action"`
	Actor         string   `json:"actor,omitempty"`
	Key           string   `json:"key,omitempty"`
	KeyVersion    int      `json:"key_version,omitempty"`
	KeyType       string   `json:"key_type,omitempty"`
	HashAlgorithm string   `json:"hash_algorithm,omitempty"`
	ItemCount     int      `json:"item_count,omitempty"`
	Items         []string `json:"items,omitempty"`
	Status        string   `json:"status"`
	Detail        string   `json:"detail,omitempty"`
}

func (s *Store) auditFilePath() string {
	return filepath.Join(s.stateDir, "signing-audit.json")
}

func (s *Store) loadAuditLocked() []SigningAuditEntry {
	if s.auditLoaded {
		return s.signingAudit
	}
	s.auditLoaded = true
	raw, err := os.ReadFile(s.auditFilePath())
	if err != nil || len(raw) == 0 {
		return nil
	}
	var list []SigningAuditEntry
	if json.Unmarshal(raw, &list) == nil {
		s.signingAudit = list
	}
	return s.signingAudit
}

func (s *Store) RecordSigningAudit(entry SigningAuditEntry) {
	if s == nil {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.loadAuditLocked()
	list = append([]SigningAuditEntry{entry}, list...)
	if len(list) > adminMaxAuditEvents {
		list = list[:adminMaxAuditEvents]
	}
	s.signingAudit = list
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	tmp := s.auditFilePath() + ".tmp"
	if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, s.auditFilePath())
	}
}

func (s *Store) ListSigningAudit(limit int) []SigningAuditEntry {
	if s == nil {
		return []SigningAuditEntry{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.loadAuditLocked()
	if limit <= 0 || limit > len(list) {
		limit = len(list)
	}
	out := make([]SigningAuditEntry, limit)
	copy(out, list[:limit])
	return out
}

func (s *Store) KnownSigningKeys() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.loadAuditLocked()
	seen := map[string]bool{}
	var out []string
	for _, e := range list {
		if e.Key != "" && !seen[e.Key] {
			seen[e.Key] = true
			out = append(out, e.Key)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) Stats() (totalEvents int, pendingRetries int, kevCount int) {
	if s == nil {
		return 0, 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		totalEvents++
		if ev.ForwardStatus == "pending_retry" {
			pendingRetries++
		}
		if ev.KEV || ev.ActivelyExploited {
			kevCount++
		}
	}
	return totalEvents, pendingRetries, kevCount
}

type adminSessionPayload struct {
	User string `json:"u"`
	Exp  int64  `json:"exp"`
	Salt string `json:"n"`
}

type adminPrincipal struct {
	User     string
	Groups   []string
	AuthMode string
}

type loginRateLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
}

func (l *loginRateLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		l.failures = map[string][]time.Time{}
	}
	cutoff := now.Add(-5 * time.Minute)
	kept := l.failures[ip][:0]
	for _, t := range l.failures[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.failures[ip] = kept
	return len(kept) < 10
}

func (l *loginRateLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures == nil {
		l.failures = map[string][]time.Time{}
	}
	l.failures[ip] = append(l.failures[ip], now)
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
}

func deriveAdminSessionKey(cfg Config) []byte {
	h := sha256.New()
	h.Write([]byte("crakit-admin-session-v1:"))
	h.Write([]byte(cfg.AdminPassword))
	h.Write([]byte(":"))
	h.Write(cfg.WebhookSecret)
	return h.Sum(nil)
}

func issueAdminSessionToken(key []byte, user string, now time.Time) (string, error) {
	saltBytes := make([]byte, 8)
	_, _ = rand.Read(saltBytes)
	payload, err := json.Marshal(adminSessionPayload{
		User: user,
		Exp:  now.Add(adminSessionTTL).Unix(),
		Salt: hex.EncodeToString(saltBytes),
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

func verifyAdminSessionToken(key []byte, raw string, now time.Time) (string, bool) {
	enc, sig, ok := strings.Cut(raw, ".")
	if !ok || enc == "" || sig == "" {
		return "", false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(enc))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	var p adminSessionPayload
	if err := json.Unmarshal(decoded, &p); err != nil {
		return "", false
	}
	if p.User == "" || p.Exp <= now.Unix() {
		return "", false
	}
	return p.User, true
}

func splitGroupsHeader(raw string) []string {
	var out []string
	for _, g := range strings.Split(raw, ",") {
		if g = strings.TrimSpace(g); g != "" {
			out = append(out, g)
		}
	}
	return out
}

func hasAdminGroup(groups []string) bool {
	for _, g := range groups {
		if strings.EqualFold(g, "admins") {
			return true
		}
	}
	return false
}

func authenticateAdmin(cfg Config, sessionKey []byte, r *http.Request, now time.Time) (adminPrincipal, bool) {
	if cfg.AdminTrustForwardAuth {
		if user := strings.TrimSpace(r.Header.Get("Remote-User")); user != "" {
			groups := splitGroupsHeader(r.Header.Get("Remote-Groups"))
			if len(groups) > 0 && !hasAdminGroup(groups) {
				return adminPrincipal{}, false
			}
			return adminPrincipal{User: user, Groups: groups, AuthMode: "authelia"}, true
		}
	}
	if cfg.AdminPassword != "" {
		if c, err := r.Cookie(adminCookieName); err == nil && c.Value != "" {
			if user, ok := verifyAdminSessionToken(sessionKey, c.Value, now); ok {
				return adminPrincipal{User: user, Groups: []string{"admins"}, AuthMode: "session"}, true
			}
		}
	}
	return adminPrincipal{}, false
}

func checkAdminCSRF(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return nil
	}
	if r.Header.Get(adminCSRFHeader) != adminCSRFValue {
		return errors.New("missing or invalid CSRF header")
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New("cross-site request blocked")
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return errors.New("origin mismatch")
		}
	}
	return nil
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
			return strings.TrimSpace(first)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeAdminJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type openBaoSealStatusResp struct {
	Type         string `json:"type"`
	Initialized  bool   `json:"initialized"`
	Sealed       bool   `json:"sealed"`
	Threshold    int    `json:"t"`
	Shares       int    `json:"n"`
	Progress     int    `json:"progress"`
	Version      string `json:"version"`
	StorageType  string `json:"storage_type"`
	RecoverySeal bool   `json:"recovery_seal"`
	ClusterName  string `json:"cluster_name,omitempty"`
}

type openBaoKeyVersionDetail struct {
	Version       int    `json:"version"`
	CreationTime  string `json:"creation_time,omitempty"`
	KeyHashSHA256 string `json:"key_hash_sha256"`
	Status        string `json:"status"`
}

type openBaoKeyDetail struct {
	Key                  string                    `json:"key"`
	KeyType              string                    `json:"key_type"`
	LatestVersion        int                       `json:"latest_version"`
	MinDecryptionVersion int                       `json:"min_decryption_version"`
	MinEncryptionVersion int                       `json:"min_encryption_version"`
	Exportable           bool                      `json:"exportable"`
	SupportsSigning      bool                      `json:"supports_signing"`
	AutoRotatePeriodSec  int64                     `json:"auto_rotate_period_seconds"`
	KeyHashSHA256        string                    `json:"key_hash_sha256"`
	PublicKeyPEM         string                    `json:"public_key_pem"`
	Versions             []openBaoKeyVersionDetail `json:"versions"`
}

func openBaoSealStatus(cfg Config) (openBaoSealStatusResp, error) {
	if cfg.OpenBaoURL == "" {
		return openBaoSealStatusResp{}, errors.New("OPENBAO_URL not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/sys/seal-status", nil)
	if err != nil {
		return openBaoSealStatusResp{}, err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoSealStatusResp{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return openBaoSealStatusResp{}, fmt.Errorf("openbao seal-status HTTP %d", resp.StatusCode)
	}
	var st openBaoSealStatusResp
	if err := json.Unmarshal(raw, &st); err != nil {
		return openBaoSealStatusResp{}, fmt.Errorf("parse openbao seal-status: %w", err)
	}
	return st, nil
}

func openBaoSubmitUnseal(cfg Config, key string, reset bool) (openBaoSealStatusResp, int, error) {
	if cfg.OpenBaoURL == "" {
		return openBaoSealStatusResp{}, http.StatusServiceUnavailable, errors.New("OPENBAO_URL not configured")
	}
	body := map[string]any{}
	if reset {
		body["reset"] = true
	} else {
		body["key"] = key
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return openBaoSealStatusResp{}, http.StatusInternalServerError, err
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodPost, base+"/v1/sys/unseal", bytes.NewReader(payload))
	if err != nil {
		return openBaoSealStatusResp{}, http.StatusInternalServerError, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoSealStatusResp{}, http.StatusBadGateway, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &errBody)
		msg := strings.Join(errBody.Errors, "; ")
		if msg == "" {
			msg = fmt.Sprintf("openbao unseal HTTP %d", resp.StatusCode)
		}
		// Never echo the submitted share back in any error.
		if key != "" {
			msg = strings.ReplaceAll(msg, key, "[REDACTED]")
		}
		return openBaoSealStatusResp{}, resp.StatusCode, errors.New(msg)
	}
	var st openBaoSealStatusResp
	if err := json.Unmarshal(raw, &st); err != nil {
		return openBaoSealStatusResp{}, http.StatusBadGateway, fmt.Errorf("parse openbao unseal response: %w", err)
	}
	return st, http.StatusOK, nil
}

func openBaoListTransitKeys(cfg Config) (names []string, listPermitted bool, err error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return nil, false, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/transit/keys?list=true", nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusForbidden {
		return nil, false, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return []string{}, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("openbao list keys HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false, fmt.Errorf("parse transit key list: %w", err)
	}
	sort.Strings(out.Data.Keys)
	return out.Data.Keys, true, nil
}

func openBaoReadKeyDetail(cfg Config, keyName string) (openBaoKeyDetail, error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return openBaoKeyDetail{}, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/transit/keys/"+url.PathEscape(keyName), nil)
	if err != nil {
		return openBaoKeyDetail{}, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoKeyDetail{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return openBaoKeyDetail{}, fmt.Errorf("%w: %s", errKeyVersionNotFound, keyName)
	}
	if resp.StatusCode != http.StatusOK {
		return openBaoKeyDetail{}, fmt.Errorf("openbao transit key read HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			Name                 string          `json:"name"`
			Type                 string          `json:"type"`
			LatestVersion        int             `json:"latest_version"`
			MinDecryptionVersion int             `json:"min_decryption_version"`
			MinEncryptionVersion int             `json:"min_encryption_version"`
			Exportable           bool            `json:"exportable"`
			SupportsSigning      bool            `json:"supports_signing"`
			AutoRotatePeriod     json.RawMessage `json:"auto_rotate_period"`
			Keys                 map[string]struct {
				CreationTime string `json:"creation_time"`
				PublicKey    string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return openBaoKeyDetail{}, fmt.Errorf("parse openbao key metadata: %w", err)
	}
	var autoSec int64
	if len(out.Data.AutoRotatePeriod) > 0 {
		_ = json.Unmarshal(out.Data.AutoRotatePeriod, &autoSec)
	}

	versions := make([]openBaoKeyVersionDetail, 0, len(out.Data.Keys))
	latestPEM := ""
	latestHash := ""
	for verStr, entry := range out.Data.Keys {
		v, perr := strconv.Atoi(verStr)
		if perr != nil {
			continue
		}
		pubTrim := strings.TrimSpace(entry.PublicKey)
		keyHash := ""
		pubNorm := pubTrim
		if block := decodePEMBlock([]byte(pubTrim)); len(block) > 0 {
			sum := sha256.Sum256(block)
			keyHash = hex.EncodeToString(sum[:])
			pubNorm = pubTrim + "\n"
		} else if rawPub, derr := base64.StdEncoding.DecodeString(pubTrim); derr == nil && len(rawPub) > 0 {
			sum := sha256.Sum256(rawPub)
			keyHash = hex.EncodeToString(sum[:])
		}
		status := "active"
		if v == out.Data.LatestVersion {
			status = "latest"
			latestPEM = pubNorm
			latestHash = keyHash
		} else if out.Data.MinDecryptionVersion > 0 && v < out.Data.MinDecryptionVersion {
			status = "retired"
		}
		versions = append(versions, openBaoKeyVersionDetail{
			Version:       v,
			CreationTime:  entry.CreationTime,
			KeyHashSHA256: keyHash,
			Status:        status,
		})
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].Version < versions[j].Version })

	name := out.Data.Name
	if name == "" {
		name = keyName
	}
	return openBaoKeyDetail{
		Key:                  name,
		KeyType:              out.Data.Type,
		LatestVersion:        out.Data.LatestVersion,
		MinDecryptionVersion: out.Data.MinDecryptionVersion,
		MinEncryptionVersion: out.Data.MinEncryptionVersion,
		Exportable:           out.Data.Exportable,
		SupportsSigning:      out.Data.SupportsSigning,
		AutoRotatePeriodSec:  autoSec,
		KeyHashSHA256:        latestHash,
		PublicKeyPEM:         latestPEM,
		Versions:             versions,
	}, nil
}

func newBackupAgentHTTPClient(cfg Config) (*http.Client, string, error) {
	if cfg.BackupAgentURL != "" {
		return &http.Client{Timeout: 30 * time.Second}, strings.TrimRight(cfg.BackupAgentURL, "/"), nil
	}
	if cfg.BackupAgentSocket == "" {
		return nil, "", errors.New("backup agent socket is not configured")
	}
	if _, err := os.Stat(cfg.BackupAgentSocket); err != nil {
		return nil, "", fmt.Errorf("backup agent socket unavailable (%s)", cfg.BackupAgentSocket)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", cfg.BackupAgentSocket)
		},
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, "http://backup-agent", nil
}

func proxyBackupAgent(w http.ResponseWriter, r *http.Request, cfg Config, method, path string, softDisconnect bool) {
	client, base, err := newBackupAgentHTTPClient(cfg)
	if err != nil {
		if softDisconnect {
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"connected": false,
				"error":     err.Error(),
			})
			return
		}
		writeAdminJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error":  "backup_agent_unavailable",
			"detail": err.Error(),
		})
		return
	}
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut {
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if rerr != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(r.Context(), method, base+path, body)
	if err != nil {
		writeAdminJSON(w, http.StatusInternalServerError, map[string]string{"error": "proxy_request_error"})
		return
	}
	if cfg.BackupAgentToken != "" {
		req.Header.Set("X-Backup-Agent-Token", cfg.BackupAgentToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		if softDisconnect {
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"connected": false,
				"error":     "backup agent unreachable: " + err.Error(),
			})
			return
		}
		writeAdminJSON(w, http.StatusBadGateway, map[string]string{
			"error":  "backup_agent_unreachable",
			"detail": err.Error(),
		})
		return
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBytes)
}

func registerAdminRoutes(mux *http.ServeMux, cfg Config, store *Store, oscrat *OscratClient) {
	sessionKey := deriveAdminSessionKey(cfg)
	limiter := &loginRateLimiter{}

	uiSub, err := fs.Sub(adminUIFS, "admin_ui")
	if err != nil {
		panic("embed admin_ui: " + err.Error())
	}
	fileServer := http.FileServer(http.FS(uiSub))

	serveAsset := func(w http.ResponseWriter, r *http.Request, assetPath string) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Security-Policy", adminCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if assetPath == "/" || assetPath == "/index.html" {
			w.Header().Set("Cache-Control", "no-store")
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = assetPath
		fileServer.ServeHTTP(w, r2)
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		serveAsset(w, r, "/")
	})

	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		sub := strings.TrimPrefix(r.URL.Path, "/admin")
		if sub == "" || sub == "/" {
			serveAsset(w, r, "/")
			return
		}
		if sub == "/app.css" || sub == "/app.js" || sub == "/index.html" {
			serveAsset(w, r, sub)
			return
		}
		http.NotFound(w, r)
	})

	requireAdmin := func(next func(w http.ResponseWriter, r *http.Request, p adminPrincipal)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if cfg.AdminPassword == "" && !cfg.AdminTrustForwardAuth {
				writeAdminJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "admin_not_configured"})
				return
			}
			if err := checkAdminCSRF(r); err != nil {
				writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_rejected", "detail": err.Error()})
				return
			}
			p, ok := authenticateAdmin(cfg, sessionKey, r, time.Now().UTC())
			if !ok {
				writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			next(w, r, p)
		}
	}

	domain := cfg.Domain
	if domain == "" {
		domain = "cra.local"
	}

	mux.HandleFunc("/admin/api/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		p, ok := authenticateAdmin(cfg, sessionKey, r, time.Now().UTC())
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"authenticated":       ok,
			"auth_mode":           p.AuthMode,
			"user":                p.User,
			"groups":              p.Groups,
			"sso_enabled":         cfg.AdminTrustForwardAuth,
			"local_login_enabled": cfg.AdminPassword != "",
			"domain":              domain,
		})
	})

	mux.HandleFunc("/admin/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if err := checkAdminCSRF(r); err != nil {
			writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_rejected", "detail": err.Error()})
			return
		}
		if cfg.AdminPassword == "" {
			writeAdminJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "local_login_disabled"})
			return
		}
		now := time.Now().UTC()
		ip := clientIP(r)
		if !limiter.allow(ip, now) {
			writeAdminJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_attempts"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		userOK := hmac.Equal([]byte(strings.TrimSpace(req.Username)), []byte("admin"))
		passOK := hmac.Equal([]byte(req.Password), []byte(cfg.AdminPassword))
		if !userOK || !passOK {
			limiter.recordFailure(ip, now)
			writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
			return
		}
		limiter.reset(ip)
		tok, err := issueAdminSessionToken(sessionKey, "admin", now)
		if err != nil {
			writeAdminJSON(w, http.StatusInternalServerError, map[string]string{"error": "session_error"})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     adminCookieName,
			Value:    tok,
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(adminSessionTTL.Seconds()),
		})
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"auth_mode":     "session",
			"user":          "admin",
		})
	})

	mux.HandleFunc("/admin/api/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if err := checkAdminCSRF(r); err != nil {
			writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_rejected", "detail": err.Error()})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     adminCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		writeAdminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/admin/api/overview", requireAdmin(func(w http.ResponseWriter, r *http.Request, p adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		totalEvents, pendingRetries, kevCount := store.Stats()
		deadlines := []map[string]any{}
		if store != nil {
			deadlines = store.ListDeadlines()
		}
		services := []map[string]string{
			{"name": "OSCRAT", "subtitle": "CRA Compliance & Annex VII", "url": "https://oscrat." + domain},
			{"name": "Dependency-Track", "subtitle": "SBOM, CVEs, KEV & VEX", "url": "https://sbom." + domain},
			{"name": "Grafana", "subtitle": "Observability & Dashboards", "url": "https://grafana." + domain},
			{"name": "hawkBit OTA", "subtitle": "Fleet Rollouts", "url": "https://ota-ui." + domain},
			{"name": "Authelia SSO", "subtitle": "Identity & MFA Portal", "url": "https://auth." + domain},
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"domain":    domain,
			"user":      p.User,
			"auth_mode": p.AuthMode,
			"sso": map[string]any{
				"enabled":    cfg.AdminTrustForwardAuth,
				"portal_url": "https://auth." + domain,
			},
			"oscrat": map[string]any{
				"configured":    oscrat != nil && oscrat.appConfigured(),
				"url":           "https://oscrat." + domain,
				"team_slug":     cfg.OscratTeamSlug,
				"auth_email":    cfg.OscratAuthEmail,
				"sync_interval": cfg.OscratSyncInterval.String(),
			},
			"triage": map[string]any{
				"total_events":    totalEvents,
				"pending_retries": pendingRetries,
				"kev_events":      kevCount,
				"deadlines":       deadlines,
			},
			"services": services,
		})
	}))

	mux.HandleFunc("/admin/api/signing/status", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if cfg.OpenBaoURL == "" {
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"configured": false,
				"reachable":  false,
			})
			return
		}
		st, err := openBaoSealStatus(cfg)
		if err != nil {
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"configured":            true,
				"signer_token_present":  cfg.OpenBaoToken != "",
				"reachable":             false,
				"error":                 err.Error(),
			})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"configured":           true,
			"signer_token_present": cfg.OpenBaoToken != "",
			"reachable":            true,
			"seal":                 st,
		})
	}))

	mux.HandleFunc("/admin/api/signing/unseal", requireAdmin(func(w http.ResponseWriter, r *http.Request, p adminPrincipal) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		if err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
			return
		}
		var req struct {
			Key   string `json:"key"`
			Reset bool   `json:"reset"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		key := strings.TrimSpace(req.Key)
		if !req.Reset && key == "" {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "unseal key is required unless reset is true"})
			return
		}
		if req.Reset && key != "" {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "specify either key or reset, not both"})
			return
		}
		st, code, uerr := openBaoSubmitUnseal(cfg, key, req.Reset)
		action := "unseal"
		if req.Reset {
			action = "unseal_reset"
		}
		if uerr != nil {
			store.RecordSigningAudit(SigningAuditEntry{
				Action: action,
				Actor:  p.User,
				Status: "failed",
				Detail: uerr.Error(),
			})
			if code < 400 || code >= 600 {
				code = http.StatusBadGateway
			}
			writeAdminJSON(w, code, map[string]string{"error": "unseal_failed", "detail": uerr.Error()})
			return
		}
		status := "progress"
		detail := fmt.Sprintf("progress %d/%d (shares %d)", st.Progress, st.Threshold, st.Shares)
		if req.Reset {
			status = "reset"
			detail = "unseal progress reset"
		} else if !st.Sealed {
			status = "unsealed"
			detail = "OpenBao unsealed"
		}
		store.RecordSigningAudit(SigningAuditEntry{
			Action: action,
			Actor:  p.User,
			Status: status,
			Detail: detail,
		})
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"status": status,
			"seal":   st,
		})
	}))

	mux.HandleFunc("/admin/api/signing/keys", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"configured":     false,
				"list_permitted": false,
				"keys":           []openBaoKeyDetail{},
			})
			return
		}
		lookupKey := strings.TrimSpace(r.URL.Query().Get("key"))
		if lookupKey != "" {
			if lookupKey == "." || lookupKey == ".." || strings.Contains(lookupKey, "/") || !productRe.MatchString(lookupKey) {
				writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid key name"})
				return
			}
			detail, err := openBaoReadKeyDetail(cfg, lookupKey)
			if err != nil {
				if errors.Is(err, errKeyVersionNotFound) {
					writeAdminJSON(w, http.StatusNotFound, map[string]string{"error": "key_not_found", "detail": err.Error()})
					return
				}
				writeAdminJSON(w, http.StatusBadGateway, map[string]string{"error": "key_read_failed", "detail": err.Error()})
				return
			}
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"configured":     true,
				"list_permitted": true,
				"keys":           []openBaoKeyDetail{detail},
			})
			return
		}

		listed, listPermitted, err := openBaoListTransitKeys(cfg)
		if err != nil {
			writeAdminJSON(w, http.StatusBadGateway, map[string]string{"error": "key_list_failed", "detail": err.Error()})
			return
		}
		seen := map[string]bool{}
		var candidates []string
		addCandidate := func(name string) {
			if name != "" && !seen[name] && productRe.MatchString(name) {
				seen[name] = true
				candidates = append(candidates, name)
			}
		}
		for _, n := range listed {
			addCandidate(n)
		}
		for k := range cfg.SignTokens {
			addCandidate(k)
		}
		for _, k := range store.KnownSigningKeys() {
			addCandidate(k)
		}
		sort.Strings(candidates)

		details := make([]openBaoKeyDetail, 0, len(candidates))
		for _, name := range candidates {
			if d, derr := openBaoReadKeyDetail(cfg, name); derr == nil {
				details = append(details, d)
			}
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"configured":     true,
			"list_permitted": listPermitted,
			"keys":           details,
		})
	}))

	mux.HandleFunc("/admin/api/signing/audit", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		limit := 50
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= adminMaxAuditEvents {
				limit = parsed
			}
		}
		entries := store.ListSigningAudit(limit)
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"count":   len(entries),
			"entries": entries,
		})
	}))

	mux.HandleFunc("/admin/api/backup/status", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodGet, "/v1/status", true)
	}))

	mux.HandleFunc("/admin/api/backup/config", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodPut {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodPut, "/v1/config", false)
	}))

	mux.HandleFunc("/admin/api/backup/run", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodPost, "/v1/run", false)
	}))

	mux.HandleFunc("/admin/api/backup/check", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodPost, "/v1/check", false)
	}))

	mux.HandleFunc("/admin/api/backup/snapshots", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodGet, "/v1/snapshots", false)
	}))

	mux.HandleFunc("/admin/api/backup/logs", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodGet {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		proxyBackupAgent(w, r, cfg, http.MethodGet, "/v1/logs", false)
	}))

	mux.HandleFunc("/admin/api/oscrat/bootstrap", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if oscrat == nil || !oscrat.appConfigured() {
			writeAdminJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "oscrat_not_configured"})
			return
		}
		if err := oscrat.Bootstrap(); err != nil {
			writeAdminJSON(w, http.StatusBadGateway, map[string]string{"error": "oscrat_bootstrap_failed", "detail": err.Error()})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"status":     "bootstrapped",
			"team_slug":  cfg.OscratTeamSlug,
			"auth_email": cfg.OscratAuthEmail,
		})
	}))

	mux.HandleFunc("/admin/api/oscrat/sync", requireAdmin(func(w http.ResponseWriter, r *http.Request, _ adminPrincipal) {
		if r.Method != http.MethodPost {
			writeAdminJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if oscrat == nil || !oscrat.appConfigured() {
			writeAdminJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "oscrat_not_configured"})
			return
		}
		summary := RunFullSync(cfg, oscrat)
		writeAdminJSON(w, http.StatusOK, summary)
	}))
}
