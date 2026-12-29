package cli

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

var (
	transitMountRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
	autoRotateRe   = regexp.MustCompile(`^[0-9]+[smhd]?$`)
)

// openBaoDiscoverAddr can be overridden in tests to avoid invoking Docker.
var openBaoDiscoverAddr = discoverOpenBaoContainerAddr

// signStdin can be overridden in tests for `--token-file -`.
var signStdin io.Reader = os.Stdin

type openBaoSealStatus struct {
	Type         string `json:"type"`
	Initialized  bool   `json:"initialized"`
	Sealed       bool   `json:"sealed"`
	Threshold    int    `json:"t"`
	Shares       int    `json:"n"`
	Progress     int    `json:"progress"`
	Version      string `json:"version"`
	StorageType  string `json:"storage_type"`
	RecoverySeal bool   `json:"recovery_seal"`
}

type transitKeyVersion struct {
	Version       int    `json:"version"`
	CreationTime  string `json:"creation_time,omitempty"`
	KeyHashSHA256 string `json:"key_hash_sha256"`
	PublicKey     string `json:"public_key"`
	Status        string `json:"status"`
}

type transitKeyMetadata struct {
	Name                 string              `json:"key"`
	Type                 string              `json:"key_type"`
	LatestVersion        int                 `json:"latest_version"`
	MinDecryptionVersion int                 `json:"min_decryption_version"`
	MinEncryptionVersion int                 `json:"min_encryption_version"`
	MinAvailableVersion  int                 `json:"min_available_version"`
	Exportable           bool                `json:"exportable"`
	DeletionAllowed      bool                `json:"deletion_allowed"`
	SupportsSigning      bool                `json:"supports_signing"`
	AutoRotatePeriodSec  int64               `json:"auto_rotate_period_seconds"`
	KeyHashSHA256        string              `json:"key_hash_sha256,omitempty"`
	Versions             []transitKeyVersion `json:"versions,omitempty"`
}

type openBaoClient struct {
	baseURL    string
	token      string
	mount      string
	httpClient *http.Client
}

type openBaoAPIError struct {
	StatusCode int
	Messages   []string
}

func (e *openBaoAPIError) Error() string {
	detail := strings.Join(e.Messages, "; ")
	switch e.StatusCode {
	case http.StatusServiceUnavailable:
		if detail != "" {
			return fmt.Sprintf("openbao unavailable or sealed (HTTP 503): %s", detail)
		}
		return "openbao unavailable or sealed (HTTP 503); run 'bao operator unseal'"
	case http.StatusForbidden:
		if detail != "" {
			return fmt.Sprintf("openbao permission denied (HTTP 403): %s", detail)
		}
		return "openbao permission denied (HTTP 403); check token policy"
	default:
		if detail != "" {
			return fmt.Sprintf("openbao HTTP %d: %s", e.StatusCode, detail)
		}
		return fmt.Sprintf("openbao HTTP %d", e.StatusCode)
	}
}

func validateTransitMount(raw string) (string, error) {
	m := strings.Trim(strings.TrimSpace(raw), "/")
	if m == "" {
		return "transit", nil
	}
	if strings.Contains(m, "..") || strings.Contains(m, "//") || !transitMountRe.MatchString(m) {
		return "", fmt.Errorf("invalid transit mount %q", raw)
	}
	return m, nil
}

func validateTransitKeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || name == "." || name == ".." || !slugRe.MatchString(name) {
		return "", fmt.Errorf("invalid transit key name %q", raw)
	}
	return name, nil
}

func validateAutoRotatePeriod(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("auto-rotate-period must not be empty")
	}
	if strings.EqualFold(s, "off") || s == "0" {
		return "0", nil
	}
	if !autoRotateRe.MatchString(s) {
		return "", fmt.Errorf("invalid auto-rotate-period %q (use 0, off, or a duration such as 90d, 720h, 3600s)", raw)
	}
	return s, nil
}

func formatAutoRotatePeriod(sec int64) string {
	if sec <= 0 {
		return "off"
	}
	if sec%86400 == 0 {
		return fmt.Sprintf("%dd", sec/86400)
	}
	if sec%3600 == 0 {
		return fmt.Sprintf("%dh", sec/3600)
	}
	if sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func discoverOpenBaoContainerAddr(root string) (string, error) {
	psCmd := exec.Command("docker", "compose", "--profile", "signing", "ps", "-q", "openbao")
	psCmd.Dir = root
	idOut, err := psCmd.Output()
	containerID := strings.TrimSpace(string(idOut))
	if err != nil || containerID == "" {
		return "", errors.New("openbao container is not running (start with 'docker compose --profile signing up -d openbao' or pass --addr / BAO_ADDR)")
	}
	inspCmd := exec.Command("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", containerID)
	ipOut, err := inspCmd.Output()
	if err != nil {
		return "", fmt.Errorf("inspect openbao container IP: %w (or pass --addr / BAO_ADDR)", err)
	}
	for _, field := range strings.Fields(string(ipOut)) {
		if ip := net.ParseIP(field); ip != nil {
			return "http://" + net.JoinHostPort(ip.String(), "8200"), nil
		}
	}
	return "", errors.New("openbao container has no bridge IP (pass --addr or BAO_ADDR)")
}

func resolveOpenBaoAddr(root, addrFlag string) (string, error) {
	addr := strings.TrimSpace(addrFlag)
	if addr == "" {
		addr = strings.TrimSpace(os.Getenv("BAO_ADDR"))
	}
	if addr == "" {
		return openBaoDiscoverAddr(root)
	}
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid OpenBao address %q (must start with http:// or https://)", addr)
	}
	return strings.TrimRight(addr, "/"), nil
}

func readOpenBaoToken(tokenFile, fallbackPath string, required bool) (string, error) {
	tf := strings.TrimSpace(tokenFile)
	if tf != "" {
		var (
			raw []byte
			err error
		)
		if tf == "-" {
			raw, err = io.ReadAll(io.LimitReader(signStdin, 64<<10))
		} else {
			raw, err = os.ReadFile(tf)
		}
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", errors.New("token file is empty")
		}
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("BAO_TOKEN")); tok != "" {
		return tok, nil
	}
	if fallbackPath != "" {
		if raw, err := os.ReadFile(fallbackPath); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok, nil
			}
		}
	}
	if required {
		return "", errors.New("OpenBao token required: set BAO_TOKEN or pass --token-file <path> (use '-' for stdin)")
	}
	return "", nil
}

func newOpenBaoClient(root, addrFlag, tokenFile, mountFlag, fallbackToken string, requireToken bool) (*openBaoClient, error) {
	mount, err := validateTransitMount(mountFlag)
	if err != nil {
		return nil, err
	}
	baseURL, err := resolveOpenBaoAddr(root, addrFlag)
	if err != nil {
		return nil, err
	}
	token, err := readOpenBaoToken(tokenFile, fallbackToken, requireToken)
	if err != nil {
		return nil, err
	}
	client := httpClientWithCA(root)
	client.Timeout = 30 * time.Second
	return &openBaoClient{
		baseURL:    baseURL,
		token:      token,
		mount:      mount,
		httpClient: client,
	}, nil
}

func (c *openBaoClient) doJSON(method, apiPath string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.baseURL+apiPath, r)
	if err != nil {
		return 0, nil, err
	}
	if c.token != "" {
		req.Header.Set("X-Vault-Token", c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("openbao request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read openbao response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &errBody)
		return resp.StatusCode, raw, &openBaoAPIError{
			StatusCode: resp.StatusCode,
			Messages:   errBody.Errors,
		}
	}
	return resp.StatusCode, raw, nil
}

func (c *openBaoClient) sealStatus() (openBaoSealStatus, error) {
	_, raw, err := c.doJSON(http.MethodGet, "/v1/sys/seal-status", nil)
	if err != nil {
		return openBaoSealStatus{}, err
	}
	var st openBaoSealStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return openBaoSealStatus{}, fmt.Errorf("parse openbao seal-status: %w", err)
	}
	return st, nil
}

func (c *openBaoClient) listKeys() ([]string, error) {
	status, raw, err := c.doJSON(http.MethodGet, "/v1/"+c.mount+"/keys?list=true", nil)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse transit key list: %w", err)
	}
	sort.Strings(out.Data.Keys)
	return out.Data.Keys, nil
}

func parseTransitPublicKey(raw string) (normalized string, sha256Hex string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("empty public key material")
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil || len(block.Bytes) == 0 {
			return "", "", errors.New("invalid PEM public key")
		}
		if block.Type == "PUBLIC KEY" {
			if _, perr := x509.ParsePKIXPublicKey(block.Bytes); perr != nil {
				return "", "", fmt.Errorf("parse SPKI public key: %w", perr)
			}
		}
		sum := sha256.Sum256(block.Bytes)
		return trimmed + "\n", hex.EncodeToString(sum[:]), nil
	}
	rawBytes, derr := base64.StdEncoding.DecodeString(trimmed)
	if derr != nil || len(rawBytes) == 0 {
		return "", "", errors.New("invalid base64 public key")
	}
	sum := sha256.Sum256(rawBytes)
	return trimmed + "\n", hex.EncodeToString(sum[:]), nil
}

func (c *openBaoClient) readKey(keyName string) (transitKeyMetadata, error) {
	_, raw, err := c.doJSON(http.MethodGet, "/v1/"+c.mount+"/keys/"+url.PathEscape(keyName), nil)
	if err != nil {
		return transitKeyMetadata{}, err
	}
	var out struct {
		Data struct {
			Name                 string          `json:"name"`
			Type                 string          `json:"type"`
			LatestVersion        int             `json:"latest_version"`
			MinDecryptionVersion int             `json:"min_decryption_version"`
			MinEncryptionVersion int             `json:"min_encryption_version"`
			MinAvailableVersion  int             `json:"min_available_version"`
			Exportable           bool            `json:"exportable"`
			DeletionAllowed      bool            `json:"deletion_allowed"`
			SupportsSigning      bool            `json:"supports_signing"`
			AutoRotatePeriod     json.RawMessage `json:"auto_rotate_period"`
			Keys                 map[string]struct {
				CreationTime string `json:"creation_time"`
				PublicKey    string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return transitKeyMetadata{}, fmt.Errorf("parse transit key %q: %w", keyName, err)
	}

	var autoSec int64
	if len(out.Data.AutoRotatePeriod) > 0 {
		_ = json.Unmarshal(out.Data.AutoRotatePeriod, &autoSec)
	}

	versions := make([]transitKeyVersion, 0, len(out.Data.Keys))
	for verStr, entry := range out.Data.Keys {
		v, perr := strconv.Atoi(verStr)
		if perr != nil {
			continue
		}
		pubNorm, hashHex, _ := parseTransitPublicKey(entry.PublicKey)
		status := "active"
		if v == out.Data.LatestVersion {
			status = "latest"
		} else if out.Data.MinDecryptionVersion > 0 && v < out.Data.MinDecryptionVersion {
			status = "retired"
		}
		versions = append(versions, transitKeyVersion{
			Version:       v,
			CreationTime:  entry.CreationTime,
			KeyHashSHA256: hashHex,
			PublicKey:     strings.TrimRight(pubNorm, "\n"),
			Status:        status,
		})
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i].Version < versions[j].Version })

	name := out.Data.Name
	if name == "" {
		name = keyName
	}
	meta := transitKeyMetadata{
		Name:                 name,
		Type:                 out.Data.Type,
		LatestVersion:        out.Data.LatestVersion,
		MinDecryptionVersion: out.Data.MinDecryptionVersion,
		MinEncryptionVersion: out.Data.MinEncryptionVersion,
		MinAvailableVersion:  out.Data.MinAvailableVersion,
		Exportable:           out.Data.Exportable,
		DeletionAllowed:      out.Data.DeletionAllowed,
		SupportsSigning:      out.Data.SupportsSigning,
		AutoRotatePeriodSec:  autoSec,
		Versions:             versions,
	}
	for _, v := range versions {
		if v.Version == meta.LatestVersion {
			meta.KeyHashSHA256 = v.KeyHashSHA256
			break
		}
	}
	return meta, nil
}

func (c *openBaoClient) rotateKey(keyName string) error {
	_, _, err := c.doJSON(http.MethodPost, "/v1/"+c.mount+"/keys/"+url.PathEscape(keyName)+"/rotate", nil)
	return err
}

func (c *openBaoClient) updateKeyConfig(keyName string, payload map[string]any) error {
	_, _, err := c.doJSON(http.MethodPost, "/v1/"+c.mount+"/keys/"+url.PathEscape(keyName)+"/config", payload)
	return err
}

func writePublicKeyFile(outPath, rawPub string) error {
	norm, _, err := parseTransitPublicKey(rawPub)
	if err != nil {
		return fmt.Errorf("validate public key before writing %s: %w", outPath, err)
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(outPath, []byte(norm), 0o644); err != nil {
		return err
	}
	return os.Chmod(outPath, 0o644)
}

type boolFlag interface {
	IsBoolFlag() bool
}

// parseFlagsMixed parses flags occurring before or after positional arguments.
// Unknown flags and missing flag values fail loudly.
func parseFlagsMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var flagArgs []string
	var posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posArgs = append(posArgs, arg)
			continue
		}
		flagArgs = append(flagArgs, arg)
		trimmed := strings.TrimLeft(arg, "-")
		name, _, hasEq := strings.Cut(trimmed, "=")
		if hasEq || name == "" {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return append(posArgs, fs.Args()...), nil
}

func signUsage() string {
	return `usage: crakit sign <subcommand> [flags]

Subcommands:
  status                         Inspect OpenBao seal status (no token required)
  keys                           List Transit signing keys and metadata
  show <key>                     Inspect key versions and optionally export a public key (--out)
  rotate <key>                   Rotate a Transit key and optionally update policy or export public key
  config <key>                   Update Transit key policy (min-decryption-version, auto-rotate-period)

Auth and connection:
  --addr URL                     OpenBao base URL (defaults to BAO_ADDR or running openbao container)
  --token-file PATH              Read OpenBao token from file or '-' for stdin (defaults to BAO_TOKEN)
  --mount NAME                   Transit secrets engine mount (default: transit)
  --json                         Emit machine-readable JSON output`
}

func RunSign(root string, args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New(signUsage())
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		return runSignStatus(root, rest, out)
	case "keys":
		return runSignKeys(root, rest, out)
	case "show":
		return runSignShow(root, rest, out)
	case "rotate":
		return runSignRotate(root, rest, out)
	case "config":
		return runSignConfig(root, rest, out)
	case "help", "-h", "--help":
		fmt.Fprintln(out, signUsage())
		return nil
	default:
		return fmt.Errorf("unknown sign subcommand %q\n\n%s", sub, signUsage())
	}
}

func writeJSONOut(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runSignStatus(root string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign status", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "OpenBao base URL")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q", pos[0])
	}
	client, err := newOpenBaoClient(root, *addrFlag, "", "transit", "", false)
	if err != nil {
		return err
	}
	st, err := client.sealStatus()
	if err != nil {
		return err
	}
	if *jsonFlag {
		return writeJSONOut(out, st)
	}
	state := "unsealed"
	if st.Sealed {
		state = "sealed"
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "STATE\t%s\n", state)
	fmt.Fprintf(tw, "INITIALIZED\t%t\n", st.Initialized)
	fmt.Fprintf(tw, "SEAL_TYPE\t%s\n", st.Type)
	if st.RecoverySeal {
		fmt.Fprintf(tw, "RECOVERY_SEAL\ttrue\n")
	}
	if st.Shares > 0 {
		fmt.Fprintf(tw, "SHARES\t%d/%d (threshold %d)\n", st.Progress, st.Shares, st.Threshold)
	}
	if st.StorageType != "" {
		fmt.Fprintf(tw, "STORAGE\t%s\n", st.StorageType)
	}
	if st.Version != "" {
		fmt.Fprintf(tw, "VERSION\t%s\n", st.Version)
	}
	return tw.Flush()
}

func runSignKeys(root string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign keys", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "OpenBao base URL")
	tokenFile := fs.String("token-file", "", "Path to OpenBao token file ('-' for stdin)")
	mountFlag := fs.String("mount", "transit", "Transit mount name")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return fmt.Errorf("unexpected argument %q", pos[0])
	}
	client, err := newOpenBaoClient(root, *addrFlag, *tokenFile, *mountFlag, "", true)
	if err != nil {
		return err
	}
	names, err := client.listKeys()
	if err != nil {
		return err
	}
	items := make([]transitKeyMetadata, 0, len(names))
	for _, name := range names {
		meta, rerr := client.readKey(name)
		if rerr != nil {
			return fmt.Errorf("read key %q: %w", name, rerr)
		}
		items = append(items, meta)
	}
	if *jsonFlag {
		return writeJSONOut(out, items)
	}
	if len(items) == 0 {
		fmt.Fprintln(out, "No Transit keys found.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEY\tTYPE\tLATEST\tMIN_VERIFY\tEXPORTABLE\tAUTO_ROTATE\tKEY_HASH")
	for _, k := range items {
		shortHash := k.KeyHashSHA256
		if len(shortHash) > 16 {
			shortHash = shortHash[:16]
		}
		fmt.Fprintf(tw, "%s\t%s\tv%d\tv%d\t%t\t%s\t%s\n",
			k.Name, k.Type, k.LatestVersion, k.MinDecryptionVersion, k.Exportable,
			formatAutoRotatePeriod(k.AutoRotatePeriodSec), shortHash)
	}
	return tw.Flush()
}

func runSignShow(root string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign show", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "OpenBao base URL")
	tokenFile := fs.String("token-file", "", "Path to OpenBao token file ('-' for stdin)")
	mountFlag := fs.String("mount", "transit", "Transit mount name")
	verFlag := fs.Int("version", 0, "Specific key version to inspect or export (default: latest)")
	outFile := fs.String("out", "", "Write selected version public key to file")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: crakit sign show <key> [--version N] [--out FILE] [--addr URL] [--token-file PATH] [--mount transit] [--json]")
	}
	keyName, err := validateTransitKeyName(pos[0])
	if err != nil {
		return err
	}
	versionSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "version" {
			versionSet = true
		}
	})
	if versionSet && *verFlag <= 0 {
		return fmt.Errorf("invalid --version %d (must be >= 1)", *verFlag)
	}

	fallback := filepath.Join(root, "secrets", "openbao-signer.token")
	client, err := newOpenBaoClient(root, *addrFlag, *tokenFile, *mountFlag, fallback, true)
	if err != nil {
		return err
	}
	meta, err := client.readKey(keyName)
	if err != nil {
		return err
	}

	targetVer := *verFlag
	if targetVer == 0 {
		targetVer = meta.LatestVersion
	}
	var selected *transitKeyVersion
	for i := range meta.Versions {
		if meta.Versions[i].Version == targetVer {
			selected = &meta.Versions[i]
			break
		}
	}
	if selected == nil {
		return fmt.Errorf("key %q has no version %d (latest is v%d)", keyName, targetVer, meta.LatestVersion)
	}
	if *outFile != "" {
		if err := writePublicKeyFile(*outFile, selected.PublicKey); err != nil {
			return err
		}
	}
	if *jsonFlag {
		return writeJSONOut(out, map[string]any{
			"key":                        meta.Name,
			"key_type":                   meta.Type,
			"selected_version":           selected.Version,
			"latest_version":             meta.LatestVersion,
			"min_decryption_version":     meta.MinDecryptionVersion,
			"min_encryption_version":     meta.MinEncryptionVersion,
			"exportable":                 meta.Exportable,
			"deletion_allowed":           meta.DeletionAllowed,
			"auto_rotate_period_seconds": meta.AutoRotatePeriodSec,
			"key_hash_sha256":            selected.KeyHashSHA256,
			"public_key":                 selected.PublicKey,
			"public_key_file":            *outFile,
			"versions":                   meta.Versions,
		})
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "KEY\t%s\n", meta.Name)
	fmt.Fprintf(tw, "TYPE\t%s\n", meta.Type)
	fmt.Fprintf(tw, "LATEST_VERSION\tv%d\n", meta.LatestVersion)
	fmt.Fprintf(tw, "MIN_VERIFY_VERSION\tv%d\n", meta.MinDecryptionVersion)
	fmt.Fprintf(tw, "MIN_SIGN_VERSION\tv%d\n", meta.MinEncryptionVersion)
	fmt.Fprintf(tw, "EXPORTABLE\t%t\n", meta.Exportable)
	fmt.Fprintf(tw, "AUTO_ROTATE\t%s\n", formatAutoRotatePeriod(meta.AutoRotatePeriodSec))
	if *outFile != "" {
		fmt.Fprintf(tw, "PUBLIC_KEY_FILE\t%s (v%d)\n", *outFile, selected.Version)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(out)
	vtw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(vtw, "VERSION\tSTATUS\tCREATED\tKEY_HASH_SHA256")
	for _, v := range meta.Versions {
		created := v.CreationTime
		if created == "" {
			created = "-"
		}
		fmt.Fprintf(vtw, "v%d\t%s\t%s\t%s\n", v.Version, v.Status, created, v.KeyHashSHA256)
	}
	return vtw.Flush()
}

func buildKeyConfigPayload(fs *flag.FlagSet, minDec, minEnc int, autoRotate string, maxAllowedVer int) (map[string]any, error) {
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	payload := map[string]any{}
	if visited["min-decryption-version"] {
		if minDec < 0 || (maxAllowedVer > 0 && minDec > maxAllowedVer) {
			return nil, fmt.Errorf("min-decryption-version must be between 0 and %d, got %d", maxAllowedVer, minDec)
		}
		payload["min_decryption_version"] = minDec
	}
	if visited["min-encryption-version"] {
		if minEnc < 0 || (maxAllowedVer > 0 && minEnc > maxAllowedVer) {
			return nil, fmt.Errorf("min-encryption-version must be between 0 and %d, got %d", maxAllowedVer, minEnc)
		}
		payload["min_encryption_version"] = minEnc
	}
	if visited["auto-rotate-period"] {
		norm, err := validateAutoRotatePeriod(autoRotate)
		if err != nil {
			return nil, err
		}
		payload["auto_rotate_period"] = norm
	}
	return payload, nil
}

func runSignRotate(root string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign rotate", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "OpenBao base URL")
	tokenFile := fs.String("token-file", "", "Path to OpenBao operator token file ('-' for stdin)")
	mountFlag := fs.String("mount", "transit", "Transit mount name")
	minDec := fs.Int("min-decryption-version", 0, "Minimum key version allowed for signature verification/decryption")
	minEnc := fs.Int("min-encryption-version", 0, "Minimum key version allowed for encryption/signing (0 = latest)")
	autoRotate := fs.String("auto-rotate-period", "", "Automatic rotation interval (e.g. 90d, 720h, or 0/off)")
	pubOut := fs.String("public-key-out", "", "Write rotated public key PEM to file")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: crakit sign rotate <key> [--min-decryption-version N] [--min-encryption-version N] [--auto-rotate-period DUR] [--public-key-out FILE] [--addr URL] [--token-file PATH] [--mount transit] [--json]")
	}
	keyName, err := validateTransitKeyName(pos[0])
	if err != nil {
		return err
	}
	// Validate config flags syntax before mutating OpenBao.
	if _, err := buildKeyConfigPayload(fs, *minDec, *minEnc, *autoRotate, 0); err != nil {
		return err
	}

	client, err := newOpenBaoClient(root, *addrFlag, *tokenFile, *mountFlag, "", true)
	if err != nil {
		return err
	}
	before, err := client.readKey(keyName)
	if err != nil {
		return err
	}
	cfgPayload, err := buildKeyConfigPayload(fs, *minDec, *minEnc, *autoRotate, before.LatestVersion+1)
	if err != nil {
		return err
	}

	if err := client.rotateKey(keyName); err != nil {
		return fmt.Errorf("rotate key %q: %w", keyName, err)
	}
	if len(cfgPayload) > 0 {
		if err := client.updateKeyConfig(keyName, cfgPayload); err != nil {
			return fmt.Errorf("key %q rotated past v%d, but updating key config failed: %w", keyName, before.LatestVersion, err)
		}
	}
	after, err := client.readKey(keyName)
	if err != nil {
		return fmt.Errorf("read rotated key %q: %w", keyName, err)
	}
	if after.LatestVersion <= before.LatestVersion {
		return fmt.Errorf("key %q version did not increment after rotate (remained v%d)", keyName, after.LatestVersion)
	}

	var latestVer *transitKeyVersion
	for i := range after.Versions {
		if after.Versions[i].Version == after.LatestVersion {
			latestVer = &after.Versions[i]
			break
		}
	}
	if latestVer == nil {
		return fmt.Errorf("rotated key %q v%d missing from OpenBao response", keyName, after.LatestVersion)
	}
	if _, _, perr := parseTransitPublicKey(latestVer.PublicKey); perr != nil {
		return fmt.Errorf("rotated key %q v%d returned invalid public key: %w", keyName, after.LatestVersion, perr)
	}
	if *pubOut != "" {
		if err := writePublicKeyFile(*pubOut, latestVer.PublicKey); err != nil {
			return err
		}
	}

	if *jsonFlag {
		return writeJSONOut(out, map[string]any{
			"status":                     "rotated",
			"key":                        after.Name,
			"key_type":                   after.Type,
			"previous_version":           before.LatestVersion,
			"latest_version":             after.LatestVersion,
			"min_decryption_version":     after.MinDecryptionVersion,
			"min_encryption_version":     after.MinEncryptionVersion,
			"auto_rotate_period_seconds": after.AutoRotatePeriodSec,
			"key_hash_sha256":            latestVer.KeyHashSHA256,
			"public_key":                 latestVer.PublicKey,
			"public_key_file":            *pubOut,
		})
	}

	fmt.Fprintf(out, "Rotated Transit key %q (%s): v%d -> v%d\n", after.Name, after.Type, before.LatestVersion, after.LatestVersion)
	fmt.Fprintf(out, "New public key SHA-256: %s\n", latestVer.KeyHashSHA256)
	fmt.Fprintf(out, "Min verify version: v%d | Auto-rotate: %s\n", after.MinDecryptionVersion, formatAutoRotatePeriod(after.AutoRotatePeriodSec))
	if *pubOut != "" {
		fmt.Fprintf(out, "Wrote v%d public key to %s\n", after.LatestVersion, *pubOut)
	}
	return nil
}

func runSignConfig(root string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sign config", flag.ContinueOnError)
	addrFlag := fs.String("addr", "", "OpenBao base URL")
	tokenFile := fs.String("token-file", "", "Path to OpenBao operator token file ('-' for stdin)")
	mountFlag := fs.String("mount", "transit", "Transit mount name")
	minDec := fs.Int("min-decryption-version", 0, "Minimum key version allowed for signature verification/decryption")
	minEnc := fs.Int("min-encryption-version", 0, "Minimum key version allowed for encryption/signing (0 = latest)")
	autoRotate := fs.String("auto-rotate-period", "", "Automatic rotation interval (e.g. 90d, 720h, or 0/off)")
	jsonFlag := fs.Bool("json", false, "Emit JSON output")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: crakit sign config <key> [--min-decryption-version N] [--min-encryption-version N] [--auto-rotate-period DUR] [--addr URL] [--token-file PATH] [--mount transit] [--json]")
	}
	keyName, err := validateTransitKeyName(pos[0])
	if err != nil {
		return err
	}
	probe, err := buildKeyConfigPayload(fs, *minDec, *minEnc, *autoRotate, 0)
	if err != nil {
		return err
	}
	if len(probe) == 0 {
		return errors.New("specify at least one of --min-decryption-version, --min-encryption-version, or --auto-rotate-period")
	}

	client, err := newOpenBaoClient(root, *addrFlag, *tokenFile, *mountFlag, "", true)
	if err != nil {
		return err
	}
	before, err := client.readKey(keyName)
	if err != nil {
		return err
	}
	payload, err := buildKeyConfigPayload(fs, *minDec, *minEnc, *autoRotate, before.LatestVersion)
	if err != nil {
		return err
	}
	if err := client.updateKeyConfig(keyName, payload); err != nil {
		return fmt.Errorf("update config for key %q: %w", keyName, err)
	}
	after, err := client.readKey(keyName)
	if err != nil {
		return err
	}
	if *jsonFlag {
		return writeJSONOut(out, map[string]any{
			"status":                     "configured",
			"key":                        after.Name,
			"key_type":                   after.Type,
			"latest_version":             after.LatestVersion,
			"min_decryption_version":     after.MinDecryptionVersion,
			"min_encryption_version":     after.MinEncryptionVersion,
			"auto_rotate_period_seconds": after.AutoRotatePeriodSec,
		})
	}
	fmt.Fprintf(out, "Updated Transit key %q (latest v%d): min_verify=v%d, min_sign=v%d, auto_rotate=%s\n",
		after.Name, after.LatestVersion, after.MinDecryptionVersion, after.MinEncryptionVersion,
		formatAutoRotatePeriod(after.AutoRotatePeriodSec))
	return nil
}
