package triage

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	maxSignJSONBytes  = 4 << 20 // 4 MiB for JSON sign requests
	maxBatchSignItems = 500     // cap per-request batch items to prevent abuse
)

type openBaoKeyInfo struct {
	Key                  string `json:"key"`
	KeyType              string `json:"key_type"`
	KeyVersion           int    `json:"key_version"`
	LatestVersion        int    `json:"latest_version"`
	MinDecryptionVersion int    `json:"min_decryption_version"`
	KeyHashSHA256        string `json:"key_hash_sha256"`
	PublicKeyPEM         string `json:"public_key_pem"`
}

var errKeyVersionNotFound = errors.New("key version not found")

type openBaoSignResponse struct {
	VaultSig   string
	SigBase64  string
	KeyVersion int
}

type signBatchItem struct {
	Name      string `json:"name,omitempty"`
	Digest    string `json:"digest,omitempty"`
	Input     string `json:"input,omitempty"`
	Prehashed *bool  `json:"prehashed,omitempty"`
}

type signJSONRequest struct {
	Key                 string          `json:"key"`
	Digest              string          `json:"digest,omitempty"`
	Input               string          `json:"input,omitempty"`
	Prehashed           *bool           `json:"prehashed,omitempty"`
	Items               []signBatchItem `json:"items,omitempty"`
	HashAlgorithm       string          `json:"hash_algorithm,omitempty"`
	SignatureAlgorithm  string          `json:"signature_algorithm,omitempty"`
	MarshalingAlgorithm string          `json:"marshaling_algorithm,omitempty"`
}

type signWorkItem struct {
	Name      string
	FileSize  int64
	HasSize   bool
	InputB64  string
	DigestHex string
	Prehashed bool
}

var (
	allowedSignHashAlgs = map[string]bool{
		"":         true,
		"sha2-256": true,
		"sha2-384": true,
		"sha2-512": true,
		"none":     true,
	}
	allowedSigAlgs = map[string]bool{
		"":         true,
		"pss":      true,
		"pkcs1v15": true,
	}
	allowedMarshalingAlgs = map[string]bool{
		"":     true,
		"asn1": true,
		"jws":  true,
	}
)

// partRawFilename extracts the un-flattened filename parameter from Content-Disposition
// because Go's multipart.Part.FileName() strips directory components via filepath.Base.
func partRawFilename(part *multipart.Part) string {
	if cd := part.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil && params["filename"] != "" {
			return params["filename"]
		}
	}
	return part.FileName()
}

// sanitizeArtifactPath validates and normalizes a relative file or folder path
// (e.g. "boot/u-boot.bin"). Rejects path traversal (".."), control chars, and empty paths.
func sanitizeArtifactPath(raw string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	s = strings.TrimLeft(s, "/")
	if s == "" {
		return "", errors.New("empty artifact path")
	}
	if strings.ContainsRune(s, 0) {
		return "", errors.New("invalid NUL byte in artifact path")
	}
	parts := strings.Split(s, "/")
	clean := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("path traversal not allowed in %q", raw)
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("control character in artifact path %q", raw)
			}
		}
		clean = append(clean, seg)
	}
	if len(clean) == 0 {
		return "", errors.New("empty artifact path")
	}
	return strings.Join(clean, "/"), nil
}

func loadSignTokensFile(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("SIGN_TOKENS_FILE does not point to a readable file: %s", path)
	}
	tokens := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, tok, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("SIGN_TOKENS_FILE line %d: expected key=token", i+1)
		}
		key = strings.TrimSpace(key)
		tok = strings.TrimSpace(tok)
		if key == "" || !productRe.MatchString(key) {
			return nil, fmt.Errorf("SIGN_TOKENS_FILE line %d: invalid key %q", i+1, key)
		}
		if tok == "" {
			return nil, fmt.Errorf("SIGN_TOKENS_FILE line %d: empty token for key %q", i+1, key)
		}
		if _, dup := tokens[key]; dup {
			return nil, fmt.Errorf("SIGN_TOKENS_FILE line %d: duplicate key %q", i+1, key)
		}
		tokens[key] = tok
	}
	return tokens, nil
}

func hasAnySignToken(cfg Config, bearer string) bool {
	if bearer == "" {
		return false
	}
	if cfg.SignToken != "" && hmac.Equal([]byte(bearer), []byte(cfg.SignToken)) {
		return true
	}
	for _, tok := range cfg.SignTokens {
		if tok != "" && hmac.Equal([]byte(bearer), []byte(tok)) {
			return true
		}
	}
	return false
}

func signTokenAllowed(cfg Config, keyName, bearer string) bool {
	if bearer == "" {
		return false
	}
	if len(cfg.SignTokens) > 0 {
		if scoped, ok := cfg.SignTokens[keyName]; ok {
			return scoped != "" && hmac.Equal([]byte(bearer), []byte(scoped))
		}
	}
	return cfg.SignToken != "" && hmac.Equal([]byte(bearer), []byte(cfg.SignToken))
}

func newHasherForAlg(alg string) (hash.Hash, string, error) {
	switch alg {
	case "", "sha2-256":
		return sha256.New(), "sha2-256", nil
	case "sha2-384":
		return sha512.New384(), "sha2-384", nil
	case "sha2-512":
		return sha512.New(), "sha2-512", nil
	default:
		return nil, "", fmt.Errorf("unsupported hash_algorithm %q for file streaming (use sha2-256, sha2-384, or sha2-512)", alg)
	}
}

func decodeDigestInput(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty digest")
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "sha256:"), "0x")
	if b, err := hex.DecodeString(s); err == nil && (len(b) == 32 || len(b) == 48 || len(b) == 64) {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && (len(b) == 32 || len(b) == 48 || len(b) == 64) {
		return b, nil
	}
	return nil, errors.New("digest must be a 32-, 48-, or 64-byte hex or base64 string")
}

func openBaoSign(cfg Config, keyName string, inputB64 string, prehashed bool, hashAlg, sigAlg, marshalAlg string) (openBaoSignResponse, error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return openBaoSignResponse{}, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	body := map[string]any{
		"input":     inputB64,
		"prehashed": prehashed,
	}
	if hashAlg != "" {
		body["hash_algorithm"] = hashAlg
	}
	if sigAlg != "" {
		body["signature_algorithm"] = sigAlg
	}
	if marshalAlg != "" {
		body["marshaling_algorithm"] = marshalAlg
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return openBaoSignResponse{}, err
	}
	req, err := http.NewRequest(http.MethodPost, base+"/v1/transit/sign/"+url.PathEscape(keyName), bytes.NewReader(payload))
	if err != nil {
		return openBaoSignResponse{}, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoSignResponse{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return openBaoSignResponse{}, fmt.Errorf("openbao transit sign HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Data struct {
			Signature  string `json:"signature"`
			KeyVersion int    `json:"key_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Data.Signature == "" {
		return openBaoSignResponse{}, errors.New("openbao returned invalid signature response")
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 {
		return openBaoSignResponse{}, errors.New("unexpected openbao signature format")
	}
	if _, err := base64.StdEncoding.DecodeString(parts[2]); err != nil {
		return openBaoSignResponse{}, fmt.Errorf("decode openbao signature: %w", err)
	}
	return openBaoSignResponse{
		VaultSig:   out.Data.Signature,
		SigBase64:  parts[2],
		KeyVersion: out.Data.KeyVersion,
	}, nil
}

func openBaoReadKey(cfg Config, keyName string, version int) (openBaoKeyInfo, error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return openBaoKeyInfo{}, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/transit/keys/"+url.PathEscape(keyName), nil)
	if err != nil {
		return openBaoKeyInfo{}, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoKeyInfo{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return openBaoKeyInfo{}, fmt.Errorf("openbao transit key read HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			Name                 string `json:"name"`
			Type                 string `json:"type"`
			LatestVersion        int    `json:"latest_version"`
			MinDecryptionVersion int    `json:"min_decryption_version"`
			Keys                 map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return openBaoKeyInfo{}, fmt.Errorf("parse openbao key metadata: %w", err)
	}
	ver := version
	if ver <= 0 {
		ver = out.Data.LatestVersion
	}
	k, ok := out.Data.Keys[strconv.Itoa(ver)]
	if !ok || strings.TrimSpace(k.PublicKey) == "" {
		return openBaoKeyInfo{}, fmt.Errorf("%w: openbao key %s v%d has no public_key", errKeyVersionNotFound, keyName, ver)
	}
	pubPEM := strings.TrimSpace(k.PublicKey) + "\n"
	keyHash := ""
	if block := decodePEMBlock([]byte(pubPEM)); len(block) > 0 {
		sum := sha256.Sum256(block)
		keyHash = hex.EncodeToString(sum[:])
	} else if rawPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.PublicKey)); err == nil && len(rawPub) > 0 {
		// Ed25519 keys in OpenBao Transit return raw base64 public key material rather than PEM.
		sum := sha256.Sum256(rawPub)
		keyHash = hex.EncodeToString(sum[:])
		pubPEM = strings.TrimSpace(k.PublicKey)
	}
	return openBaoKeyInfo{
		Key:                  keyName,
		KeyType:              out.Data.Type,
		KeyVersion:           ver,
		LatestVersion:        out.Data.LatestVersion,
		MinDecryptionVersion: out.Data.MinDecryptionVersion,
		KeyHashSHA256:        keyHash,
		PublicKeyPEM:         pubPEM,
	}, nil
}

func decodePEMBlock(raw []byte) []byte {
	const beginMarker = "-----BEGIN "
	idx := bytes.Index(raw, []byte(beginMarker))
	if idx < 0 {
		return nil
	}
	lines := strings.Split(string(raw[idx:]), "\n")
	var b64 strings.Builder
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "-----END ") {
			break
		}
		b64.WriteString(line)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil
	}
	return decoded
}

func extractBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
}

func parseJSONSignItem(item signBatchItem, hashAlg string) (signWorkItem, error) {
	if item.Digest != "" && item.Input != "" {
		return signWorkItem{}, errors.New("specify either digest or input, not both")
	}
	var name string
	if strings.TrimSpace(item.Name) != "" {
		clean, err := sanitizeArtifactPath(item.Name)
		if err != nil {
			return signWorkItem{}, err
		}
		name = clean
	}
	switch {
	case item.Digest != "":
		d, err := decodeDigestInput(item.Digest)
		if err != nil {
			return signWorkItem{}, err
		}
		pre := true
		if item.Prehashed != nil {
			pre = *item.Prehashed
		}
		return signWorkItem{
			Name:      name,
			InputB64:  base64.StdEncoding.EncodeToString(d),
			DigestHex: hex.EncodeToString(d),
			Prehashed: pre,
		}, nil
	case item.Input != "":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(item.Input))
		if err != nil || len(decoded) == 0 {
			return signWorkItem{}, errors.New("input must be non-empty base64")
		}
		pre := false
		if item.Prehashed != nil {
			pre = *item.Prehashed
		}
		digestHex := ""
		if !pre && (hashAlg == "" || hashAlg == "sha2-256") {
			sum := sha256.Sum256(decoded)
			digestHex = hex.EncodeToString(sum[:])
		}
		return signWorkItem{
			Name:      name,
			InputB64:  base64.StdEncoding.EncodeToString(decoded),
			DigestHex: digestHex,
			Prehashed: pre,
		}, nil
	default:
		return signWorkItem{}, errors.New("digest or input is required")
	}
}

func summarizeAuditItems(items []signWorkItem) []string {
	out := make([]string, 0, min(len(items), 10))
	for i, it := range items {
		if i >= 10 {
			out = append(out, fmt.Sprintf("+%d more", len(items)-10))
			break
		}
		if it.Name != "" {
			out = append(out, it.Name)
		} else if len(it.DigestHex) >= 16 {
			out = append(out, "digest:"+it.DigestHex[:16]+"...")
		} else {
			out = append(out, "payload")
		}
	}
	return out
}

func registerSigningRoutes(mux *http.ServeMux, cfg Config, store *Store, maxIngest int64) {
	mux.HandleFunc("/v1/sign/keys/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if cfg.SignToken == "" && len(cfg.SignTokens) == 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signing_not_configured"})
			return
		}
		bearer := extractBearer(r)
		if !hasAnySignToken(cfg, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		keyName := strings.TrimPrefix(r.URL.Path, "/v1/sign/keys/")
		if keyName == "" || keyName == "." || keyName == ".." || strings.Contains(keyName, "/") || !productRe.MatchString(keyName) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid key"})
			return
		}
		if !signTokenAllowed(cfg, keyName, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		ver := 0
		if rawVer := strings.TrimSpace(r.URL.Query().Get("version")); rawVer != "" {
			parsed, perr := strconv.Atoi(rawVer)
			if perr != nil || parsed <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid version"})
				return
			}
			ver = parsed
		}
		info, err := openBaoReadKey(cfg, keyName, ver)
		if err != nil {
			if errors.Is(err, errKeyVersionNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{
					"error":  "key_version_not_found",
					"detail": err.Error(),
				})
				return
			}
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":  "signing_backend_error",
				"detail": err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"backend":                "openbao-transit",
			"key":                    info.Key,
			"key_type":               info.KeyType,
			"key_version":            info.KeyVersion,
			"latest_version":         info.LatestVersion,
			"min_decryption_version": info.MinDecryptionVersion,
			"key_hash_sha256":        info.KeyHashSHA256,
			"public_key_pem":         info.PublicKeyPEM,
		})
	})

	mux.HandleFunc("/v1/sign", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if cfg.SignToken == "" && len(cfg.SignTokens) == 0 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signing_not_configured"})
			return
		}
		bearer := extractBearer(r)
		if !hasAnySignToken(cfg, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		var (
			keyName    string
			hashAlg    string
			sigAlg     string
			marshalAlg string
			items      []signWorkItem
			forceBatch bool
		)

		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if strings.HasPrefix(ct, "multipart/form-data") {
			if r.ContentLength > maxIngest {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxIngest)
			mr, err := r.MultipartReader()
			if err != nil {
				writeMultipartErr(w, err)
				return
			}
			fields := map[string]string{}
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					writeMultipartErr(w, err)
					return
				}
				field := part.FormName()
				rawName := partRawFilename(part)
				if rawName == "" {
					val, readErr := io.ReadAll(io.LimitReader(part, maxFormFieldBytes+1))
					_ = part.Close()
					if readErr != nil {
						writeMultipartErr(w, readErr)
						return
					}
					if len(val) > maxFormFieldBytes {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": "form field too large"})
						return
					}
					if _, exists := fields[field]; !exists {
						fields[field] = strings.TrimSpace(string(val))
					}
					continue
				}
				if field != "file" && field != "files" {
					_, _ = io.Copy(io.Discard, part)
					_ = part.Close()
					continue
				}
				if len(items) >= maxBatchSignItems {
					_ = part.Close()
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many files in one sign request"})
					return
				}
				cleanName, perr := sanitizeArtifactPath(rawName)
				if perr != nil {
					_ = part.Close()
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": perr.Error()})
					return
				}
				hasher, resolvedAlg, herr := newHasherForAlg(fields["hash_algorithm"])
				if herr != nil {
					_ = part.Close()
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": herr.Error()})
					return
				}
				n, copyErr := io.Copy(hasher, part)
				_ = part.Close()
				if copyErr != nil {
					writeMultipartErr(w, copyErr)
					return
				}
				fileDigest := hasher.Sum(nil)
				hashAlg = resolvedAlg
				if field == "files" {
					forceBatch = true
				}
				items = append(items, signWorkItem{
					Name:      cleanName,
					FileSize:  n,
					HasSize:   true,
					InputB64:  base64.StdEncoding.EncodeToString(fileDigest),
					DigestHex: hex.EncodeToString(fileDigest),
					Prehashed: true,
				})
			}
			keyName = fields["key"]
			sigAlg = fields["signature_algorithm"]
			marshalAlg = fields["marshaling_algorithm"]
			if len(items) == 0 {
				if fields["digest"] != "" {
					d, derr := decodeDigestInput(fields["digest"])
					if derr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
						return
					}
					hashAlg = fields["hash_algorithm"]
					if hashAlg == "" {
						hashAlg = "sha2-256"
					}
					items = append(items, signWorkItem{
						InputB64:  base64.StdEncoding.EncodeToString(d),
						DigestHex: hex.EncodeToString(d),
						Prehashed: true,
					})
				} else {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "file, files, or digest is required"})
					return
				}
			}
		} else {
			if r.ContentLength > maxSignJSONBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
				return
			}
			rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxSignJSONBytes+1))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_error"})
				return
			}
			if len(rawBody) > maxSignJSONBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
				return
			}
			var req signJSONRequest
			dec := json.NewDecoder(bytes.NewReader(rawBody))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
				return
			}
			keyName = strings.TrimSpace(req.Key)
			hashAlg = strings.TrimSpace(req.HashAlgorithm)
			if hashAlg == "" {
				hashAlg = "sha2-256"
			}
			sigAlg = strings.TrimSpace(req.SignatureAlgorithm)
			marshalAlg = strings.TrimSpace(req.MarshalingAlgorithm)

			if len(req.Items) > 0 {
				if req.Digest != "" || req.Input != "" {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "specify either items or single digest/input, not both"})
					return
				}
				if len(req.Items) > maxBatchSignItems {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many items in one sign request"})
					return
				}
				forceBatch = true
				for _, bi := range req.Items {
					wi, werr := parseJSONSignItem(bi, hashAlg)
					if werr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]string{"error": werr.Error()})
						return
					}
					items = append(items, wi)
				}
			} else {
				wi, werr := parseJSONSignItem(signBatchItem{
					Digest:    req.Digest,
					Input:     req.Input,
					Prehashed: req.Prehashed,
				}, hashAlg)
				if werr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": werr.Error()})
					return
				}
				items = append(items, wi)
			}
		}

		if keyName == "" || keyName == "." || keyName == ".." || !productRe.MatchString(keyName) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid or missing key"})
			return
		}
		if !signTokenAllowed(cfg, keyName, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !allowedSignHashAlgs[hashAlg] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid hash_algorithm"})
			return
		}
		if !allowedSigAlgs[sigAlg] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid signature_algorithm"})
			return
		}
		if !allowedMarshalingAlgs[marshalAlg] {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid marshaling_algorithm"})
			return
		}

		results := make([]openBaoSignResponse, 0, len(items))
		for _, it := range items {
			sigRes, err := openBaoSign(cfg, keyName, it.InputB64, it.Prehashed, hashAlg, sigAlg, marshalAlg)
			if err != nil {
				store.RecordSigningAudit(SigningAuditEntry{
					Action:        "sign",
					Key:           keyName,
					HashAlgorithm: hashAlg,
					ItemCount:     len(items),
					Items:         summarizeAuditItems(items),
					Status:        "failed",
					Detail:        err.Error(),
				})
				writeJSON(w, http.StatusBadGateway, map[string]string{
					"error":  "signing_failed",
					"detail": err.Error(),
				})
				return
			}
			results = append(results, sigRes)
		}
		keyInfo, _ := openBaoReadKey(cfg, keyName, results[0].KeyVersion)
		store.RecordSigningAudit(SigningAuditEntry{
			Action:        "sign",
			Key:           keyName,
			KeyVersion:    results[0].KeyVersion,
			KeyType:       keyInfo.KeyType,
			HashAlgorithm: hashAlg,
			ItemCount:     len(items),
			Items:         summarizeAuditItems(items),
			Status:        "signed",
		})

		if len(items) == 1 && !forceBatch {
			it := items[0]
			sigRes := results[0]
			resp := map[string]any{
				"status":          "signed",
				"backend":         "openbao-transit",
				"key":             keyName,
				"key_version":     sigRes.KeyVersion,
				"key_type":        keyInfo.KeyType,
				"key_hash_sha256": keyInfo.KeyHashSHA256,
				"hash_algorithm":  hashAlg,
				"prehashed":       it.Prehashed,
				"signature":       sigRes.SigBase64,
				"vault_signature": sigRes.VaultSig,
				"public_key_pem":  keyInfo.PublicKeyPEM,
			}
			if it.DigestHex != "" {
				resp["digest"] = it.DigestHex
			}
			if it.Name != "" {
				resp["file"] = it.Name
			}
			if it.HasSize {
				resp["file_size"] = it.FileSize
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}

		sigs := make([]map[string]any, 0, len(items))
		for i, it := range items {
			entry := map[string]any{
				"key_version":     results[i].KeyVersion,
				"prehashed":       it.Prehashed,
				"signature":       results[i].SigBase64,
				"vault_signature": results[i].VaultSig,
			}
			if it.Name != "" {
				entry["name"] = it.Name
			}
			if it.DigestHex != "" {
				entry["digest"] = it.DigestHex
			}
			if it.HasSize {
				entry["file_size"] = it.FileSize
			}
			sigs = append(sigs, entry)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":          "signed",
			"backend":         "openbao-transit",
			"key":             keyName,
			"key_type":        keyInfo.KeyType,
			"key_hash_sha256": keyInfo.KeyHashSHA256,
			"hash_algorithm":  hashAlg,
			"public_key_pem":  keyInfo.PublicKeyPEM,
			"count":           len(sigs),
			"signatures":      sigs,
		})
	})
}
