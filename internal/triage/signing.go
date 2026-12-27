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
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxSignJSONBytes = 4 << 20 // 4 MiB for JSON sign requests

type openBaoKeyInfo struct {
	Key           string `json:"key"`
	KeyType       string `json:"key_type"`
	LatestVersion int    `json:"latest_version"`
	KeyHashSHA256 string `json:"key_hash_sha256"`
	PublicKeyPEM  string `json:"public_key_pem"`
}

type openBaoSignResponse struct {
	VaultSig   string
	SigBase64  string
	KeyVersion int
}

type signJSONRequest struct {
	Key                 string `json:"key"`
	Digest              string `json:"digest,omitempty"`
	Input               string `json:"input,omitempty"`
	Prehashed           *bool  `json:"prehashed,omitempty"`
	HashAlgorithm       string `json:"hash_algorithm,omitempty"`
	SignatureAlgorithm  string `json:"signature_algorithm,omitempty"`
	MarshalingAlgorithm string `json:"marshaling_algorithm,omitempty"`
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
			Name          string `json:"name"`
			Type          string `json:"type"`
			LatestVersion int    `json:"latest_version"`
			Keys          map[string]struct {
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
		return openBaoKeyInfo{}, fmt.Errorf("openbao key %s v%d has no public_key", keyName, ver)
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
		Key:           keyName,
		KeyType:       out.Data.Type,
		LatestVersion: out.Data.LatestVersion,
		KeyHashSHA256: keyHash,
		PublicKeyPEM:  pubPEM,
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

func registerSigningRoutes(mux *http.ServeMux, cfg Config, maxIngest int64) {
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
		if keyName == "" || strings.Contains(keyName, "/") || !productRe.MatchString(keyName) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid key"})
			return
		}
		if !signTokenAllowed(cfg, keyName, bearer) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		info, err := openBaoReadKey(cfg, keyName, 0)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":  "signing_backend_error",
				"detail": err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"backend":         "openbao-transit",
			"key":             info.Key,
			"key_type":        info.KeyType,
			"latest_version":  info.LatestVersion,
			"key_hash_sha256": info.KeyHashSHA256,
			"public_key_pem":  info.PublicKeyPEM,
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
			inputB64   string
			digestHex  string
			prehashed  bool
			hashAlg    string
			sigAlg     string
			marshalAlg string
			fileName   string
			fileSize   int64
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
			var fileDigest []byte
			var gotFile bool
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
				rawName := part.FileName()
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
				if field != "file" || gotFile {
					_, _ = io.Copy(io.Discard, part)
					_ = part.Close()
					continue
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
				fileName = rawName
				fileSize = n
				fileDigest = hasher.Sum(nil)
				hashAlg = resolvedAlg
				gotFile = true
			}
			keyName = fields["key"]
			sigAlg = fields["signature_algorithm"]
			marshalAlg = fields["marshaling_algorithm"]
			if gotFile {
				digestHex = hex.EncodeToString(fileDigest)
				inputB64 = base64.StdEncoding.EncodeToString(fileDigest)
				prehashed = true
			} else if fields["digest"] != "" {
				d, derr := decodeDigestInput(fields["digest"])
				if derr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
					return
				}
				digestHex = hex.EncodeToString(d)
				inputB64 = base64.StdEncoding.EncodeToString(d)
				prehashed = true
				hashAlg = fields["hash_algorithm"]
				if hashAlg == "" {
					hashAlg = "sha2-256"
				}
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "file or digest is required"})
				return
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
			sigAlg = strings.TrimSpace(req.SignatureAlgorithm)
			marshalAlg = strings.TrimSpace(req.MarshalingAlgorithm)
			if req.Digest != "" && req.Input != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "specify either digest or input, not both"})
				return
			}
			switch {
			case req.Digest != "":
				d, derr := decodeDigestInput(req.Digest)
				if derr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
					return
				}
				digestHex = hex.EncodeToString(d)
				inputB64 = base64.StdEncoding.EncodeToString(d)
				prehashed = true
				if req.Prehashed != nil {
					prehashed = *req.Prehashed
				}
				if hashAlg == "" {
					hashAlg = "sha2-256"
				}
			case req.Input != "":
				decoded, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Input))
				if derr != nil || len(decoded) == 0 {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input must be non-empty base64"})
					return
				}
				inputB64 = base64.StdEncoding.EncodeToString(decoded)
				prehashed = false
				if req.Prehashed != nil {
					prehashed = *req.Prehashed
				}
				if hashAlg == "" {
					hashAlg = "sha2-256"
				}
				if !prehashed && hashAlg == "sha2-256" {
					sum := sha256.Sum256(decoded)
					digestHex = hex.EncodeToString(sum[:])
				}
			default:
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "digest or input is required"})
				return
			}
		}

		if keyName == "" || !productRe.MatchString(keyName) {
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

		sigRes, err := openBaoSign(cfg, keyName, inputB64, prehashed, hashAlg, sigAlg, marshalAlg)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{
				"error":  "signing_failed",
				"detail": err.Error(),
			})
			return
		}
		keyInfo, _ := openBaoReadKey(cfg, keyName, sigRes.KeyVersion)

		resp := map[string]any{
			"status":          "signed",
			"backend":         "openbao-transit",
			"key":             keyName,
			"key_version":     sigRes.KeyVersion,
			"key_type":        keyInfo.KeyType,
			"key_hash_sha256": keyInfo.KeyHashSHA256,
			"hash_algorithm":  hashAlg,
			"prehashed":       prehashed,
			"signature":       sigRes.SigBase64,
			"vault_signature": sigRes.VaultSig,
			"public_key_pem":  keyInfo.PublicKeyPEM,
		}
		if digestHex != "" {
			resp["digest"] = digestHex
		}
		if fileName != "" {
			resp["file"] = fileName
			resp["file_size"] = fileSize
		}
		writeJSON(w, http.StatusOK, resp)
	})
}
