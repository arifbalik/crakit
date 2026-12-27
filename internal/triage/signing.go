package triage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	mcubootMagic       uint32 = 0x96f3b83d
	mcubootTLVMagic    uint16 = 0x6907
	mcubootTLVKeyHash  uint16 = 0x0001
	mcubootTLVSHA256   uint16 = 0x0010
	mcubootTLVECDSA256 uint16 = 0x0022
	mcubootHeaderSize  uint16 = 0x20
)

type openBaoSignResult struct {
	VaultSig   string
	SigBytes   []byte
	KeyVersion int
}

type signingSummary struct {
	Status       string `json:"status"`
	Backend      string `json:"backend"`
	Format       string `json:"format"`
	Key          string `json:"key"`
	KeyVersion   int    `json:"key_version"`
	KeyHash      string `json:"key_hash,omitempty"`
	SignedSHA256 string `json:"signed_sha256,omitempty"`
}

func openBaoSignDigest(cfg Config, keyName string, digest [32]byte) (openBaoSignResult, error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return openBaoSignResult{}, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	payload, _ := json.Marshal(map[string]any{
		"input":          base64.StdEncoding.EncodeToString(digest[:]),
		"prehashed":      true,
		"hash_algorithm": "sha2-256",
	})
	req, err := http.NewRequest(http.MethodPost, base+"/v1/transit/sign/"+keyName, bytes.NewReader(payload))
	if err != nil {
		return openBaoSignResult{}, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return openBaoSignResult{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return openBaoSignResult{}, fmt.Errorf("openbao transit sign HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Data struct {
			Signature  string `json:"signature"`
			KeyVersion int    `json:"key_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Data.Signature == "" {
		return openBaoSignResult{}, errors.New("openbao returned invalid signature response")
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 {
		return openBaoSignResult{}, fmt.Errorf("unexpected openbao signature format")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return openBaoSignResult{}, fmt.Errorf("decode openbao signature: %w", err)
	}
	return openBaoSignResult{
		VaultSig:   out.Data.Signature,
		SigBytes:   sigBytes,
		KeyVersion: out.Data.KeyVersion,
	}, nil
}

func openBaoPublicKeyHash(cfg Config, keyName string, keyVersion int) ([32]byte, error) {
	if cfg.OpenBaoURL == "" || cfg.OpenBaoToken == "" {
		return [32]byte{}, errors.New("openbao signer not configured")
	}
	base := strings.TrimRight(cfg.OpenBaoURL, "/")
	req, err := http.NewRequest(http.MethodGet, base+"/v1/transit/keys/"+keyName, nil)
	if err != nil {
		return [32]byte{}, err
	}
	req.Header.Set("X-Vault-Token", cfg.OpenBaoToken)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return [32]byte{}, fmt.Errorf("openbao unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return [32]byte{}, fmt.Errorf("openbao transit key read HTTP %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			LatestVersion int `json:"latest_version"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return [32]byte{}, fmt.Errorf("parse openbao key metadata: %w", err)
	}
	ver := keyVersion
	if ver <= 0 {
		ver = out.Data.LatestVersion
	}
	k, ok := out.Data.Keys[strconv.Itoa(ver)]
	if !ok || strings.TrimSpace(k.PublicKey) == "" {
		return [32]byte{}, fmt.Errorf("openbao key %s v%d has no public_key", keyName, ver)
	}
	block, _ := pem.Decode([]byte(k.PublicKey))
	if block == nil {
		return [32]byte{}, errors.New("openbao public_key is not valid PEM")
	}
	return sha256.Sum256(block.Bytes), nil
}

func parseMCUbootVersion(v string) (major, minor uint8, rev uint16, build uint32, err error) {
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if mainPart, buildPart, ok := strings.Cut(s, "+"); ok {
		b64, berr := strconv.ParseUint(buildPart, 10, 32)
		if berr != nil {
			return 0, 0, 0, 0, fmt.Errorf("invalid build number: %w", berr)
		}
		build = uint32(b64)
		s = mainPart
	}
	if core, _, ok := strings.Cut(s, "-"); ok {
		s = core
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, 0, fmt.Errorf("invalid semver %q for MCUboot", v)
	}
	maj, err := strconv.ParseUint(parts[0], 10, 8)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	mn, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	var rv uint64
	if len(parts) == 3 {
		rv, err = strconv.ParseUint(parts[2], 10, 16)
		if err != nil {
			return 0, 0, 0, 0, err
		}
	}
	return uint8(maj), uint8(mn), uint16(rv), build, nil
}

func appendMCUbootTLV(buf *bytes.Buffer, typ uint16, val []byte) {
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], typ)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
	buf.Write(hdr[:])
	buf.Write(val)
}

func signMCUbootWithOpenBao(cfg Config, keyName, version string, raw []byte) ([]byte, signingSummary, error) {
	if len(raw) == 0 {
		return nil, signingSummary{}, errors.New("empty firmware")
	}
	if len(raw) >= 4 && binary.LittleEndian.Uint32(raw[:4]) == mcubootMagic {
		return nil, signingSummary{}, errors.New("firmware already contains MCUboot header")
	}
	maj, mn, rev, build, err := parseMCUbootVersion(version)
	if err != nil {
		return nil, signingSummary{}, err
	}
	hdrSize := mcubootHeaderSize
	payload := raw
	if len(raw) > int(hdrSize) && bytes.Equal(raw[:hdrSize], make([]byte, hdrSize)) {
		payload = raw[hdrSize:]
	}
	hdr := make([]byte, hdrSize)
	binary.LittleEndian.PutUint32(hdr[0:4], mcubootMagic)
	binary.LittleEndian.PutUint16(hdr[8:10], hdrSize)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	hdr[20] = maj
	hdr[21] = mn
	binary.LittleEndian.PutUint16(hdr[22:24], rev)
	binary.LittleEndian.PutUint32(hdr[24:28], build)

	h := sha256.New()
	h.Write(hdr)
	h.Write(payload)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))

	sigRes, err := openBaoSignDigest(cfg, keyName, digest)
	if err != nil {
		return nil, signingSummary{}, err
	}
	keyHash, err := openBaoPublicKeyHash(cfg, keyName, sigRes.KeyVersion)
	if err != nil {
		return nil, signingSummary{}, err
	}

	var tlv bytes.Buffer
	appendMCUbootTLV(&tlv, mcubootTLVSHA256, digest[:])
	appendMCUbootTLV(&tlv, mcubootTLVKeyHash, keyHash[:])
	appendMCUbootTLV(&tlv, mcubootTLVECDSA256, sigRes.SigBytes)

	tlvTot := uint16(4 + tlv.Len())
	out := bytes.NewBuffer(make([]byte, 0, len(hdr)+len(payload)+int(tlvTot)))
	out.Write(hdr)
	out.Write(payload)
	var tlvHdr [4]byte
	binary.LittleEndian.PutUint16(tlvHdr[0:2], mcubootTLVMagic)
	binary.LittleEndian.PutUint16(tlvHdr[2:4], tlvTot)
	out.Write(tlvHdr[:])
	out.Write(tlv.Bytes())

	signed := out.Bytes()
	sum := sha256.Sum256(signed)
	return signed, signingSummary{
		Status:       "signed",
		Backend:      "openbao-transit",
		Format:       "mcuboot",
		Key:          keyName,
		KeyVersion:   sigRes.KeyVersion,
		KeyHash:      hex.EncodeToString(keyHash[:]),
		SignedSHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func signFirmwareFile(cfg Config, keyName, version, format string, fw uploadedFile) (signedFile *uploadedFile, detachedSig *uploadedFile, summary signingSummary, err error) {
	raw, err := os.ReadFile(fw.path)
	if err != nil {
		return nil, nil, signingSummary{}, err
	}
	switch format {
	case "mcuboot":
		signedBytes, sum, err := signMCUbootWithOpenBao(cfg, keyName, version, raw)
		if err != nil {
			return nil, nil, signingSummary{}, err
		}
		tmp, err := os.CreateTemp("", "crakit-signed-*")
		if err != nil {
			return nil, nil, signingSummary{}, err
		}
		if _, err := tmp.Write(signedBytes); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, nil, signingSummary{}, err
		}
		_ = tmp.Close()
		outName := fw.name
		if strings.HasSuffix(outName, ".bin") && !strings.HasSuffix(outName, ".signed.bin") {
			outName = strings.TrimSuffix(outName, ".bin") + ".signed.bin"
		}
		return &uploadedFile{
			field:  fw.field,
			name:   outName,
			path:   tmp.Name(),
			size:   int64(len(signedBytes)),
			sha256: sum.SignedSHA256,
		}, nil, sum, nil

	case "detached":
		digest := sha256.Sum256(raw)
		sigRes, err := openBaoSignDigest(cfg, keyName, digest)
		if err != nil {
			return nil, nil, signingSummary{}, err
		}
		keyHash, _ := openBaoPublicKeyHash(cfg, keyName, sigRes.KeyVersion)
		sigDoc, _ := json.MarshalIndent(map[string]any{
			"algorithm":   "sha2-256",
			"file":        fw.name,
			"file_sha256": hex.EncodeToString(digest[:]),
			"key":         keyName,
			"key_version": sigRes.KeyVersion,
			"key_hash":    hex.EncodeToString(keyHash[:]),
			"signature":   sigRes.VaultSig,
		}, "", "  ")
		sigDoc = append(sigDoc, '\n')
		tmp, err := os.CreateTemp("", "crakit-sig-*")
		if err != nil {
			return nil, nil, signingSummary{}, err
		}
		if _, err := tmp.Write(sigDoc); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return nil, nil, signingSummary{}, err
		}
		_ = tmp.Close()
		sigSum := sha256.Sum256(sigDoc)
		return nil, &uploadedFile{
			field:  "signature",
			name:   fw.name + ".sig.json",
			path:   tmp.Name(),
			size:   int64(len(sigDoc)),
			sha256: hex.EncodeToString(sigSum[:]),
		}, signingSummary{
			Status:     "signed",
			Backend:    "openbao-transit",
			Format:     "detached",
			Key:        keyName,
			KeyVersion: sigRes.KeyVersion,
			KeyHash:    hex.EncodeToString(keyHash[:]),
		}, nil
	default:
		return nil, nil, signingSummary{}, fmt.Errorf("unsupported sign_format %q", format)
	}
}
