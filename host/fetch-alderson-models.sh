#!/usr/bin/env bash
# Fetch and verify the pinned Apache-2.0 Alderson ONNX model bundle for shadow-mode dev testing.
# Usage:
#   ./host/fetch-alderson-models.sh            # download missing/mismatched files and verify SHA-256
#   ./host/fetch-alderson-models.sh --check    # verify already-staged files offline (no downloads)
set -euo pipefail

HF_REPO="divergentlabs/alderson"
HF_REV="a46d307c83140c455e5c640241f201c962e43689"
MODELS_DIR="${ALDERSON_MODELS_DIR:-./data/alderson-models}"
OUT_DIR="${MODELS_DIR}/onnx"
CHECK_ONLY=false

case "${1:-}" in
  "") ;;
  --check) CHECK_ONLY=true ;;
  -h|--help)
    echo "Usage: $0 [--check]"
    echo "Env: ALDERSON_MODELS_DIR (default: ./data/alderson-models)"
    exit 0
    ;;
  *)
    echo "ERROR: Unknown argument '${1}' (expected --check or none)." >&2
    exit 2
    ;;
esac

# Exact SHA-256 digests pinned at HF revision ${HF_REV}.
FILES=(
  "manifest.json:378d9586e63ca09ec5c004b6b3117fac7afd12a9c86da4c782c66ccd57a4a67f"
  "tokenizer.json:6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30"
  "encoder.onnx:f99a313d4e76fbd42765b0ed69ec343e7b75628983b2872cf0af10d4cf448335"
  "encoder_int8.onnx:f97f251ca6c87a63d9adf8374827ee3e353f32b0ae912597f423754a979f2110"
  "state_step.onnx:2d2616312b6d11e0bbd353572e5d047d0f297cd58d3972faa0cf5df8346e7429"
)

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "ERROR: sha256sum is required." >&2
  exit 1
fi

verify_file() {
  local path="$1" expected="$2" actual
  [ -f "$path" ] || return 1
  actual="$(sha256sum "$path" | awk '{print $1}')"
  [ "$actual" = "$expected" ]
}

if [ "$CHECK_ONLY" = "true" ]; then
  failed=0
  for entry in "${FILES[@]}"; do
    name="${entry%%:*}"
    want="${entry##*:}"
    target="${OUT_DIR}/${name}"
    if verify_file "$target" "$want"; then
      echo "OK: ${target}"
    else
      echo "FAIL: ${target} missing or SHA-256 mismatch" >&2
      failed=1
    fi
  done
  exit "$failed"
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required to download model files." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
for entry in "${FILES[@]}"; do
  name="${entry%%:*}"
  want="${entry##*:}"
  target="${OUT_DIR}/${name}"
  if verify_file "$target" "$want"; then
    echo "OK (cached): ${target}"
    continue
  fi
  url="https://huggingface.co/${HF_REPO}/resolve/${HF_REV}/onnx/${name}"
  tmp="${target}.tmp.$$"
  echo "Downloading ${name} ..."
  if ! curl -fsSL --retry 3 --retry-delay 2 -o "$tmp" "$url"; then
    rm -f "$tmp"
    echo "ERROR: Download failed for ${name}." >&2
    exit 1
  fi
  if ! verify_file "$tmp" "$want"; then
    rm -f "$tmp"
    echo "ERROR: SHA-256 mismatch for ${name}; refusing to install." >&2
    exit 1
  fi
  chmod 0644 "$tmp"
  mv -f "$tmp" "$target"
  echo "OK: ${target}"
done

echo "Verified Alderson ONNX bundle (${HF_REPO}@${HF_REV}) in ${OUT_DIR}."
