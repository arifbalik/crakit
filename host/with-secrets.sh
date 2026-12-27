#!/usr/bin/env sh
# Parse a per-service KEY=VALUE secret env file WITHOUT sourcing/executing shell syntax,
# export valid assignments, and exec the target command.
set -eu

if [ "$#" -lt 2 ]; then
  echo "Usage: with-secrets.sh <env-file> <command> [args...]" >&2
  exit 2
fi

ENV_FILE="$1"
shift

if [ ! -s "$ENV_FILE" ]; then
  echo "ERROR: Secret env file is missing or empty: $ENV_FILE" >&2
  exit 1
fi

while IFS= read -r line || [ -n "$line" ]; do
  # Strip trailing CR (CRLF safety)
  line="${line%$(printf '\r')}"
  # Skip blank lines and comments
  case "$line" in
    ""|\#*) continue ;;
  esac
  # Require KEY=VALUE format
  case "$line" in
    *=*) ;;
    *)
      echo "ERROR: Malformed line in $ENV_FILE (expected KEY=VALUE)." >&2
      exit 1
      ;;
  esac
  key="${line%%=*}"
  val="${line#*=}"
  # Validate identifier strictly (prevents injection via key name)
  case "$key" in
    [A-Za-z_]*) ;;
    *)
      echo "ERROR: Invalid variable name '$key' in $ENV_FILE." >&2
      exit 1
      ;;
  esac
  case "$key" in
    *[!A-Za-z0-9_]*)
      echo "ERROR: Invalid variable name '$key' in $ENV_FILE." >&2
      exit 1
      ;;
  esac
  # Strip matching surrounding single or double quotes literally (no expansion)
  case "$val" in
    \"*\")
      val="${val#\"}"
      val="${val%\"}"
      ;;
    \'*\')
      val="${val#\'}"
      val="${val%\'}"
      ;;
  esac
  export "${key}=${val}"
done < "$ENV_FILE"

exec "$@"
