#!/usr/bin/env bash
# Logical pg_dump for every running isolated Postgres container + quiesced volume snapshot
# + encrypted ./secrets, .env, and config/ backup via off-box Restic.
# Refuses to run if RESTIC_REPOSITORY is unset or local/loopback unless --allow-local-dev is passed.
#
# Environment precedence: an empty KEY= in .env never clobbers a value already present in the
# environment (for example RESTIC_REPOSITORY injected by crakit-backup.service via
# /etc/crakit/backup.env). Non-empty .env values still win.
#
# CRA retention policy: keep >= 5 years of snapshots on APPEND-ONLY / Object-Lock storage,
# store a client-held escrow copy of RESTIC_PASSWORD, and run a restore drill quarterly.
set -euo pipefail
umask 077

ALLOW_LOCAL_DEV=false
MODE="backup"
CHECK_SUBSET="${RESTIC_CHECK_SUBSET:-5%}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-local-dev)
      ALLOW_LOCAL_DEV=true
      ;;
    --check-only)
      MODE="check"
      ;;
    --check-subset)
      shift
      CHECK_SUBSET="${1:?Missing value for --check-subset}"
      ;;
    --snapshots-json)
      MODE="snapshots"
      ;;
    -h|--help)
      echo "Usage: $0 [--allow-local-dev] [--check-only [--check-subset 5%]] [--snapshots-json]" >&2
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if ! [[ "$CHECK_SUBSET" =~ ^([1-9][0-9]?|100)%$ ]]; then
  echo "ERROR: Invalid check subset '$CHECK_SUBSET' (expected 1%..100%)." >&2
  exit 2
fi

cd "$(dirname "$0")/.."

load_env_safe() {
  local file="${1:-.env}"
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ""|\#*) continue ;; esac
    [[ "$line" == *=* ]] || continue
    local key="${line%%=*}" val="${line#*=}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [[ "$val" =~ ^\"(.*)\"$ ]]; then val="${BASH_REMATCH[1]}"; fi
    if [[ "$val" =~ ^\'(.*)\'$ ]]; then val="${BASH_REMATCH[1]}"; fi
    if [[ -z "$val" && -n "${!key:-}" ]]; then continue; fi
    export "${key}=${val}"
  done < "$file"
}
load_env_safe .env

if [ -z "${RESTIC_REPOSITORY:-}" ]; then
  echo "ERROR: RESTIC_REPOSITORY is unset. Set an off-box target (s3:..., sftp:..., or external mount) in .env or /etc/crakit/backup.env." >&2
  exit 1
fi

# Reject local/loopback/on-host repositories unless --allow-local-dev is explicitly set.
case "$RESTIC_REPOSITORY" in
  s3:*|sftp:*|rest:*|rclone:*|azure:*|gs:*|b2:*)
    if [ "$ALLOW_LOCAL_DEV" != "true" ]; then
      case "$RESTIC_REPOSITORY" in
        *127.0.0.1*|*localhost*|*"[::1]"*)
          echo "ERROR: RESTIC_REPOSITORY ($RESTIC_REPOSITORY) points to localhost/loopback." >&2
          exit 1
          ;;
      esac
    fi
    ;;
  /*|./*|../*)
    if [ "$ALLOW_LOCAL_DEV" != "true" ]; then
      REPO_DIR="$RESTIC_REPOSITORY"
      while [ ! -e "$REPO_DIR" ] && [ "$REPO_DIR" != "/" ] && [ "$REPO_DIR" != "." ]; do
        REPO_DIR="$(dirname "$REPO_DIR")"
      done
      ROOT_SRC="$(df -P / | awk 'NR==2 {print $1}')"
      BOX_SRC="$(df -P . | awk 'NR==2 {print $1}')"
      DOCKER_SRC="$(df -P /var/lib/docker 2>/dev/null | awk 'NR==2 {print $1}' || true)"
      REPO_SRC="$(df -P "$REPO_DIR" | awk 'NR==2 {print $1}')"
      REPO_FS="$(stat -f -c %T "$REPO_DIR")"
      if [ "$REPO_SRC" = "$ROOT_SRC" ] || [ "$REPO_SRC" = "$BOX_SRC" ] || { [ -n "$DOCKER_SRC" ] && [ "$REPO_SRC" = "$DOCKER_SRC" ]; }; then
        echo "ERROR: RESTIC_REPOSITORY ($RESTIC_REPOSITORY) shares the same backing disk/partition ($REPO_SRC) as host/crakit/docker." >&2
        echo "Use an off-box target or external mount, or pass --allow-local-dev for testing only." >&2
        exit 1
      fi
      case "$REPO_SRC" in
        /dev/loop*)
          echo "ERROR: RESTIC_REPOSITORY ($RESTIC_REPOSITORY) is on loopback device $REPO_SRC." >&2
          exit 1
          ;;
      esac
      if [ "$REPO_FS" = "tmpfs" ] || [ "$REPO_FS" = "ramfs" ]; then
        echo "ERROR: RESTIC_REPOSITORY ($RESTIC_REPOSITORY) is on volatile $REPO_FS storage." >&2
        exit 1
      fi
    fi
    ;;
esac

if [ -z "${RESTIC_PASSWORD:-}" ]; then
  if [ ! -t 0 ]; then
    echo "ERROR: RESTIC_PASSWORD is unset and stdin is not interactive." >&2
    exit 1
  fi
  read -r -s -p "Enter RESTIC_PASSWORD: " RESTIC_PASSWORD
  echo
fi
export RESTIC_PASSWORD

# Build common docker compose restic args (pass secrets by env name only, never in process args).
RESTIC_ARGS=(--profile backup run --rm --entrypoint restic -e RESTIC_PASSWORD)
for opt_var in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_DEFAULT_REGION B2_ACCOUNT_ID B2_ACCOUNT_KEY AZURE_ACCOUNT_NAME AZURE_ACCOUNT_KEY; do
  if [ -n "${!opt_var:-}" ]; then
    RESTIC_ARGS+=(-e "$opt_var")
  fi
done
case "$RESTIC_REPOSITORY" in
  s3:*|sftp:*|rest:*|rclone:*|azure:*|gs:*|b2:*)
    RESTIC_ARGS+=(-e RESTIC_REPOSITORY="$RESTIC_REPOSITORY")
    ;;
  /*|./*|../*)
    [ -d "$RESTIC_REPOSITORY" ] || mkdir -p "$RESTIC_REPOSITORY"
    if command -v realpath >/dev/null 2>&1; then
      ABS_REPO="$(realpath -m "$RESTIC_REPOSITORY")"
    else
      ABS_REPO="$(cd "$RESTIC_REPOSITORY" && pwd)"
    fi
    RESTIC_ARGS+=(-v "${ABS_REPO}:/backup-repo" -e RESTIC_REPOSITORY="/backup-repo")
    ;;
esac

if [ "$MODE" = "snapshots" ]; then
  exec docker compose "${RESTIC_ARGS[@]}" restic snapshots --json
fi

if [ "$MODE" = "check" ]; then
  echo "Verifying Restic repository integrity (${CHECK_SUBSET} data subset)..."
  docker compose "${RESTIC_ARGS[@]}" restic check --read-data-subset="$CHECK_SUBSET"
  echo "Check complete."
  exit 0
fi

DUMP_DIR="${CRA_DATA_DIR:-./data}/pg_dumps"
mkdir -p "$DUMP_DIR"
chmod 700 "$DUMP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CREATED_DUMPS=()

dump_db() {
  local svc="$1" user="$2" db="$3"
  local cid
  cid="$(docker compose --profile gitea --profile ota ps -q "$svc" 2>/dev/null || true)"
  if [ -z "$cid" ]; then
    echo "Skipping $svc (not running)."
    return 0
  fi
  local out="${DUMP_DIR}/${svc}-${STAMP}.dump"
  echo "Dumping $svc ($db) ..."
  docker exec "$cid" pg_dump -U "$user" -d "$db" --format=custom > "$out"
  chmod 600 "$out"
  CREATED_DUMPS+=("$out")
}

# Quiesce running non-PG stateful services briefly for crash-consistent volume snapshots.
STATEFUL_SERVICES=(dtrack-apiserver seaweedfs step-ca gitea woodpecker-server hawkbit headscale openbao)
STOPPED_IDS=()

cleanup() {
  local rc=$?
  if [ "${#STOPPED_IDS[@]}" -gt 0 ]; then
    echo "Restarting quiesced services..."
    docker start "${STOPPED_IDS[@]}" >/dev/null || true
  fi
  # Remove unencrypted local DB dumps immediately after a successful encrypted backup.
  if [ "$rc" -eq 0 ] && [ "${#CREATED_DUMPS[@]}" -gt 0 ]; then
    echo "Removing temporary local pg_dumps..."
    rm -f "${CREATED_DUMPS[@]}"
  fi
}
trap cleanup EXIT

dump_db dtrack-db dtrack dtrack
dump_db oscrat-db oscrat oscrat
dump_db gitea-db gitea gitea
dump_db hawkbit-db hawkbit hawkbit

echo "NOTE: Do not SIGKILL this script while services are quiesced (run 'docker compose up -d' if power is lost)."
for svc in "${STATEFUL_SERVICES[@]}"; do
  cid="$(docker compose --profile local-ca --profile gitea --profile ota --profile vpn --profile signing ps -q "$svc" 2>/dev/null || true)"
  if [ -n "$cid" ]; then
    echo "Quiescing $svc ..."
    docker stop "$cid" >/dev/null
    STOPPED_IDS+=("$cid")
  fi
done

echo "Running Restic backup to $RESTIC_REPOSITORY ..."
# Includes ./secrets (TOKEN_ENCRYPTION_KEY/NEXTAUTH_SECRET/etc.), .env, and config/
# encrypted inside Restic — ensure RESTIC_PASSWORD is escrowed off-box.
docker compose "${RESTIC_ARGS[@]}" restic backup \
  /src/pg_dumps /src/host-secrets /src/host-config /src/host-env \
  /src/seaweed /src/dtrack /src/step-ca /src/gitea /src/woodpecker \
  /src/hawkbit /src/headscale /src/openbao /src/box-sbom

if [ "${BACKUP_PRUNE:-false}" = "true" ]; then
  FORGET_ARGS=()
  for pair in "daily:BACKUP_KEEP_DAILY" "weekly:BACKUP_KEEP_WEEKLY" "monthly:BACKUP_KEEP_MONTHLY" "yearly:BACKUP_KEEP_YEARLY"; do
    unit="${pair%%:*}"
    var="${pair#*:}"
    val="${!var:-}"
    if [ -n "$val" ]; then
      if ! [[ "$val" =~ ^[0-9]+$ ]]; then
        echo "ERROR: $var must be a non-negative integer, got '$val'." >&2
        exit 1
      fi
      if [ "$val" -gt 0 ]; then
        FORGET_ARGS+=("--keep-${unit}" "$val")
      fi
    fi
  done
  if [ "${#FORGET_ARGS[@]}" -gt 0 ]; then
    echo "Applying Restic retention policy (${FORGET_ARGS[*]})..."
    docker compose "${RESTIC_ARGS[@]}" restic forget --prune "${FORGET_ARGS[@]}"
  fi
fi

echo "Verifying Restic repository integrity (${CHECK_SUBSET} data subset)..."
docker compose "${RESTIC_ARGS[@]}" restic check --read-data-subset="$CHECK_SUBSET"

if command -v crakit >/dev/null 2>&1; then
  BACKUP_SCHEME="external-mount"
  case "$RESTIC_REPOSITORY" in
    s3:*) BACKUP_SCHEME="s3" ;;
    sftp:*) BACKUP_SCHEME="sftp" ;;
    rest:*) BACKUP_SCHEME="rest" ;;
    rclone:*) BACKUP_SCHEME="rclone" ;;
    azure:*) BACKUP_SCHEME="azure" ;;
    gs:*) BACKUP_SCHEME="gs" ;;
    b2:*) BACKUP_SCHEME="b2" ;;
  esac
  DUMPED_DBS=""
  for f in "${CREATED_DUMPS[@]}"; do
    svc_name="$(basename "$f" | sed -E 's/-[0-9]{8}T[0-9]{6}Z\.dump$//')"
    DUMPED_DBS="${DUMPED_DBS:+${DUMPED_DBS},}${svc_name}"
  done
  crakit sync-oscrat \
    --backup-status ok \
    --backup-scheme "$BACKUP_SCHEME" \
    --backup-verified \
    --backup-dbs "$DUMPED_DBS" \
    --backup-detail "Automated host/backup.sh snapshot and 5% integrity check completed." \
    || echo "WARN: could not sync backup status to OSCRAT (non-fatal)." >&2
fi

echo "Backup complete."
