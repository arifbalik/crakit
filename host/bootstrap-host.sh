#!/usr/bin/env bash
# Hardened Debian 13 (Trixie) host bootstrap for crakit (systemd).
# Safe by default: run --check for a read-only audit, or --apply as root to configure.
#
# Usage:
#   ./host/bootstrap-host.sh --check
#   sudo ./host/bootstrap-host.sh --dev
#   sudo ./host/bootstrap-host.sh --domain cra.example.com --admin-cidrs "203.0.113.10/32"
set -euo pipefail
umask 077

MODE="apply"
if [ "$(id -u)" -ne 0 ]; then
  MODE="check"
fi
CRAKIT_DIR=""
DOMAIN=""
PROFILES=""
HOST_ONLY=false
ALLOW_UNENCRYPTED_DEV=false
AIRGAP=false
ADMIN_CIDRS=""
SSH_PORT=22

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --dev|--allow-unencrypted-dev) ALLOW_UNENCRYPTED_DEV=true ;;
    --airgap) AIRGAP=true ;;
    --host-only) HOST_ONLY=true ;;
    --domain)
      shift
      DOMAIN="${1:?Missing value for --domain}"
      ;;
    --profiles)
      shift
      PROFILES="${1:?Missing value for --profiles}"
      ;;
    --admin-cidrs)
      shift
      ADMIN_CIDRS="${1:?Missing value for --admin-cidrs}"
      ;;
    --ssh-port)
      shift
      SSH_PORT="${1:?Missing value for --ssh-port}"
      ;;
    --crakit-dir)
      shift
      CRAKIT_DIR="${1:?Missing value for --crakit-dir}"
      ;;
    -h|--help)
      cat <<'EOF'
Usage:
  ./host/bootstrap-host.sh --check
  sudo ./host/bootstrap-host.sh [options]

Options:
  --check                   Read-only audit of LUKS, host tools, and hardening files.
  --domain <domain>         Set CRA_DOMAIN in .env (default: cra.local).
  --profiles <list>         Comma-separated optional profiles saved to COMPOSE_PROFILES (e.g. ota,gitlab).
  --admin-cidrs "<cidrs>"   Enable host nftables INPUT firewall allowing SSH from these IPv4/IPv6 CIDRs.
  --ssh-port <port>         SSH port opened in nftables when --admin-cidrs is set (default: 22).
  --dev                     Skip LUKS disk encryption check (dev/lab VMs only).
  --airgap                  Set AIRGAP=true in /etc/crakit/firewall.env (blocks all container egress).
  --host-only               Apply OS hardening and Docker setup without starting the Compose stack.
  -h, --help                Show this help and exit.

Automatic safe defaults during apply:
  - Installs Docker Engine, Compose, Go, and Debian 13 (Trixie) hardening packages automatically.
  - Hardens SSH automatically when a non-root ~/.ssh/authorized_keys exists (skipped otherwise).
  - Enables crakit-backup.timer automatically when /etc/crakit/backup.env is populated.
EOF
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then
  echo "ERROR: Invalid --ssh-port '$SSH_PORT'." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CRAKIT_DIR="${CRAKIT_DIR:-$REPO_DIR}"

check_luks() {
  if command -v lsblk >/dev/null 2>&1 && lsblk -no TYPE,FSTYPE 2>/dev/null | grep -Eq 'crypt|crypto_LUKS'; then
    echo "OK: LUKS/dm-crypt device detected."
    return 0
  fi
  if [ "$ALLOW_UNENCRYPTED_DEV" = "true" ]; then
    echo "WARN: No LUKS/dm-crypt detected (--allow-unencrypted-dev set; NOT for Stage-2 prod)." >&2
    return 0
  fi
  echo "FAIL: No LUKS/dm-crypt disk encryption detected." >&2
  echo "      Stage-2 requires host disk encryption (or pass --allow-unencrypted-dev for dev/lab)." >&2
  return 1
}

check_nonroot_ssh_key() {
  local user uid home shell
  while IFS=: read -r user _ uid _ _ home shell; do
    [ "$uid" -ge 1000 ] && [ "$uid" -lt 65534 ] || continue
    case "$shell" in
      */nologin|*/false|"") continue ;;
    esac
    if [ -s "${home}/.ssh/authorized_keys" ]; then
      echo "OK: Found SSH authorized_keys for non-root user '${user}'."
      return 0
    fi
  done < /etc/passwd
  return 1
}

check_tools() {
  local missing=()
  local check_path="${PATH}:/usr/sbin:/sbin"
  for tool in docker jq openssl iptables nft auditctl sysctl; do
    if ! PATH="$check_path" command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "MISSING tools: ${missing[*]}"
  else
    echo "OK: Core host tools present."
  fi
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    echo "OK: $(docker compose version)"
  else
    echo "MISSING: docker compose plugin"
  fi
  if [ -r /sys/module/apparmor/parameters/enabled ] && [ "$(cat /sys/module/apparmor/parameters/enabled)" = "Y" ]; then
    echo "OK: AppArmor enabled in kernel."
  else
    echo "WARN: AppArmor is not active in the kernel."
  fi
  for opt in cosign syft; do
    if command -v "$opt" >/dev/null 2>&1; then
      echo "OK: $opt present."
    else
      echo "WARN: $opt not installed."
    fi
  done
}

check_files() {
  for f in \
    /etc/sysctl.d/99-crakit.conf \
    /etc/docker/daemon.json \
    /etc/audit/rules.d/crakit.rules \
    /etc/apt/apt.conf.d/52crakit-unattended \
    /etc/systemd/journald.conf.d/99-crakit.conf \
    /etc/security/limits.d/99-crakit.conf \
    /etc/modprobe.d/crakit-blacklist.conf \
    /etc/fail2ban/jail.d/crakit.local \
    /etc/ssh/sshd_config.d/99-crakit.conf \
    /etc/nftables.d/crakit-input.nft \
    /usr/local/sbin/crakit-apply-firewall.sh \
    /etc/systemd/system/crakit-input-fw.service \
    /etc/systemd/system/crakit-firewall.service \
    /etc/systemd/system/crakit-backup.service \
    /etc/systemd/system/crakit-backup.timer \
    /etc/systemd/system/crakit-backup-agent.service; do
    if [ -e "$f" ]; then
      echo "OK: $f installed."
    else
      echo "MISSING: $f"
    fi
  done
}

if [ "$MODE" = "check" ]; then
  echo "=== crakit Debian host check (dir: ${CRAKIT_DIR}) ==="
  check_luks || true
  check_tools
  check_files
  echo
  echo "LUKS unattended reboot note:"
  echo "  - Default: manual console passphrase on reboot (strongest)."
  echo "  - Unattended option: bind LUKS to TPM2 (systemd-cryptenroll --tpm2-device=auto)"
  echo "    with Secure Boot enabled and PCR policy matching your bootloader."
  exit 0
fi

# --- APPLY MODE ---
if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: --apply must be run as root." >&2
  exit 1
fi

check_luks

if ! command -v apt-get >/dev/null 2>&1; then
  echo "ERROR: --apply requires Debian 13 (Trixie)." >&2
  exit 1
fi
if [ ! -r /etc/os-release ] || ! grep -Eq '^ID=debian$' /etc/os-release || ! grep -Eq '^(VERSION_CODENAME=trixie|VERSION_ID="?13"?)$' /etc/os-release; then
  echo "ERROR: crakit host bootstrap requires Debian 13 (Trixie)." >&2
  exit 1
fi

echo "Installing Debian hardening packages, Docker, and Go..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates curl jq openssl iptables nftables \
  apparmor apparmor-utils auditd audispd-plugins \
  unattended-upgrades fail2ban

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends docker.io docker-cli docker-compose || \
    apt-get install -y --no-install-recommends docker.io docker-compose-plugin
fi
systemctl enable --now docker

if [ "$HOST_ONLY" != "true" ] && ! command -v crakit >/dev/null 2>&1 && ! command -v go >/dev/null 2>&1; then
  apt-get install -y --no-install-recommends golang-go
fi

if ! systemd-detect-virt --container --quiet 2>/dev/null && [ -z "$(swapon --show --noheadings 2>/dev/null || true)" ]; then
  AVAIL_KB=$(df -Pk / | awk 'NR==2 {print $4}')
  if [ "${AVAIL_KB:-0}" -ge 20971520 ] && [ ! -e /swapfile ]; then
    echo "Configuring 4 GiB swapfile..."
    (fallocate -l 4G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=4096 status=none) && \
      chmod 0600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile && \
      { grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab; } || \
      echo "WARN: Could not enable /swapfile." >&2
  fi
fi

echo "Enabling AppArmor..."
systemctl enable --now apparmor

echo "Configuring Debian security-only unattended upgrades..."
install -m 0644 "${SCRIPT_DIR}/52crakit-unattended" /etc/apt/apt.conf.d/52crakit-unattended
dpkg-reconfigure -f noninteractive unattended-upgrades || true

echo "Installing kernel/sysctl/limits/modprobe hardening..."
install -m 0644 "${SCRIPT_DIR}/99-crakit.conf" /etc/sysctl.d/99-crakit.conf
sysctl --system >/dev/null
install -m 0644 "${SCRIPT_DIR}/limits-crakit.conf" /etc/security/limits.d/99-crakit.conf
install -m 0644 "${SCRIPT_DIR}/modprobe-crakit.conf" /etc/modprobe.d/crakit-blacklist.conf

echo "Configuring persistent, bounded systemd-journald..."
install -d -m 0755 /etc/systemd/journald.conf.d
install -m 0644 "${SCRIPT_DIR}/journald-crakit.conf" /etc/systemd/journald.conf.d/99-crakit.conf
systemctl restart systemd-journald

echo "Configuring fail2ban (systemd backend)..."
install -d -m 0755 /etc/fail2ban/jail.d
install -m 0644 "${SCRIPT_DIR}/jail-crakit.local" /etc/fail2ban/jail.d/crakit.local
systemctl enable --now fail2ban
systemctl reload fail2ban || systemctl restart fail2ban

echo "Installing Docker daemon hardening..."
install -d -m 0755 /etc/docker
if [ -f /etc/docker/daemon.json ] && ! cmp -s "${SCRIPT_DIR}/daemon.json" /etc/docker/daemon.json; then
  cp -a /etc/docker/daemon.json "/etc/docker/daemon.json.bak.$(date -u +%Y%m%dT%H%M%SZ)"
  echo "Backed up existing /etc/docker/daemon.json"
fi
install -m 0644 "${SCRIPT_DIR}/daemon.json" /etc/docker/daemon.json
if systemctl is-active --quiet docker; then
  echo "Restarting docker to apply /etc/docker/daemon.json..."
  systemctl restart docker
fi

echo "Installing auditd rules for ${CRAKIT_DIR}..."
sed "s|/opt/crakit|${CRAKIT_DIR}|g" "${SCRIPT_DIR}/audit-crakit.rules" > /etc/audit/rules.d/crakit.rules
chmod 0640 /etc/audit/rules.d/crakit.rules
systemctl enable --now auditd
augenrules --load || auditctl -R /etc/audit/rules.d/crakit.rules

if check_nonroot_ssh_key; then
  install -d -m 0755 /etc/ssh/sshd_config.d
  install -m 0644 "${SCRIPT_DIR}/sshd-crakit.conf" /etc/ssh/sshd_config.d/99-crakit.conf
  if ! sshd -t; then
    rm -f /etc/ssh/sshd_config.d/99-crakit.conf
    echo "ERROR: sshd -t failed; reverted 99-crakit.conf." >&2
    exit 1
  fi
  systemctl reload ssh 2>/dev/null || systemctl reload sshd
  echo "Applied SSH hardening (/etc/ssh/sshd_config.d/99-crakit.conf)."
else
  echo "WARN: Skipping SSH hardening — no non-root user with ~/.ssh/authorized_keys found." >&2
fi

if [ -n "$ADMIN_CIDRS" ]; then
  SSH_RULES=""
  for cidr in $ADMIN_CIDRS; do
    if [[ "$cidr" == *:* ]]; then
      [[ "$cidr" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]] || { echo "ERROR: Invalid IPv6 CIDR '$cidr'." >&2; exit 2; }
      SSH_RULES+="    ip6 saddr ${cidr} tcp dport ${SSH_PORT} accept\n"
    else
      [[ "$cidr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || { echo "ERROR: Invalid IPv4 CIDR '$cidr'." >&2; exit 2; }
      SSH_RULES+="    ip saddr ${cidr} tcp dport ${SSH_PORT} accept\n"
    fi
  done
  install -d -m 0750 /etc/nftables.d
  {
    printf 'table inet cra_input\n'
    printf 'delete table inet cra_input\n'
    awk -v rules="$SSH_RULES" '{ if ($0 ~ /__ADMIN_SSH_RULES__/) printf "%s", rules; else print }' "${SCRIPT_DIR}/crakit-input.nft.tmpl"
  } > /etc/nftables.d/crakit-input.nft
  chmod 0640 /etc/nftables.d/crakit-input.nft
  nft -c -f /etc/nftables.d/crakit-input.nft
  install -m 0644 "${SCRIPT_DIR}/systemd/crakit-input-fw.service" /etc/systemd/system/crakit-input-fw.service
  systemctl daemon-reload
  systemctl enable --now crakit-input-fw.service
  echo "Enabled host INPUT nftables table (inet cra_input) for SSH port ${SSH_PORT}."
fi

echo "Installing /etc/crakit config directory..."
install -d -m 0700 /etc/crakit
if [ ! -f /etc/crakit/firewall.env ]; then
  cat > /etc/crakit/firewall.env <<EOF
COMPOSE_PROJECT=crakit
ALLOWED_EDGE_PORTS="80 443"
ALLOW_EGRESS_CIDRS=""
EGRESS_NETWORKS="dtrack_egress backup_egress gitlab_internal"
AIRGAP=${AIRGAP}
EOF
  chmod 0600 /etc/crakit/firewall.env
elif [ "$AIRGAP" = "true" ]; then
  sed -i 's/^AIRGAP=.*/AIRGAP=true/' /etc/crakit/firewall.env
fi
if [ ! -f /etc/crakit/backup.env ]; then
  cat > /etc/crakit/backup.env <<'EOF'
# Populate before enabling crakit-backup.timer. Keep an off-box escrow copy of RESTIC_PASSWORD.
RESTIC_REPOSITORY=
RESTIC_PASSWORD=
EOF
  chmod 0600 /etc/crakit/backup.env
fi

echo "Installing DOCKER-USER firewall script & systemd units..."
install -m 0750 "${SCRIPT_DIR}/apply-firewall.sh" /usr/local/sbin/crakit-apply-firewall.sh
install -m 0644 "${SCRIPT_DIR}/systemd/crakit-firewall.service" /etc/systemd/system/crakit-firewall.service
sed "s|__CRAKIT_DIR__|${CRAKIT_DIR}|g" "${SCRIPT_DIR}/systemd/crakit-backup.service" > /etc/systemd/system/crakit-backup.service
chmod 0644 /etc/systemd/system/crakit-backup.service
install -m 0644 "${SCRIPT_DIR}/systemd/crakit-backup.timer" /etc/systemd/system/crakit-backup.timer
sed "s|__CRAKIT_DIR__|${CRAKIT_DIR}|g" "${SCRIPT_DIR}/systemd/crakit-backup-agent.service" > /etc/systemd/system/crakit-backup-agent.service
chmod 0644 /etc/systemd/system/crakit-backup-agent.service

systemctl daemon-reload
systemctl enable crakit-firewall.service
systemctl enable crakit-backup-agent.service
if systemctl is-active --quiet docker; then
  systemctl restart crakit-firewall.service || true
fi

if grep -Eq '^RESTIC_REPOSITORY=.+' /etc/crakit/backup.env && grep -Eq '^RESTIC_PASSWORD=.+' /etc/crakit/backup.env; then
  systemctl enable --now crakit-backup.timer
  echo "Enabled crakit-backup.timer."
fi

if [ "$HOST_ONLY" != "true" ]; then
  echo "Building and installing crakit to /usr/local/bin/crakit..."
  (
    cd "${CRAKIT_DIR}"
    if ! command -v crakit >/dev/null 2>&1; then
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/crakit ./cmd/crakit
      chmod 0755 /usr/local/bin/crakit
    fi
    SETUP_ARGS=(setup --non-interactive)
    if [ -n "$DOMAIN" ]; then
      SETUP_ARGS+=(--domain "$DOMAIN")
    fi
    if [ -n "$PROFILES" ]; then
      SETUP_ARGS+=(--profiles "$PROFILES")
    fi
    CRAKIT_DIR="${CRAKIT_DIR}" crakit "${SETUP_ARGS[@]}"
  )
  echo "Re-applying DOCKER-USER firewall for active Compose bridge networks..."
  /usr/local/sbin/crakit-apply-firewall.sh
  systemctl restart crakit-backup-agent.service || true
fi

echo
echo "Bootstrap complete. Run 'crakit doctor' to verify host and stack health."
