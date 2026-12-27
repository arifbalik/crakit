#!/usr/bin/env bash
# Idempotent DOCKER-USER firewall for crakit.
# - Preserves established/related traffic.
# - Allows intra-bridge traffic on crakit's internal: true networks (so Traefik->app
#   and app->DB work when Docker sends bridge frames through DOCKER-USER).
# - Restricts inbound Docker-forwarded ports on traefik_edge to TCP 80/443 (ALLOWED_EDGE_PORTS).
# - Blocks RFC1918, loopback, CGNAT, and cloud metadata (169.254.169.254) egress from
#   dtrack_egress and backup_egress (allow explicit internal targets via ALLOW_EGRESS_CIDRS).
# - Drops cross-bridge and unexpected inbound NEW packets (closes ufw bypass on accidental ports).
#
# Env (optional, e.g. /etc/crakit/firewall.env):
#   COMPOSE_PROJECT=crakit
#   ALLOWED_EDGE_PORTS="80 443"
#   ALLOW_EGRESS_CIDRS=""          # space-separated CIDRs (e.g. internal backup S3/SFTP server)
#   ALLOW_EGRESS_DNS=""            # space-separated DNS resolver IPs (UDP/TCP 53 only); unset = auto-detect host resolv.conf
#   EGRESS_NETWORKS="dtrack_egress backup_egress gitlab_internal"
#   INTERNAL_NETWORKS="edge_oscrat edge_grafana edge_dtrack_ui edge_dtrack_api edge_gitea edge_woodpecker edge_hawkbit edge_headscale edge_authelia dtrack_internal oscrat_internal archive_internal ca_internal gitea_internal hawkbit_internal obs_internal triage_internal signing_internal gitlab_internal"
#   AIRGAP=false                   # true = block ALL outbound from egress networks
set -euo pipefail

DRY_RUN=false
if [ "${1:-}" = "--dry-run" ]; then
  DRY_RUN=true
fi

COMPOSE_PROJECT="${COMPOSE_PROJECT:-crakit}"
ALLOWED_EDGE_PORTS="${ALLOWED_EDGE_PORTS:-80 443}"
ALLOW_EGRESS_CIDRS="${ALLOW_EGRESS_CIDRS:-}"
EGRESS_NETWORKS="${EGRESS_NETWORKS:-dtrack_egress backup_egress gitlab_internal}"
INTERNAL_NETWORKS="${INTERNAL_NETWORKS:-edge_oscrat edge_grafana edge_dtrack_ui edge_dtrack_api edge_gitea edge_woodpecker edge_hawkbit edge_headscale edge_authelia dtrack_internal oscrat_internal archive_internal ca_internal gitea_internal hawkbit_internal obs_internal triage_internal signing_internal gitlab_internal}"
AIRGAP="${AIRGAP:-false}"

detect_host_dns() {
  local f ns out=""
  for f in /etc/resolv.conf /run/systemd/resolve/resolv.conf; do
    [ -r "$f" ] || continue
    while read -r key ns _; do
      [ "$key" = "nameserver" ] || continue
      case "$ns" in
        127.*|::1|"") continue ;;
      esac
      if [[ "$ns" =~ ^[0-9a-fA-F:.]+$ ]]; then
        case " $out " in
          *" $ns "*) ;;
          *) out="${out:+${out} }${ns}" ;;
        esac
      fi
    done < "$f"
    [ -n "$out" ] && break
  done
  printf '%s' "$out"
}

if [ -z "${ALLOW_EGRESS_DNS+x}" ]; then
  ALLOW_EGRESS_DNS="$(detect_host_dns)"
fi

run_cmd() {
  if [ "$DRY_RUN" = "true" ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

if [ "$DRY_RUN" != "true" ] && [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Must run as root (or pass --dry-run)." >&2
  exit 1
fi

net_bridge() {
  local net_name="${COMPOSE_PROJECT}_$1"
  local id
  id="$(docker network inspect "$net_name" -f '{{.Id}}' 2>/dev/null || true)"
  if [ -z "$id" ]; then
    return 1
  fi
  printf 'br-%s' "${id:0:12}"
}

BLOCKED_V4_CIDRS=(
  "10.0.0.0/8"
  "172.16.0.0/12"
  "192.168.0.0/16"
  "169.254.0.0/16"
  "127.0.0.0/8"
  "100.64.0.0/10"
)

if ! command -v iptables >/dev/null 2>&1; then
  echo "ERROR: iptables not found." >&2
  exit 1
fi

if [ "$DRY_RUN" = "true" ] || iptables -nL DOCKER-USER >/dev/null 2>&1; then
  run_cmd iptables -F DOCKER-USER
  run_cmd iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN

  # Allow same-bridge traffic ONLY on crakit internal networks (never cross-bridge).
  for net in $INTERNAL_NETWORKS; do
    if br="$(net_bridge "$net")"; then
      run_cmd iptables -A DOCKER-USER -i "$br" -o "$br" -j RETURN
    fi
  done

  # Block outbound internal/metadata targets (or everything in AIRGAP mode) from egress networks.
  for net in $EGRESS_NETWORKS; do
    if br="$(net_bridge "$net")"; then
      if [ "$AIRGAP" = "true" ]; then
        run_cmd iptables -A DOCKER-USER -i "$br" -j DROP
      else
        for dns_ip in $ALLOW_EGRESS_DNS; do
          [[ "$dns_ip" == *:* ]] && continue
          run_cmd iptables -A DOCKER-USER -i "$br" -p udp --dport 53 -d "$dns_ip" -j RETURN
          run_cmd iptables -A DOCKER-USER -i "$br" -p tcp --dport 53 -d "$dns_ip" -j RETURN
        done
        for cidr in $ALLOW_EGRESS_CIDRS; do
          run_cmd iptables -A DOCKER-USER -i "$br" -d "$cidr" -j RETURN
        done
        for cidr in "${BLOCKED_V4_CIDRS[@]}"; do
          run_cmd iptables -A DOCKER-USER -i "$br" -d "$cidr" -j DROP
        done
        run_cmd iptables -A DOCKER-USER -i "$br" -j RETURN
      fi
    else
      echo "WARN: Docker network '${COMPOSE_PROJECT}_${net}' not found yet (re-run after 'docker compose up -d')." >&2
    fi
  done

  # Allow traefik_edge outbound replies/connections, restrict inbound to ALLOWED_EDGE_PORTS only.
  if traefik_br="$(net_bridge traefik_edge)"; then
    run_cmd iptables -A DOCKER-USER -i "$traefik_br" -j RETURN
    for port in $ALLOWED_EDGE_PORTS; do
      run_cmd iptables -A DOCKER-USER -o "$traefik_br" -p tcp -m conntrack --ctorigdstport "$port" --ctstate NEW -j RETURN
    done
    run_cmd iptables -A DOCKER-USER -o "$traefik_br" -j DROP
  else
    echo "WARN: Docker network '${COMPOSE_PROJECT}_traefik_edge' not found yet (re-run after 'docker compose up -d')." >&2
  fi

  # Default-drop any other cross-bridge or unsolicited NEW inbound packet to Docker bridges.
  run_cmd iptables -A DOCKER-USER -m conntrack --ctstate NEW -j DROP
  run_cmd iptables -A DOCKER-USER -j RETURN
else
  echo "ERROR: DOCKER-USER chain does not exist. Start docker.service first." >&2
  exit 1
fi

# Mirror rules on IPv6 if ip6tables + DOCKER-USER exist.
if command -v ip6tables >/dev/null 2>&1; then
  if [ "$DRY_RUN" = "true" ] || ip6tables -nL DOCKER-USER >/dev/null 2>&1; then
    run_cmd ip6tables -F DOCKER-USER
    run_cmd ip6tables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for net in $INTERNAL_NETWORKS; do
      if br="$(net_bridge "$net")"; then
        run_cmd ip6tables -A DOCKER-USER -i "$br" -o "$br" -j RETURN
      fi
    done
    for net in $EGRESS_NETWORKS; do
      if br="$(net_bridge "$net")"; then
        if [ "$AIRGAP" = "true" ]; then
          run_cmd ip6tables -A DOCKER-USER -i "$br" -j DROP
        else
          for dns_ip in $ALLOW_EGRESS_DNS; do
            [[ "$dns_ip" != *:* ]] && continue
            run_cmd ip6tables -A DOCKER-USER -i "$br" -p udp --dport 53 -d "$dns_ip" -j RETURN
            run_cmd ip6tables -A DOCKER-USER -i "$br" -p tcp --dport 53 -d "$dns_ip" -j RETURN
          done
          run_cmd ip6tables -A DOCKER-USER -i "$br" -d fc00::/7 -j DROP
          run_cmd ip6tables -A DOCKER-USER -i "$br" -d fe80::/10 -j DROP
          run_cmd ip6tables -A DOCKER-USER -i "$br" -d ::1/128 -j DROP
          run_cmd ip6tables -A DOCKER-USER -i "$br" -j RETURN
        fi
      fi
    done
    if traefik_br="$(net_bridge traefik_edge)"; then
      run_cmd ip6tables -A DOCKER-USER -i "$traefik_br" -j RETURN
      for port in $ALLOWED_EDGE_PORTS; do
        run_cmd ip6tables -A DOCKER-USER -o "$traefik_br" -p tcp -m conntrack --ctorigdstport "$port" --ctstate NEW -j RETURN
      done
      run_cmd ip6tables -A DOCKER-USER -o "$traefik_br" -j DROP
    fi
    run_cmd ip6tables -A DOCKER-USER -m conntrack --ctstate NEW -j DROP
    run_cmd ip6tables -A DOCKER-USER -j RETURN
  fi
fi

echo "DOCKER-USER firewall rules applied (dry_run=${DRY_RUN}, airgap=${AIRGAP})."
