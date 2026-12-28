# Host bootstrap (Debian 13 Trixie for `crakit`)

Hardens a minimal Debian 13 (Trixie) host for `crakit`: LUKS check, AppArmor, `sysctl`, core-dump disable,
unused filesystem and protocol blacklists, security-only unattended upgrades, persistent bounded
`journald`, `auditd` rules, `fail2ban` (systemd backend), hardened OpenSSH (opt-in), host `INPUT`
`nftables` table (opt-in), Docker daemon hardening, `DOCKER-USER` firewall, and a daily off-box backup
timer.

## Files

- `bootstrap-host.sh`: read-only audit (`--check`) and idempotent installer (`--apply`).
- `backup.sh`: logical `pg_dump` across active Postgres containers, quiesced volume snapshots, and
  encrypted off-box Restic backups of `./secrets`, `.env`, and `config/`. An empty `KEY=` line in the
  repo `.env` never clobbers a value already present in the environment, so a repository configured in
  `/etc/crakit/backup.env` (injected by `crakit-backup.service`) keeps working when the repo `.env`
  leaves `RESTIC_REPOSITORY=` empty. Non-empty `.env` values still win.
- `with-secrets.sh`: non-executing POSIX `KEY=VALUE` secret loader for container entrypoints.
- `99-crakit.conf`: `/etc/sysctl.d/99-crakit.conf` kernel and network hardening.
- `sshd-crakit.conf`: `/etc/ssh/sshd_config.d/99-crakit.conf` (key-only, no root, PQ-hybrid
  `mlkem768x25519-sha256` Kex, local tunnel only for `obs_internal`).
- `jail-crakit.local`: `/etc/fail2ban/jail.d/crakit.local` (`systemd` backend).
- `52crakit-unattended`: `/etc/apt/apt.conf.d/52crakit-unattended` (Debian security only, no reboot).
- `journald-crakit.conf`: `/etc/systemd/journald.conf.d/99-crakit.conf` (persistent, 1 GiB / 90d).
- `limits-crakit.conf`: `/etc/security/limits.d/99-crakit.conf` (core dumps disabled).
- `modprobe-crakit.conf`: `/etc/modprobe.d/crakit-blacklist.conf` (unused legacy FS and protocols).
- `crakit-input.nft.tmpl`: dedicated `inet cra_input` table (does not touch Docker `iptables-nft` rules).
- `daemon.json`: `/etc/docker/daemon.json` (`icc: false`, `live-restore`, `no-new-privileges`,
  `userland-proxy: false`, log rotation, `nofile` ulimit).
- `audit-crakit.rules`: `auditd` watches on `secrets/`, `.env`, `config/`, Compose, scripts,
  `daemon.json`, `docker.sock`, and `/etc/crakit/`.
- `apply-firewall.sh`: idempotent `DOCKER-USER` rules (`traefik_edge` inbound `80/443` only, intra-bridge
  only on `crakit` internal networks, RFC1918/loopback/CGNAT/`169.254.169.254` dropped on egress).
- `systemd/crakit-input-fw.service`: loads `inet cra_input` before Docker.
- `systemd/crakit-firewall.service`: reapplies `DOCKER-USER` after Docker restarts or reboots.
- `systemd/crakit-backup.{service,timer}`: daily encrypted off-box backup via `/etc/crakit/backup.env`.

## Quick start

One script installs Docker, Compose, Go, and Debian 13 hardening, builds `crakit`, initializes secrets and
TLS, starts the stack, bootstraps Dependency-Track, and applies the `DOCKER-USER` firewall:

```sh
# Lab / dev VM (skips LUKS check)
sudo ./host/bootstrap-host.sh --dev

# Production (LUKS required, enables host nftables INPUT firewall + auto SSH hardening)
sudo ./host/bootstrap-host.sh --domain cra.example.com --admin-cidrs "203.0.113.10/32"

# Read-only audit (no root required)
./host/bootstrap-host.sh --check
```

## Options (`bootstrap-host.sh`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--check` | non-root | Read-only audit of LUKS, host tools, and installed hardening files. |
| `--domain <domain>` | `cra.local` | Sets `CRA_DOMAIN` in `.env` before running `crakit setup`. |
| `--profiles <list>` | empty | Comma-separated optional profiles saved to `COMPOSE_PROFILES` (e.g., `ota,gitlab`). |
| `--crakit-dir <dir>` | repo root | Overrides the crakit checkout directory used for audit rules, backup unit, and setup. |
| `--admin-cidrs "<cidrs>"` | empty | Enables `inet cra_input` `nftables` firewall allowing SSH from these IPv4/IPv6 CIDRs. |
| `--ssh-port <port>` | `22` | SSH port opened in `inet cra_input` when `--admin-cidrs` is set. |
| `--dev` | off | Bypasses the LUKS check for dev/lab VMs (for unattended prod LUKS, bind to TPM2). |
| `--airgap` | off | Sets `AIRGAP=true` in `/etc/crakit/firewall.env` to block all container egress. |
| `--host-only` | off | Applies OS hardening and Docker setup without starting the Compose stack. |
| `-h`, `--help` | n/a | Prints usage and exits. |

For unattended LUKS reboots in production, use `systemd-cryptenroll --tpm2-device=auto` with Secure Boot.
Safe defaults applied automatically: SSH hardening activates whenever a non-root `~/.ssh/authorized_keys`
exists, and `crakit-backup.timer` activates once `/etc/crakit/backup.env` has `RESTIC_REPOSITORY` and
`RESTIC_PASSWORD` set (enforce immutability on the backup target via `rest-server --append-only` or S3
Object Lock).
