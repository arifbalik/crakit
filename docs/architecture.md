# Architecture

`crakit` runs as a self-healing Docker Compose stack on a LUKS-encrypted Debian 13 (Trixie) host
(`linux/amd64` and `linux/arm64`). Core services (`Traefik`, `Dependency-Track`, `OSCRAT`, `SeaweedFS`,
and `triage-bridge`) use pinned container images, per-service Docker secrets, and isolated internal
networks. Optional profiles follow the same isolation model unless noted below.

## Data flow

```mermaid
flowchart LR
  SRC["External CI / GitHub Actions"] -->|POST /v1/sign| TB["triage-bridge<br/>(crakit serve, FROM scratch)"]
  SRC -->|POST /v1/release| TB
  TB -->|Transit sign (signing_internal)| BAO["OpenBao Transit KMS<br/>(signing profile)"]
  TB -->|SPDX / CycloneDX| DT["Dependency-Track 5.2.3<br/>(isolated dtrack-db)"]
  TB -->|archive + SHA-256| S3["SeaweedFS S3<br/>(archive_internal, non-Admin IAM)"]
  TB -->|firmware + dist set| HB["hawkBit 1.2.2 OTA<br/>(ota profile)"]
  DT -->|webhook: token / HMAC / DT v5| TB
  TB -->|Art. 14 drafts + vuln sync| OSCRAT["OSCRAT UI<br/>(UID 1000, isolated oscrat-db)"]
  OSCRAT -->|OpenVEX| DT
  TLS["Customer TLS cert<br/>(or local-ca / Cloudflare Tunnel)"] --> TR["Traefik<br/>(traefik_edge, no docker.sock,<br/>JSON redacted logs)"]
  SEC["Per-service Docker secrets<br/>(./secrets/ 0700 + host LUKS)"] -.->|only own secret| DT
  SEC -.->|only own secret| OSCRAT
  SEC -.->|only own secret| S3
  TR -->|edge_dtrack_* internal:true| DT
  TR -->|edge_oscrat internal:true| OSCRAT
  TR -->|triage_internal| TB
  DT -.->|dtrack_egress, RFC1918 dropped| FEEDS["NVD / OSV / ENISA & CISA KEV / EPSS"]
```

## Services and profiles

Subdomains resolve under `https://<subdomain>.<domain>` (configured via `CRA_DOMAIN`). Enable optional
profiles by setting `COMPOSE_PROFILES` in `.env` or passing `--profiles` to `crakit setup` or
`host/bootstrap-host.sh`. Each relational database runs in its own isolated `postgres:16-alpine`
container.

| Component | Profile | Subdomain / Access | Networks | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Host hardening (`host/`) | host | SSH (`ADMIN_CIDRS`) | `inet cra_input`, `DOCKER-USER` | AppArmor, `auditd`, `fail2ban`, PQ-hybrid SSH, sysctl |
| Traefik | `core` | Ports 80 and 443 | `traefik_edge`, `edge_*` | Static routing, no `docker.sock`, redacted JSON logs |
| Dependency-Track `5.2.3` + `dtrack-db` | `core` | `sbom`, `sbom-api` | `edge_dtrack_*`, `dtrack_internal`, `dtrack_egress` | `DT_*` env vars, embedded Postgres queues/search/cache/metrics, `:9000` mgmt, `2g` default DB (`4g` prod); mirrors NVD, ENISA EU KEV, CISA KEV, OSV, EPSS |
| OSCRAT + `oscrat-db` | `core` | `oscrat` | `edge_oscrat`, `oscrat_internal` | Non-root UID `1000:1000`, `oscrat_env` secret; local NextAuth login plus Authelia OIDC SSO when `--profile sso` is enabled |
| SeaweedFS S3 | `core` | Internal only | `archive_internal` | Non-Admin IAM (`seaweed_s3_config`); stores SBOMs, firmware, and signatures |
| `triage-bridge` (`crakit serve`) | `core` | `admin`, `ingest`, `sign` | `triage_internal`, `edge_*`, `archive_internal`, `signing_internal` | `FROM scratch`, `128m` default limit, `/tmp` streaming, retry queue, scoped tokens, alert webhook, embedded admin web UI (`admin-allowlist` + Authelia SSO or `secrets/admin-ui.pass`) |
| `step-ca` | `local-ca` | Internal only | `ca_internal` | Lab and air-gap TLS CA; uses `step_ca_init_password` secret |
| `oscrat-jobrunner` | `oscrat-worker` | Internal only | `oscrat_internal` | Background `syft`, `grype`, and `oscap-report` worker with scoped env secret |
| Gitea (+ `gitea-db`), Woodpecker Server | `gitea` | `git`, `ci`, `ci-grpc` | `edge_gitea`, `edge_woodpecker`, `gitea_internal` | Lightweight Git and CI; run `woodpecker-agent` off-host over `ci-grpc` |
| GitLab CE, GitLab Runner | `gitlab` | `git` | `edge_gitlab`, `gitlab_internal` | Conflicts with `gitea`; `gitlab-ce` is `linux/amd64` only; lab runner mounts `docker.sock` |
| hawkBit `1.2.2` (+ `hawkbit-db`, `hawkbit-ui`) | `ota` | `ota-ui`, `ota`, `ota-ddi` | `edge_hawkbit`, `hawkbit_internal` | Fleet rollouts and device DDI API; multi-arch `amd64` and `arm64` |
| OpenBao (`2.7.4`) | `signing` | Via `sign` only | `signing_internal` | Isolated Transit KMS (`raft` storage, stdout audit) with non-exportable keys |
| Prometheus, `crakit-exporter`, Grafana, VictoriaMetrics, VictoriaLogs | `observability` | `https://<domain>`, `grafana` | `obs_internal`, `edge_grafana`, `edge_*` | Live dashboards, metrics, and log retention; collectors and TSDBs are internal only |
| Headscale | `vpn` | `vpn` | `edge_headscale` | WireGuard mesh for remote ops and runners; metrics on `127.0.0.1:9090`; off in air-gap |
| Authelia (`4.39.28`) | `sso` | `auth` | `edge_authelia` | Login `admin` / `secrets/sso-admin.pass`; ForwardAuth (Grafana, Gitea) and OIDC (Dependency-Track, hawkBit, OSCRAT) |
| Restic (`host/backup.sh`, `crakit-backup-agent`) | `backup` | Internal only (managed via `admin` UI Unix socket) | `backup_egress` | Encrypted off-box backups (use Object Lock / WORM targets for immutability); host backup agent exposes typed RPC over `data/run/backup-agent.sock` without exposing `RESTIC_PASSWORD` or `docker.sock` to containers |

## Sizing

Requires Debian 13 (Trixie) on `linux/amd64` or `linux/arm64` (`gitlab-ce` is `linux/amd64` only).

| Profile set | vCPU | RAM | Swap | Disk (SSD) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core` + `ota` + `signing` + `sso` + `observability` + `vpn` | 4 | 8 GiB | 4 GiB | 40 to 60 GiB | Verified on Raspberry Pi 5 (`arm64`, 8 GiB RAM, 64 GB SD/SSD) and x86_64 VMs |
| Full stack (`core` + Git/CI + hawkBit) | 4 to 6 | 12 to 16 GiB | 4 to 8 GiB | 60 to 80 GiB | Uses about 7 GiB RAM and 21 GiB disk at idle |
| Full stack + in-VM firmware builds | 8 (16 rec) | 16 GiB (32 rec) | 8 GiB | 150 to 200 GiB | Run heavy firmware or Linux builds on external CI runners instead |

In production, keep `crakit` on a dedicated 4 to 8 vCPU, 8 to 16 GiB RAM host and run heavy builds on
external runners (GitHub Actions, GitLab Runner, or Woodpecker agents over Headscale VPN).

## Security boundaries

1. Only Traefik binds host ports `80` and `443`. SeaweedFS, Prometheus, VictoriaMetrics, VictoriaLogs,
   `step-ca`, OpenBao, and the Traefik dashboard have no public routes and no host ports.
2. Traefik never mounts `docker.sock`; routes come from rendered static files
   (`config/traefik/dynamic.yml.tmpl`). Keep `woodpecker-agent` on a separate host or VM. In the
   optional `gitlab` profile, `gitlab-runner` mounts `docker.sock` for lab use; move runners off-host
   in production.
3. Each proxied app sits on its own `edge_*` (`internal: true`) bridge. Traefik attaches to all
   `edge_*` bridges, while `crakit-exporter` and `triage-bridge` attach only to the bridges needed for
   scraping, release fan-out, and webhooks. Each database sits on a dedicated `*_internal`
   (`internal: true`) network, except `gitlab_internal` which needs egress so `gitlab-runner` can pull
   job images. `step-ca` uses `ca_internal`, and `restic` uses `backup_egress` only.
4. `host/apply-firewall.sh` enforces `DOCKER-USER` (inbound `80/443` only, intra-bridge only on
   internal networks, and RFC1918, loopback, CGNAT, and `169.254.169.254` dropped on egress).
   `inet cra_input` limits host SSH to `ADMIN_CIDRS` with key-only PQ-hybrid key exchange.
5. Core and most optional services run with `no-new-privileges:true`, `cap_drop: [ALL]` (plus minimal
   documented `cap_add`), `pids_limit: 512`, `mem_limit` and `cpus` caps, log rotation, and
   `read_only: true` with `tmpfs` where compatible. `oscrat-frontend` runs as UID `1000:1000`.
   `gitlab` and `gitlab-runner` omit `*hardening` and `cap_drop`.
6. `./secrets/` is mode `0700` on a LUKS-encrypted disk, and `tls.key` is `0400`.
   `host/with-secrets.sh` parses `KEY=VALUE` files without executing them. `step-ca` reads
   `step_ca_init_password` for both CA key and provisioner initialization.
7. Customer-supplied TLS certs at `./secrets/tls/{tls.crt,tls.key}` are the production default.
   Traefik enforces TLS 1.2+ AEAD ciphers, `aliasHeadersStrategy: delete`, rate and body caps, and
   redacted JSON access logs.
8. `host/backup.sh` runs logical `pg_dump` on active Postgres containers, quiesces non-PG stateful
   services (with a `trap` to restart them on exit), backs up `./secrets/`, `.env`, `config/`, and
   volumes (including `openbao_data`) encrypted off-box, runs `restic check --read-data-subset=5%`, and
   deletes temp `.dump` files immediately. Use `--allow-local-dev` only for local or loopback dev
   testing. Retain snapshots for at least 5 years with an escrowed `RESTIC_PASSWORD` and quarterly
   restore drills.
9. All 22 upstream and published project images in `docker-compose.yml` are pinned to verified
   `@sha256:` digests (`oscrat-frontend`, `oscrat-jobrunner`, `hawkbit-update-server`, `hawkbit-ui`,
   and `crakit` are built multi-arch for `linux/amd64` and `linux/arm64`). Only `gitlab-ce` is
   `linux/amd64` only. Air-gapped sites pull and save images on their own staging PC so the publisher
   does not redistribute GPL or AGPL layers.
10. Private signing keys never enter external CI runners. Use `--profile signing` for automated OpenBao
    Transit signing (with `crakit sign` key rotation and optional PKCS#11 HSM auto-unseal), or keep
    production root keys offline. See [signing.md](signing.md) and [provisioning.md](provisioning.md).
11. ENISA Article 14 filings stay human-in-the-loop (`auto_submit: false`). Legal responsibility
    remains with the manufacturer.

## Production checklist

1. Publish `crakit`, `oscrat-frontend`, and `oscrat-jobrunner` via
   `.github/workflows/publish-images.yml` (keyless Cosign runs on public repos or with
   `sign_on_private`) and pin `CRAKIT_IMAGE` to its GHCR `@sha256:` digest.
2. Deploy on a LUKS-encrypted host (document TPM2 PCR vs. manual console unlock), point
   `RESTIC_REPOSITORY` at an append-only or Object Lock / WORM target, and run a full `pg_restore`
   drill.
3. Forward structured logs from Traefik, apps, Postgres, and `auditd` into `victorialogs` or an
   external immutable SIEM.
4. Run `crakit setup` (or `crakit bootstrap-dtrack`) to rotate Dependency-Track's default `admin`
   password, enable SMTP with `CONFIRM_EMAIL=true` or disable open signup on `oscrat-frontend`, and
   enable SSO and MFA.
5. For existing Dependency-Track v4 installations, run offline `dependencytrack/v4-migrator:5.2.3`
   before booting `5.2.3`.
6. Run `.github/workflows/e2e.yml` to verify `core` with `step-ca`, Dependency-Track `5.2.3`, OSCRAT
   migrations and bootstrap, `crakit product add`, 2 MiB streaming `/v1/release`, DT v5 webhooks into
   OSCRAT, and `crakit-exporter` metrics.
