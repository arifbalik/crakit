# Architecture

## Design rule

Ship a self-healing Docker Compose appliance (`core`: Traefik, Dependency-Track, OSCRAT, SeaweedFS,
`crakit-exporter`, and `triage-bridge`) backed by pinned registry pulls, a single
static Go binary (`crakit`), and per-service Docker secrets on a LUKS-encrypted Debian 13 (Trixie) host.
Optional profiles follow the same isolation model unless noted below.

## Core data flow

```mermaid
flowchart LR
  SRC["Embedded Firmware / Linux CI<br/>or GitHub Actions"] -->|POST /v1/sign| TB["triage-bridge<br/>(crakit serve, FROM scratch)"]
  SRC -->|POST /v1/release| TB
  TB -->|Transit sign (signing_internal)| BAO["OpenBao Transit KMS<br/>(optional signing profile)"]
  TB -->|SPDX / CycloneDX| DT["Dependency-Track<br/>(isolated dtrack-db)"]
  TB -->|archive + SHA-256| S3["SeaweedFS S3<br/>(archive_internal, non-Admin IAM)"]
  TB -->|firmware + dist set| HB["hawkBit OTA<br/>(optional ota profile)"]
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
  DT -.->|dtrack_egress, RFC1918 dropped| FEEDS["NVD / OSV / KEV"]
```

## Layers and profiles

| Layer | Component | Profile | Network | Notes |
|---|---|---|---|---|
| Host hardening | Debian 13 (Trixie) + `host/` | host | `inet cra_input`, `DOCKER-USER` | AppArmor, `auditd`, `fail2ban`, PQ SSH, sysctl |
| Reverse proxy / TLS | Traefik (MIT) | `core` | `traefik_edge`, `edge_*` | Static routing, no `docker.sock`, redacted JSON logs |
| SBOM / CVE / KEV | Dependency-Track + `dtrack-db` | `core` | `edge_dtrack_*`, `dtrack_internal`, `dtrack_egress` | Isolated `postgres:16-alpine` (`2g` default, `4g` prod); `5.2.3` (`DT_*` env, embedded Postgres queues, `:9000` mgmt) |
| CRA workflow UI | OSCRAT + `oscrat-db` | `core` | `edge_oscrat`, `oscrat_internal` | Non-root UID `1000:1000`; `oscrat_env` secret |
| Artifact archive | SeaweedFS S3 (Apache-2.0) | `core` | `archive_internal` | Internal-only, non-Admin IAM (`seaweed_s3_config`) |
| Internal TLS CA | `step-ca` (Apache-2.0) | `local-ca` | `ca_internal` | Dev/lab fallback; `step_ca_init_password` secret |
| OSCRAT worker | `oscrat-jobrunner` | `oscrat-worker` | `oscrat_internal` | `syft`/`grype`/`oscap-report`; scoped env secret |
| Lightweight Git/CI | Gitea (+ `gitea-db`), Woodpecker | `gitea` | `edge_gitea`, `edge_woodpecker`, `gitea_internal` | Off-host `woodpecker-agent` via `ci-grpc` |
| GitLab CE + Runner | `gitlab`, `gitlab-runner` | `gitlab` | `edge_gitlab`, `gitlab_internal` | Conflicts with `gitea`; `gitlab-ce` is `linux/amd64`-only; runner mounts `docker.sock` |
| OTA fleet rollout | hawkBit, `hawkbit-db`, `hawkbit-ui` | `ota` | `edge_hawkbit`, `hawkbit_internal` | Admin `ota.*` and device `ota-ddi.*`; multi-arch `amd64` and `arm64` |
| Generic signing KMS | OpenBao (`openbao/openbao:2.7.4`) | `signing` | `signing_internal` | Isolated Transit KMS (`raft` storage, stdout audit); exposed only via `sign.*` `/v1/sign` |
| Metrics exporter | `crakit-exporter` | `core` | `obs_internal`, `edge_*` | Exports CRA metrics from Dependency-Track, hawkBit, and triage |
| Observability stack | Prometheus, Grafana, VictoriaMetrics, VictoriaLogs | `observability` | `obs_internal`, `edge_grafana` | Dashboards at `https://grafana.<domain>`; VictoriaMetrics/Logs internal-only |
| Remote ops mesh | Headscale (BSD-3-Clause) | `vpn` | `edge_headscale` | Opt-in; metrics on `127.0.0.1:9090`; off in air-gap |
| Single sign-on | Authelia (Apache-2.0) | `sso` | `edge_authelia` | SSO portal at `auth.*`; ForwardAuth (Grafana, Gitea) and OIDC (Dependency-Track, hawkBit) |
| Encrypted backup | Restic + `host/backup.sh` | `backup` | `backup_egress` | Logical `pg_dump`, quiesced volumes (including `openbao_data`), `./secrets` |
| Triage, ingest, sign | `triage-bridge` (`FROM scratch`) | `core` | `triage_internal`, `edge_*`, `archive_internal`, `signing_internal` | `128m` default limit, `/tmp` streaming, retry queue, scoped ingest/sign tokens, alert webhook |

## Hard security boundaries

1. Only Traefik binds `80/443`. SeaweedFS, Prometheus, VictoriaMetrics, VictoriaLogs, `step-ca`, and the
   Traefik dashboard have no Traefik routes and no host ports.
2. There is no `docker.sock` mount on Traefik. Routing is static from `config/traefik/dynamic.yml.tmpl`.
   `woodpecker-agent` must run on a separate host or VM, never alongside `core`. In the optional `gitlab`
   profile, `gitlab-runner` mounts `docker.sock` for lab use; move runners off-host in production.
3. Each proxied app sits on its own `edge_*` (`internal: true`) bridge. Traefik attaches to all `edge_*`
   bridges, while `crakit-exporter` and `triage-bridge` also attach to specific `edge_*` networks needed
   to scrape metrics and forward releases or webhooks. Each DB runs in its own `postgres:16-alpine`
   container on a dedicated `*_internal` (`internal: true`) network, except `gitlab_internal` which omits
   `internal: true` so `gitlab-runner` can pull job images. `step-ca` uses `ca_internal`; `restic` uses
   `backup_egress` only.
4. `host/apply-firewall.sh` enforces `DOCKER-USER` (inbound `80/443` only, intra-bridge only on `crakit`
   internal networks, RFC1918, loopback, CGNAT, and `169.254.169.254` dropped on egress).
   `inet cra_input` restricts host SSH to `ADMIN_CIDRS` with key-only PQ-hybrid Kex.
5. Core and most optional services run with `no-new-privileges:true`, `cap_drop: [ALL]` (plus minimal
   documented `cap_add`), `pids_limit: 512`, `mem_limit`/`cpus` defaults, log rotation, and `read_only:
   true` plus `tmpfs` where compatible. `oscrat-frontend` runs as non-root UID `1000:1000`. The optional
   `gitlab` and `gitlab-runner` services omit `*hardening` and `cap_drop`, and `gitlab-runner` mounts
   `docker.sock`.
6. Host `./secrets/` is mode `0700` on a LUKS-encrypted disk, and `tls.key` is `0400`.
   `host/with-secrets.sh` uses a non-executing POSIX `KEY=VALUE` parser. `step-ca` reads
   `step_ca_init_password` for both CA key and provisioner initialization.
7. Customer-supplied DNS/TLS certs at `./secrets/tls/{tls.crt,tls.key}` are the Stage-2 default. Traefik
   enforces TLS 1.2+ AEAD ciphers, `aliasHeadersStrategy: delete`, rate/body caps, and redacted JSON access
   logs.
8. `host/backup.sh` runs logical `pg_dump` on active Postgres containers, quiesces non-PG stateful
   services (`trap` restarts on exit), backs up `./secrets/`, `.env`, and `config/` encrypted off-box,
   runs `restic check --read-data-subset=5%`, and deletes temp `.dump` files immediately. Keep snapshots
   at least 5 years with an escrowed `RESTIC_PASSWORD` and quarterly restore drills.
9. All 20 upstream container images in `docker-compose.yml` are pinned to verified `@sha256:` digests;
   `oscrat-frontend`, `oscrat-jobrunner`, `hawkbit`, `hawkbit-ui`, and `crakit` are published as
   multi-arch (`linux/amd64` + `linux/arm64`) images. Only `gitlab-ce` remains `linux/amd64`-only.
   Air-gapped customers pull and save images on their own connected staging PC so the publisher does not
   redistribute GPL or AGPL layers.
10. Private signing keys never enter external CI runners. Use the opt-in `signing` profile (OpenBao
    Transit KMS on `signing_internal` with non-exportable keys, audit logs, and separate `sign.token`) for
    automated release signing, or keep production root keys offline / inside a PKCS#11 HSM. See
    [signing.md](signing.md) and [provisioning.md](provisioning.md).
11. ENISA Art. 14 filings stay human-in-the-loop. Legal responsibility remains with the manufacturer;
    never auto-submit.

## Stage-2 release gate

1. Publish `linux/amd64` `crakit`, `oscrat-frontend` (Matomo off, UID `1000`), and `oscrat-jobrunner`
   (pinned to `UnicisTech/OSCRAT@c2e4eeb`; note upstream `Dockerfile.jobrunner` installs `syft`
   unpinned) via `.github/workflows/publish-images.yml` (keyless Cosign signing runs when public or
   opted in via `sign_on_private`), then pin their GHCR `@sha256:` digests in `docker-compose.yml`.
   All 19 upstream images are already pinned to verified `@sha256:` digests.
2. Deploy on a LUKS-encrypted VM (document TPM2 PCR vs. manual console unlock) with an append-only or
   Object Lock `RESTIC_REPOSITORY`, and run a full `pg_restore` drill.
3. Wire structured logs from Traefik, apps, Postgres, and `auditd` into `victorialogs` or an external
   immutable SIEM.
4. Run `crakit bootstrap-dtrack` to rotate Dependency-Track's default `admin`/`admin` password, enable
   SMTP with `CONFIRM_EMAIL=true` or disable open signup on `oscrat-frontend`, and configure SSO/MFA.
5. Dependency-Track runs `5.2.3` (`dependencytrack/apiserver:5.2.3` and
   `dependencytrack/frontend:5.2.3`) with `DT_*` environment variables, embedded Postgres queues, search,
   cache, and metrics, management port `:9000`, and `dtrack-db` default `2g` (`4g` recommended for
   production). Existing v4 deployments must run offline `dependencytrack/v4-migrator:5.2.3` before
   booting v5. Note `hawkbit`, `hawkbit-ui`, and `gitlab-ce` are `linux/amd64`-only.
6. End-to-end CI (`.github/workflows/e2e.yml`) verifies `core` with `step-ca`, Dependency-Track `5.2.3`,
   OSCRAT migrations and bootstrap, `crakit product add`, 2 MiB streaming `/v1/release`, DT v5 webhooks
   into OSCRAT, and `crakit-exporter` metrics.
