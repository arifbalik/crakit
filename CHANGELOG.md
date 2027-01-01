# Changelog

All notable changes to crakit are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Initial pre-1.0 public baseline preparation.

### Added

- Single zero-dependency Go binary (`cmd/crakit`, `internal/cli`, `internal/compliance`,
  `internal/triage`, `internal/exporter`) packaged in a `FROM scratch` container (`Dockerfile`) for
  setup, config rendering, doctor/check validation, product onboarding, native CRA compliance
  management and dossier verification, SBOM validation, OpenVEX to CycloneDX VEX conversion,
  Prometheus metrics, and the `triage-bridge` HTTP service.
- Native CRA compliance engine embedded in `triage-bridge` (`https://compliance.<domain>`,
  `/compliance/` and `/api/v1/compliance/*`) with embedded Apache-2.0 manufacturer and Annex VII
  requirement catalogs, fail-closed Annex V Full and Annex VI Simplified EU DoC PDF generation,
  compliance assessment PDFs, standalone OpenVEX v0.2.0 export, ENISA SRP 3-stage Article 14 drafts
  (`auto_submit: false`), signed Annex VII technical documentation dossier ZIP packaging, and CLI
  helpers (`crakit dossier build`, `crakit dossier verify`, `crakit sbom check`).
- Hardened Docker Compose stack (`docker-compose.yml`) with `core` (Traefik, Dependency-Track,
  SeaweedFS, `triage-bridge` with embedded CRA compliance UI) and opt-in profiles (`local-ca`,
  `oscrat`, `oscrat-worker`, `ota`, `signing`, `gitea`, `gitlab`, `observability`, `vpn`, `sso`,
  `backup`).
- Per-service `internal: true` proxy bridges (`edge_*`), isolated per-app `postgres:16-alpine` containers
  and networks, explicit `dtrack_egress` and `backup_egress`, and `ca_internal`.
- Debian 13 (Trixie) host hardening suite under `host/`: AppArmor, `auditd`, `fail2ban`, `sysctl`,
  bounded persistent `journald`, core-dump disable, module blacklist, security-only unattended upgrades,
  PQ-hybrid OpenSSH (`mlkem768x25519-sha256`), `inet cra_input`, `DOCKER-USER` (`host/apply-firewall.sh`),
  `host/bootstrap-host.sh`, `host/backup.sh`, and `host/with-secrets.sh`.
- `triage-bridge` (`crakit serve`) in `core` for `/v1/release` CI multipart ingest (streaming uploads to
  temp disk with SHA-256 digests), Dependency-Track webhook verification (`X-Triage-Token`, HMAC
  `X-Signature-256`, or DT v5 `X-Webhook-Signature`), DT v4 (`NEW_VULNERABILITY`,
  `NEW_VULNERABLE_DEPENDENCY`) and DT v5 (`GROUP_NEW_VULNERABILITY`,
  `GROUP_NEW_VULNERABLE_DEPENDENCY`) payload parsing (`subject.project` and `subject.affectedProjects`,
  `subject.vulnerability` and `subject.vulnerabilities`, `cvssv3` and `cvssV3BaseScore`, and `isKev`),
  replay protection, CVE/GHSA/OSV/RUSTSEC/PYSEC support, Article 14 human-review drafts
  (`auto_submit: false`), OSCRAT sync with session caching and durable retry queue, per-product ingest
  tokens, and optional deadline alert webhooks.
- `crakit bootstrap-dtrack` for idempotent first-boot Dependency-Track `admin`/`admin` password rotation
  and API key provisioning, plus optional `--acronym`, `--type`, and `--category` flags on
  `crakit product add` for OSCRAT required product fields.
- `.github/workflows/publish-images.yml` to build and publish `linux/amd64` `crakit`, `oscrat-frontend`
  (Matomo disabled), and `oscrat-jobrunner` pinned to `UnicisTech/OSCRAT@c2e4eeb` to GHCR, with keyless
  Cosign signing on public repositories or when opted in via `sign_on_private` (upstream
  `Dockerfile.jobrunner` installs `syft` unpinned).
- `.github/workflows/e2e.yml` for end-to-end CI booting `core` with `step-ca`, Dependency-Track `5.2.3`,
  OSCRAT migrations and bootstrap, `crakit product add`, 2 MiB streaming `/v1/release`, DT v5 webhooks
  into OSCRAT, and `crakit-exporter` checks.
- Architecture, DNS/TLS, triage, license, air-gap, and provisioning documentation under `docs/`, plus
  `AGENTS.md`, `CONTRIBUTING.md`, `SECURITY.md`, and GitHub Actions CI.

### Changed

- Moved `oscrat-frontend` and `oscrat-db` out of `core` into the optional `--profile oscrat` profile
  and upgraded SPDX-to-CycloneDX conversion on `/v1/release` to CycloneDX 1.6 with `bom-ref` and
  `dependencies` aligned with BSI TR-03183-2.
- Migrated Dependency-Track to `5.2.3` (`dependencytrack/apiserver:5.2.3` and
  `dependencytrack/frontend:5.2.3`) using `DT_*` environment variables, embedded Postgres queues, search,
  cache, and metrics, management port `:9000`, and `dtrack-db` default `2g` (`4g` recommended for
  production). Existing v4 deployments require offline `dependencytrack/v4-migrator:5.2.3` before
  booting v5.
- Updated `crakit setup` to provision `CRAKIT_TRIAGE_WEBHOOK_SECRET` via `POST /api/v2/secrets` (`PATCH`
  on `409`), match `extensionName: "webhook"`, configure `destinationUrl` with secret-ref
  `authHeaderValue`, and restart `triage-bridge` and `crakit-exporter` once a new API key is minted.
- Pinned all 19 upstream container images in `docker-compose.yml` to verified `@sha256:` digests
  (`oscrat-frontend`, `oscrat-jobrunner`, and `crakit` remain `:local` until published to GHCR).
- Replaced shell-sourcing in `host/with-secrets.sh` and `host/backup.sh` with strict non-executing
  `KEY=VALUE` parsers.
- Enabled Traefik TLS 1.2+ AEAD ciphers, `aliasHeadersStrategy: delete`, rate and body caps, telemetry
  off, and redacted JSON access logs.
- Split hawkBit routes (`ota.*` behind `admin-allowlist`, `ota-ddi.*` for devices) and added TLS
  `ci-grpc.*` routing for off-host Woodpecker agents.
- Removed `Admin` from SeaweedFS IAM credentials and configured `oscrat-frontend` to run as non-root
  UID `1000:1000` with `tmpfs` and resource limits.

### Fixed

- `host/backup.sh` no longer lets an empty `KEY=` line in the repo `.env` clobber a value already
  present in the environment, so `RESTIC_REPOSITORY` and `RESTIC_PASSWORD` configured in
  `/etc/crakit/backup.env` (injected by `crakit-backup.service` via `EnvironmentFile`) are no longer
  overwritten when the repo `.env` leaves `RESTIC_REPOSITORY=` empty. Non-empty `.env` values still win.
