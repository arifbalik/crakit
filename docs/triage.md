# Triage bridge and CI release ingest

`crakit serve` (`internal/triage/server.go`) is a zero-dependency Go HTTP server running in a
`FROM scratch` container (`triage-bridge`). It mediates between CI pipelines, Dependency-Track,
SeaweedFS, hawkBit, OpenBao, the embedded native CRA compliance store, and optional OSCRAT
(`--profile oscrat`) so product repositories do not talk to internal services directly.

It handles four flows:

1. Dependency-Track vulnerability and audit webhooks (`/webhook/dtrack`), Article 14 deadline
   tracking, draft generation, native compliance store updates, and optional OSCRAT synchronization
   (vulnerabilities, VEX updates, incidents, and CRA deadline tasks).
2. Single-request release ingestion (`/v1/release`), streaming uploads to temporary disk with SHA-256
   digests and fanning them out to Dependency-Track, SeaweedFS, the native compliance store, optional
   hawkBit, and optional OSCRAT.
3. Generic artifact and digest signing (`/v1/sign` and `/v1/sign/keys/<key>`) proxied to OpenBao
   Transit KMS (`--profile signing`). See [signing.md](signing.md) for the full signing API.
4. Native CRA compliance web UI and dossier API (`/compliance/` and `/api/v1/compliance/*`),
   generating EU Declarations of Conformity, Annex VII dossiers, OpenVEX, and ENISA SRP drafts.

## Environment variables

The server fails fast at startup if a required secret is missing.

| Variable | Purpose |
| :--- | :--- |
| `TRIAGE_WEBHOOK_SECRET_FILE` | Required shared secret for `/webhook/dtrack` and `X-Triage-Token` on `/deadlines` |
| `TRIAGE_BIND`, `TRIAGE_PORT` | Listen address (default `0.0.0.0:8090`) |
| `TRIAGE_STATE_DIR` | Directory for `state.json`, `pending_retry`, and `drafts/*.json` (default `/data`) |
| `INGEST_TOKEN_FILE` | Global Bearer token file for `POST /v1/release` (`/run/secrets/ingest_token`) |
| `INGEST_TOKENS_FILE` | Optional per-product `product=token` map scoping CI pipelines to specific products |
| `SIGN_TOKEN_FILE` | Global Bearer token file for `/v1/sign` and `/v1/sign/keys/<key>` (`/run/secrets/sign_token`) |
| `SIGN_TOKENS_FILE` | Optional per-key `key=token` map scoping signing tokens to specific OpenBao keys |
| `OPENBAO_URL`, `OPENBAO_TOKEN_FILE` | OpenBao Transit URL on `signing_internal` and scoped signer token (`/run/secrets/openbao_signer_token`) |
| `ALERT_WEBHOOK_URL` | Optional outbound webhook URL for Article 14 deadline timer alerts (`auto_submit` stays `false`) |
| `DT_URL`, `DT_API_KEY_FILE` | Dependency-Track API URL and API key for `/v1/release` SBOM uploads |
| `S3_ENDPOINT`, `S3_BUCKET`, `SEAWEED_S3_CONFIG_FILE` | Internal SeaweedFS S3 settings for release archiving |
| `HAWKBIT_URL`, `HAWKBIT_PROPS_FILE` | hawkBit URL and credentials for firmware upload and distribution set creation |
| `OSCRAT_API_URL`, `OSCRAT_TEAM_SLUG`, `OSCRAT_AUTH_EMAIL`, `OSCRAT_AUTH_PASSWORD_FILE` | OSCRAT URL and NextAuth credentials for bootstrap, product/version creation, and compliance sync |
| `OSCRAT_SYNC_INTERVAL` | Periodic Dependency-Track and hawkBit sync interval into OSCRAT (default `15m`, `0` to disable) |
| `OSCRAT_API_TOKEN_FILE` | Optional Bearer token used only when pointing `OSCRAT_API_URL` at a custom webhook receiver without `OSCRAT_TEAM_SLUG` |
| `SSO_ENABLED` | When `true`, trusts Traefik/Authelia ForwardAuth `Remote-User` headers on `/api/v1/compliance/*` |
| `CRAKIT_DTRACK_UI_URL`, `CRAKIT_HAWKBIT_UI_URL` | Optional deep-link URLs shown in the embedded CRA Compliance UI header |
| `CRAKIT_DOSSIER_SIGN_KEY` | Optional OpenBao Transit key name used to cryptographically sign Annex VII dossier manifests |

## HTTP endpoints

### `GET /health`

Returns `200 {"status": "ok"}`.

### `GET /deadlines`

Requires `X-Triage-Token` matching `TRIAGE_WEBHOOK_SECRET_FILE`. Returns tracked KEV or actively
exploited incidents with their 24h early warning, 72h notification, and 14d final report Article 14
deadlines.

### `POST /webhook/dtrack`

Receives vulnerability webhooks from Dependency-Track (1 MiB body limit):

- Auth: accepts `X-Triage-Token` (configured by `crakit setup`), HMAC `X-Signature-256: sha256=<hex>`,
  or Dependency-Track v5 `X-Webhook-Signature` over the raw request body.
- Replay protection: rejects duplicate `event_id` and `nonce` pairs with HTTP `409`.
- Schemas: parses Dependency-Track v4 (`NEW_VULNERABILITY`, `NEW_VULNERABLE_DEPENDENCY`) and v5
  (`GROUP_NEW_VULNERABILITY`, `GROUP_NEW_VULNERABLE_DEPENDENCY`, `PROJECT_AUDIT_CHANGE`,
  `GROUP_PROJECT_AUDIT_CHANGE`) payloads, including `subject.project`, `subject.affectedProjects`,
  `subject.vulnerability`, `subject.vulnerabilities`, `cvssv3`, `cvssV3BaseScore`, and `isKev`.
  Supports CVE, GHSA, OSV, RUSTSEC, and PYSEC identifiers.
- Triage and sync: writes human-review draft JSON files for KEV or actively exploited advisories
  (`auto_submit` is always `false`), sends optional alerts to `ALERT_WEBHOOK_URL`, and forwards
  findings, VEX audit updates, CRA Article 14 incidents, and 24h/72h/14d deadline tasks to OSCRAT
  with session caching and a durable `pending_retry` queue.

### `POST /v1/release`

Routed through Traefik at `https://ingest.<domain>/v1/release` with a 100 MiB body limit (returns
HTTP `413` when exceeded) and `Authorization: Bearer <token>` auth (global or per-product via
`INGEST_TOKENS_FILE`).

Accepts `multipart/form-data`:

- Form fields: `product`, `version`, optional `vendor`, optional `hawkbit_type` (`os` default, or
  `app` for Zephyr or application `bApp` updates), optional repository and CI context
  (`repository_url` / `repo_url`, `git_ref`, `git_ref_type`, `git_branch`, `git_tag`, `commit_sha` /
  `git_sha`, `ci_workflow`, `ci_run_id`, `ci_run_url`), and optional OSCRAT product/version metadata
  (`product_name`, `product_acronym` / `acronym`, `product_type`, `product_category`,
  `product_description` / `description`, `release_date`, `support_end_date`). Invalid
  `product_type`, `product_category`, or `support_end_date` values fail with HTTP `400`.
- Files: single or multiple `sbom`, `firmware`, `signature`, `config_scan` (OpenSCAP ARF/XCCDF/OVAL
  XML), and `artifact` parts. Relative folder paths (such as `boot/u-boot.bin`) are preserved; `..`
  path traversal is rejected.
- SBOM handling: accepts CycloneDX JSON/XML or raw SPDX 2.2/2.3 tag-value/JSON files. Raw SPDX files
  are merged and converted to CycloneDX 1.6 (with `bom-ref` and `dependencies` aligned with BSI
  TR-03183-2) for Dependency-Track while the original SPDX files are archived unmodified in
  SeaweedFS. When OSCRAT is configured, CycloneDX JSON SBOMs (including SPDX conversions) are also
  converted to CycloneDX 1.5 XML for OSCRAT `SbomReport` import (`FILE_IMPORT_SBOM`).
- Fan-out: streams uploads to `/tmp` rather than buffering in RAM, computes SHA-256 digests for all
  archived files, uploads SBOMs to Dependency-Track (grouped under the parent product), archives files
  in SeaweedFS, records the release and SBOM check metadata in the native compliance store, creates a
  hawkBit Distribution Set when `firmware` is present, and (when `--profile oscrat` is enabled)
  populates OSCRAT with enriched product and version records, `SbomReport` imports,
  `OscratRepository` metadata, optional `ConfigurationScanReport` imports, SBOM and manifest
  attachments, signing key metadata, and Annex VII release evidence docs.

### `POST /v1/sync` and `POST /v1/sync/backup`

Require `X-Triage-Token` matching `TRIAGE_WEBHOOK_SECRET_FILE`. `POST /v1/sync` runs an on-demand
sync of Dependency-Track findings/VEX and hawkBit rollout history into OSCRAT (when configured).
`POST /v1/sync/backup` records sanitized backup verification metadata in the native compliance store
and, when configured, in OSCRAT (called automatically by `host/backup.sh`).

### `POST /v1/sign` and `GET /v1/sign/keys/<key>`

Routed through Traefik at `https://sign.<domain>/v1/sign` with `Authorization: Bearer <sign_token>`.
Supports single-item and multi-file or folder batch signing. See [signing.md](signing.md) and the
reusable GitHub Actions under `actions/sign` and `actions/release`.

### Native CRA Compliance UI and Dossier API (`/compliance/`, `/api/v1/compliance/*`)

Routed through Traefik at `https://compliance.<domain>` (restricted by `admin-allowlist`,
`strip-sso-headers`, and optional Authelia ForwardAuth). Auth accepts `X-Triage-Token`,
`Authorization: Bearer <triage_webhook_secret>`, or Authelia `Remote-User` when `SSO_ENABLED=true`.

- Releases ingested via `POST /v1/release`, Dependency-Track webhooks via `POST /webhook/dtrack`,
  and backup status via `POST /v1/sync/backup` populate `<TRIAGE_STATE_DIR>/compliance/` directly.
- Generates fail-closed Annex V Full EU DoC PDFs (`doc/full.pdf?final=true`), Annex VI Simplified
  EU DoC PDFs (`doc/simplified.pdf?final=true`), CRA role and Annex VII compliance assessment PDFs,
  standalone OpenVEX v0.2.0 (`vex.json`), ENISA SRP 3-stage Article 14 drafts (`srp.json`, `srp.md`,
  `srp.pdf`, `auto_submit: false`), and signed Annex VII technical documentation dossiers
  (`dossier.zip`).
- CLI helpers: `crakit dossier build`, `crakit dossier verify <dossier.zip> [--pubkey pub.pem]`,
  and `crakit sbom check <sbom.json>` (BSI TR-03183-2 v2.1.0+ checks).

## Setup and product onboarding

`crakit setup` creates `.env` and `./secrets/`, renders Traefik, Headscale, Authelia, and Grafana
configs, mints a local TLS certificate if none is supplied, starts the stack, rotates
Dependency-Track's default admin password, and mints the automation API key. When `--profile oscrat`
is active, it also sets `OSCRAT_API_URL`, runs OSCRAT migrations, and bootstraps the initial OSCRAT
admin user and default team (`OSCRAT_TEAM_SLUG`). It then provisions `CRAKIT_TRIAGE_WEBHOOK_SECRET`
in Dependency-Track v5 via `POST /api/v2/secrets` (`PATCH` on `409`), matches the webhook publisher
by `extensionName: "webhook"`, sets `destinationUrl` with a secret-ref `authHeaderValue`, and
restarts `triage-bridge` and `crakit-exporter`.

Additional onboarding and sync commands:

```sh
crakit bootstrap-oscrat         # Idempotently create the OSCRAT admin user and default team
crakit sync-oscrat              # Sync Dependency-Track and hawkBit state into OSCRAT on demand
crakit product add <slug> [--name "Display Name"] [--acronym ...] [--type ...] [--category ...]
```

`crakit product add` creates the parent project in Dependency-Track, ensures the OSCRAT team and
product exist (optional `--acronym`, `--type`, and `--category` populate OSCRAT required fields), and
prints the CI upload snippet. Products and versions are also auto-created on first CI release ingest
or vulnerability webhook if not pre-registered.

## Tests

Run unit tests locally:

```sh
go test -race -v ./internal/triage ./internal/compliance
```

End-to-end verification in `.github/workflows/e2e.yml` boots `core` with `local-ca` (`step-ca`),
Dependency-Track `5.2.3`, and the optional `oscrat`, `sso`, and `observability` profiles, exercising
`crakit product add`, 2 MiB streaming `/v1/release` uploads, DT v5 webhooks, and `crakit-exporter`
metrics.
