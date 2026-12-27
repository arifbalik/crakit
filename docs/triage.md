# Triage bridge and CI release ingest

`crakit serve` (`internal/triage/server.go`) is a small, zero-dependency Go HTTP server that runs inside
a `FROM scratch` container. It sits between your CI pipelines, Dependency-Track, SeaweedFS, hawkBit, and
OSCRAT so client repos do not have to carry custom upload scripts or talk to internal services directly.

It handles three flows:

1. Receiving Dependency-Track vulnerability webhooks (`/webhook/dtrack`), verifying `X-Triage-Token`,
   HMAC `X-Signature-256`, or Dependency-Track v5 `X-Webhook-Signature`, rejecting replays, parsing both
   v4 (`NEW_VULNERABILITY`, `NEW_VULNERABLE_DEPENDENCY`) and v5 (`GROUP_NEW_VULNERABILITY`,
   `GROUP_NEW_VULNERABLE_DEPENDENCY`) payloads, writing human-review draft files for KEV or actively
   exploited advisories (`auto_submit` is always `false`), supporting CVE, GHSA, OSV, RUSTSEC, and PYSEC
   identifiers, fanning out across `subject.project` and `subject.affectedProjects`, and syncing matching
   vulnerability records to OSCRAT with session caching and a durable retry queue (`pending_retry`).
2. Accepting a single `multipart/form-data` release upload from CI (`/v1/release`), streaming files to
   temp disk with SHA-256 digests, and fanning them out internally to Dependency-Track, SeaweedFS, and
   hawkBit.
3. Proxying generic artifact or digest signing requests (`/v1/sign` and `/v1/sign/keys/<key>`) to the
   isolated OpenBao Transit KMS (`--profile signing`) using a separate Bearer token and least-privilege
   OpenBao signer policy. See [signing.md](signing.md) for the full signing API contract.

## Configuration

The server reads its settings from environment variables and fails fast at startup if a required secret
is missing:

- `TRIAGE_WEBHOOK_SECRET_FILE` (required): shared secret for `/webhook/dtrack` (`X-Triage-Token`, HMAC
  `X-Signature-256`, or DT v5 `X-Webhook-Signature`) and `X-Triage-Token` on `/deadlines`.
- `TRIAGE_BIND` and `TRIAGE_PORT`: listen address, defaulting to `0.0.0.0:8090`.
- `TRIAGE_STATE_DIR`: directory for `state.json`, `pending_retry` queue state, and `drafts/*.json`,
  defaulting to `/data`.
- `INGEST_TOKEN_FILE`: global Bearer token file authorizing `POST /v1/release`
  (`/run/secrets/ingest_token`).
- `INGEST_TOKENS_FILE`: optional per-product token map (`product=token` lines) so CI pipelines can be
  scoped to individual products.
- `SIGN_TOKEN_FILE`: global Bearer token file authorizing `POST /v1/sign` and `GET /v1/sign/keys/<key>`
  (`/run/secrets/sign_token`).
- `SIGN_TOKENS_FILE`: optional per-key token map (`key=token` lines) scoping signing tokens to individual
  OpenBao Transit keys.
- `OPENBAO_URL` and `OPENBAO_TOKEN_FILE`: OpenBao Transit endpoint on `signing_internal` and scoped
  least-privilege signer token (`/run/secrets/openbao_signer_token`).
- `ALERT_WEBHOOK_URL`: optional outbound webhook URL for Article 14 deadline timer notifications
  (advisory alerts only; `auto_submit` remains `false`).
- `DT_URL` and `DT_API_KEY_FILE`: Dependency-Track API URL and key for `/v1/release` SBOM uploads.
- `S3_ENDPOINT`, `S3_BUCKET`, `SEAWEED_S3_CONFIG_FILE`: internal SeaweedFS S3 settings for archiving
  release files.
- `HAWKBIT_URL` and `HAWKBIT_PROPS_FILE`: hawkBit URL and credentials for publishing firmware artifacts
  and distribution sets.
- `OSCRAT_API_URL`, `OSCRAT_TEAM_SLUG`, `OSCRAT_AUTH_EMAIL`, `OSCRAT_AUTH_PASSWORD_FILE`: OSCRAT base URL
  and NextAuth credentials used to look up products, create missing versions, and post vulnerabilities
  (sessions are cached and transient failures are queued in `pending_retry`).
- `OSCRAT_API_TOKEN_FILE`: optional Bearer token used only if you point `OSCRAT_API_URL` at a custom
  webhook receiver without `OSCRAT_TEAM_SLUG`.

## HTTP endpoints

- `GET /health` returns `200 {"status": "ok"}`.
- `GET /deadlines` requires `X-Triage-Token` matching the webhook secret and returns tracked KEV or
  actively exploited incidents with their 24h, 72h, and 14d Article 14 deadlines.
- `POST /webhook/dtrack` accepts `X-Triage-Token` (configured by `crakit setup`),
  `X-Signature-256: sha256=<hex>`, or Dependency-Track v5 `X-Webhook-Signature` over the raw body (1 MiB
  limit), enforces idempotency on `event_id` and `nonce` (`409` on replay), parses both DT v4
  (`NEW_VULNERABILITY`, `NEW_VULNERABLE_DEPENDENCY`) and DT v5 (`GROUP_NEW_VULNERABILITY`,
  `GROUP_NEW_VULNERABLE_DEPENDENCY`) schemas including `subject.project` and `subject.affectedProjects`,
  `subject.vulnerability` and `subject.vulnerabilities`, `cvssv3` and `cvssV3BaseScore`, and `isKev`,
  supports CVE, GHSA, OSV, RUSTSEC, and PYSEC advisories, writes a draft JSON file for KEV or actively
  exploited advisories, and forwards findings to OSCRAT (retrying via `pending_retry` if OSCRAT is
  temporarily unavailable).
- `POST /v1/release` is routed through Traefik at `https://ingest.<domain>/v1/release` (100 MiB limit;
  returns HTTP `413` when exceeded). It requires `Authorization: Bearer <token>` (global or per-product
  via `INGEST_TOKENS_FILE`), accepts multipart fields `product`, `version`, optional `vendor`, optional
  `hawkbit_type` (`os` default, or `app` for Zephyr/application `bApp` updates), plus single or multiple
  `sbom` (CycloneDX JSON/XML, or raw SPDX 2.2/2.3 tag-value/JSON files which are automatically merged
  and converted to CycloneDX 1.5 for Dependency-Track while archiving the original SPDX files in
  SeaweedFS), `firmware`, `signature`, and `artifact` files (preserving relative folder paths such as
  `boot/u-boot.bin` while rejecting `..` traversal), streams uploads to `/tmp` rather than buffering in
  RAM, and returns `sha256` digests for all archived artifacts.
- `POST /v1/sign` and `GET /v1/sign/keys/<key>` are routed separately through Traefik at
  `https://sign.<domain>/v1/sign` and require `Authorization: Bearer <sign_token>`. Both single-item and
  multi-file/folder batch signing are supported. See [signing.md](signing.md) and the reusable GitHub
  Actions in `actions/sign` and `actions/release`.

## Setup and product onboarding

- `crakit setup` provisions `CRAKIT_TRIAGE_WEBHOOK_SECRET` in Dependency-Track v5 via
  `POST /api/v2/secrets` (`PATCH` on `409`), matches the webhook publisher by `extensionName: "webhook"`,
  configures `destinationUrl` with a secret-ref `authHeaderValue`, and restarts `triage-bridge` and
  `crakit-exporter` once a new API key is minted.
- `crakit product add <slug> [--name "Display Name"] [--acronym ...] [--type ...] [--category ...]`
  creates the Dependency-Track parent project and the OSCRAT product (optional `--acronym`, `--type`, and
  `--category` populate OSCRAT required fields).

## Tests

```sh
go test -race -v ./internal/triage
```

End-to-end verification in `.github/workflows/e2e.yml` boots `core` with `step-ca` and Dependency-Track
`5.2.3`, runs OSCRAT migrations and bootstrap, and exercises `crakit product add`, 2 MiB streaming
`/v1/release` uploads, DT v5 webhooks into OSCRAT, and `crakit-exporter` metrics.
