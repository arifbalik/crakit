# crakit Unified Playwright E2E Suite

This Playwright harness runs all end-to-end API, CLI, security, observability, profile, and real
browser UI tests for crakit. It runs locally (headless or `--headed`) against either a disposable
host-local Docker Compose stack or a remote live appliance, and is invoked directly by
`.github/workflows/e2e.yml` and `.github/workflows/e2e-profiles.yml`.

## Prerequisites

- Node.js 20 or newer (`npm ci`)
- Playwright Chromium (`npx playwright install chromium`), or set `CRA_CHROMIUM_BIN` to a local binary
- `certutil` (`libnss3-tools` on Debian/Ubuntu, `nss` on Arch) when using `CRA_CA_CERT` for strict TLS
  validation against an internal CA without modifying the host trust store

## Installation

```bash
cd tests/e2e
npm ci
npx playwright install chromium
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `CRA_DOMAIN` | `cra.local` | Base domain served by Traefik |
| `CRA_HOST_IP` | empty | Optional appliance IP passed via Chromium `--host-resolver-rules` and Node DNS lookup |
| `CRA_PROFILES` | `sso,observability` | Comma-separated active profiles (`oscrat`, `sso`, `observability`, `ota`, `gitea`, `gitlab`, `oscrat-worker`, `vpn`, `signing`, `backup`) |
| `CRA_CA_CERT` | `${CRAKIT_DIR}/secrets/tls/ca.crt` if present | PEM CA certificate trusted by Node HTTPS clients and an isolated Chromium NSS DB |
| `CRA_INSECURE_TLS` | `0` | Set to `1` only to bypass TLS verification during debugging; strict TLS is enforced by default |
| `CRA_CHROMIUM_BIN` | empty | Optional path to a system Chromium binary instead of the Playwright-managed build |
| `CRAKIT_DIR` | empty | Optional host-local crakit stack directory enabling CLI, Docker, internal-network, and backup checks; omit when testing remotely |
| `CRAKIT_BIN` | `crakit` | Path to the `crakit` binary used when `CRAKIT_DIR` is set |
| `COMPOSE_PROJECT_NAME` | `crakit` | Compose project name used to resolve internal network and volume names |
| `NODE_TOOL_IMAGE` | `node:22-bookworm-slim` | Container image used for internal-network probes when `CRAKIT_DIR` is set |
| `SSO_USER` | `admin` | Authelia username |
| `SSO_PASS_FILE` | `secrets/sso-admin.pass` | Path to file containing the Authelia password |
| `OSCRAT_EMAIL` | `admin@<CRA_DOMAIN>` | OSCRAT credentials login email |
| `OSCRAT_PASS_FILE` | `secrets/oscrat-admin.pass` | Path to file containing the OSCRAT password |
| `OSCRAT_TEAM_SLUG` | `cra-lab` | OSCRAT team slug to verify |
| `DTRACK_ADMIN_PASS_FILE` | `secrets/dtrack-admin.pass` | Path to Dependency-Track admin password |
| `DTRACK_API_KEY_FILE` | `secrets/dtrack-metrics.key` | Path to Dependency-Track automation API key |
| `INGEST_TOKEN_FILE` | `secrets/ingest.token` | Path to `/v1/release` bearer token |
| `TRIAGE_WEBHOOK_SECRET_FILE` | `secrets/triage-webhook.secret` | Path to triage webhook shared secret |
| `GRAFANA_ADMIN_PASS_FILE` | `secrets/grafana-admin.pass` | Path to Grafana admin password (used when SSO is disabled) |
| `HAWKBIT_PROPERTIES_FILE` | `secrets/hawkbit.properties` | Path to hawkBit credentials properties file |

Passwords and tokens are read from files only and are never passed on command-line arguments or printed
to logs. Authelia session state is stored in a `0700` per-user temporary directory (`0600` file) outside
the repository and outside `test-results/`.

## Running Against a Disposable Local Stack

```bash
cd tests/e2e
CRAKIT_DIR=/tmp/crakit-e2e-verify \
CRA_DOMAIN=cra.local \
CRA_HOST_IP=127.0.0.1 \
CRA_PROFILES=sso,observability \
npm run test:core
```

## Running Remotely Against a Live Appliance

When `CRAKIT_DIR` is unset, host-local CLI and Docker checks skip cleanly while all HTTPS API and
browser UI specs execute against the appliance:

```bash
cd tests/e2e
CRA_DOMAIN=example.internal \
CRA_HOST_IP=192.0.2.10 \
CRA_PROFILES=sso,ota,observability \
CRA_CA_CERT=/tmp/crakit-ca.crt \
SSO_PASS_FILE=/tmp/sso-admin.pass \
OSCRAT_PASS_FILE=/tmp/oscrat-admin.pass \
DTRACK_ADMIN_PASS_FILE=/tmp/dtrack-admin.pass \
DTRACK_API_KEY_FILE=/tmp/dtrack-metrics.key \
INGEST_TOKEN_FILE=/tmp/ingest.token \
TRIAGE_WEBHOOK_SECRET_FILE=/tmp/triage-webhook.secret \
npm test
```

## Specs and Projects

Core projects (`--project=authelia-sso --project=core`):

1. `tests/01-authelia-sso.spec.mjs`: Authelia OIDC discovery, JWKS, Traefik `authelia-auth` config,
   ForwardAuth redirect, portal login, and `storageState` persistence.
2. `tests/02-oscrat-ui.spec.mjs`: OSCRAT auto-bootstrapped admin and team verification, Authelia OIDC
   PKCE browser login, fresh-context credentials login, and team workspace rendering.
3. `tests/03-product-and-release.spec.mjs`: `crakit product add`, CI release ingest (`POST /v1/release`
   with CycloneDX SBOM and firmware), raw SPDX 2.3 to CycloneDX 1.6 conversion with unregistered product
   auto-creation, SeaweedFS SigV4 readback, OSCRAT attachments and Annex VII Release Evidence docs, and
   OSCRAT plus Dependency-Track UI verification.
4. `tests/04-webhook-triage.spec.mjs`: Live Dependency-Track v5 webhook delivery to `triage-bridge`,
   HMAC `GROUP_NEW_VULNERABLE_DEPENDENCY` fan-out, Art. 14 deadlines and drafts (`auto_submit: false`),
   signed `PROJECT_AUDIT_CHANGE` VEX status updates, authenticated `POST /v1/sync` and
   `POST /v1/sync/backup` (sanitized `TeamData` and backup retention docs), and OSCRAT API plus UI
   verification.
5. `tests/05-dtrack-ui.spec.mjs`: Dependency-Track `/api/v1/oidc/available` and browser OpenID Connect
   PKCE login to `/dashboard`.
6. `tests/06-observability.spec.mjs`: `crakit-exporter` metrics, Prometheus scrape, VictoriaMetrics and
   VictoriaLogs ingestion and queries, Grafana provisioned dashboard and live `/api/ds/query`, and
   Grafana browser UI via ForwardAuth.
7. `tests/07-security-negative.spec.mjs`: Unauthenticated and invalid token rejections, path traversal
   rejections, bad webhook token and HMAC rejections, replay `409`, internal network isolation,
   per-product `INGEST_TOKENS_FILE`, oversized `413` payloads, OSCRAT-down `pending_retry` recovery,
   and live `ALERT_WEBHOOK_URL` verification.

Optional profile projects (`--project=profile-<name>`):

- `tests/profile-ota.spec.mjs`: hawkBit artifact upload, distribution set, DDI polling, `ota-ddi` path
  isolation, `POST /v1/release` (`hawkbit_type=app`) fan-out, and hawkBit OIDC browser UI.
- `tests/profile-gitea.spec.mjs`: Gitea and Woodpecker server health, DB readiness, off-host
  `woodpecker-agent` enforcement, and Gitea browser UI.
- `tests/profile-gitlab.spec.mjs`: GitLab readiness, Traefik HTTPS route, `gitlab-runner` health, and
  GitLab sign-in browser UI.
- `tests/profile-oscrat-worker.spec.mjs`: `syft`, `grype`, and `oscap-report` jobs through
  `oscrat-jobrunner`.
- `tests/profile-vpn.spec.mjs`: Headscale `/health`, CLI, authenticated `/api/v1/user`, and blocked edge
  `/metrics`.
- `tests/profile-signing.spec.mjs`: OpenBao Transit KMS init/unseal, least-privilege `crakit-signer` and
  `crakit-key-admin` policies, `POST /v1/sign` (stream upload and SHA-256 digest) + `GET /v1/sign/keys/<key>`
  Ed25519 verification, `crakit sign` rotation/config lifecycle, and unauthenticated `401` checks.
- `tests/profile-backup.spec.mjs`: `host/backup.sh` off-box guard, encrypted backup, quiesced service
  restart, and Restic restore drill with SHA-256 and `pg_restore` verification.

Screenshots and Playwright traces are retained on failure under `tests/e2e/test-results/` and
`tests/e2e/playwright-report/`.
