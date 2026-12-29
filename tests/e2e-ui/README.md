# crakit Browser UI E2E Harness

This Playwright (Chromium) test suite exercises real browser user flows across the crakit web UIs:
Authelia SSO login, OSCRAT OIDC PKCE and credentials login, Dependency-Track OIDC login, hawkBit OTA
OIDC login, and Grafana ForwardAuth pass-through.

## Prerequisites

- Node.js 20 or newer (`npm ci`)
- Playwright Chromium (`npx playwright install chromium`), or set `CRA_CHROMIUM_BIN` to a local binary
- `certutil` (`libnss3-tools` on Debian/Ubuntu, `nss` on Arch) when using `CRA_CA_CERT` for strict TLS
  validation against an internal CA without modifying the host trust store

## Installation

```bash
cd tests/e2e-ui
npm ci
npx playwright install chromium
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `CRA_DOMAIN` | `cra.local` | Base domain served by Traefik |
| `CRA_PROFILES` | `sso,observability` | Comma-separated active profiles (`sso`, `ota`, `observability`) |
| `SSO_USER` | `admin` | Authelia username |
| `SSO_PASS_FILE` | `../../secrets/sso-admin.pass` | Path to file containing the Authelia password |
| `OSCRAT_EMAIL` | `admin@<CRA_DOMAIN>` | OSCRAT credentials login email |
| `OSCRAT_PASS_FILE` | `../../secrets/oscrat-admin.pass` | Path to file containing the OSCRAT password |
| `OSCRAT_TEAM_SLUG` | `cra-lab` | OSCRAT team slug to verify after login |
| `CRA_HOST_IP` | empty | Optional appliance IP passed via Chromium `--host-resolver-rules` (no `/etc/hosts` edits needed) |
| `CRA_CA_CERT` | empty | Optional PEM CA certificate imported into a temporary NSS DB for strict TLS validation |
| `CRA_INSECURE_TLS` | `0` | Set to `1` only to bypass TLS verification during debugging; strict TLS is enforced by default |
| `CRA_CHROMIUM_BIN` | empty | Optional path to a system Chromium binary instead of the Playwright-managed build |

Passwords are read from files only and are never passed on command-line arguments or printed to logs.
The Authelia session state is stored in a `0700` per-user temporary directory (`0600` file) outside the
repository and outside `test-results/`.

## Running Against a Live Appliance

Copy the appliance CA certificate and password files into temporary `0600` files, run the suite with
`CRA_HOST_IP` so DNS resolves straight to the appliance, and remove the temporary files afterward:

```bash
cd tests/e2e-ui
CRA_DOMAIN=example.internal \
CRA_HOST_IP=192.0.2.10 \
CRA_PROFILES=sso,ota,observability \
CRA_CA_CERT=/tmp/crakit-ca.crt \
SSO_PASS_FILE=/tmp/sso-admin.pass \
OSCRAT_PASS_FILE=/tmp/oscrat-admin.pass \
npm test
```

## Test Specs

1. `tests/01-authelia-sso.spec.mjs`: signs in at `https://auth.<domain>`, verifies authenticated portal
   state with no 5xx or console errors, and writes `storageState` for downstream SSO specs.
2. `tests/02-oscrat-ui.spec.mjs`: tests Authelia OIDC PKCE login into OSCRAT (when `sso` is enabled) and
   credentials login in a fresh browser context, verifying `/api/auth/session` and the team workspace.
3. `tests/03-dtrack-ui.spec.mjs`: opens Dependency-Track (`https://sbom.<domain>`), completes OpenID
   Connect login when `sso` is enabled, and checks for console, CORS, and 5xx errors.
4. `tests/04-hawkbit-ui.spec.mjs`: runs when `ota` is enabled, completes OIDC login at
   `https://ota-ui.<domain>`, and checks for 401, 403, and 5xx errors.
5. `tests/05-grafana-ui.spec.mjs`: runs when `observability` is enabled, verifies Authelia ForwardAuth
   passes directly into Grafana (`https://grafana.<domain>`), and checks that the crakit dashboard loads.

Screenshots and Playwright traces are retained on failure under `tests/e2e-ui/test-results/` and
`tests/e2e-ui/playwright-report/`.
