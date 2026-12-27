# crakit

A self-hosted EU Cyber Resilience Act (CRA) appliance covering CI release ingest, generic artifact
signing, SBOM and CVE triage, Article 14 incident deadlines, Annex VII documentation, release evidence
archiving, OTA firmware rollouts, internal CA/PKI, and live security observability on a hardened Debian
13 host (`linux/amd64` and `linux/arm64`).

If you ship embedded firmware or embedded Linux products into the EU, you end up wiring together the same
handful of services: an SBOM scanner, a CVE triage workflow for Article 14 deadlines, a signing service
that keeps keys off CI runners, an evidence archive, an OTA server, and a dashboard to see what is going
on. `crakit` packages those pieces into one hardened Docker Compose stack and a single zero-dependency Go
binary.

## How it works

You keep using whatever Git host and CI you already have (GitHub Actions, GitLab, or the optional Git/CI
stack inside `crakit`). When CI cuts a release, it calls two clean, separate steps (or drops in the
included GitHub Actions):

1. Optional generic signing: `POST https://sign.<domain>/v1/sign` signs any uploaded artifact stream or
   caller-computed digest using a non-exportable key in OpenBao Transit (`--profile signing`), returning
   the signature and public key metadata without exposing private keys to CI.
2. Release ingest: `POST https://ingest.<domain>/v1/release` accepts the SBOM, signed firmware or release
   artifact, and optional detached signature.

From there, `crakit` handles the handoffs internally:

- Dependency-Track 5.2.3 ingests the SBOM, groups versions under one parent product, and watches NVD, OSV,
  and CISA KEV for new vulnerabilities.
- When Dependency-Track flags a vulnerability, `triage-bridge` verifies `X-Triage-Token` (configured by
  `crakit setup`), HMAC `X-Signature-256`, or Dependency-Track v5 `X-Webhook-Signature`, parses both v4
  and v5 webhook schemas, records Article 14 deadlines (24h early warning, 72h notification, 14d final
  report) and human-review drafts for KEV or actively exploited advisories (`auto_submit: false`),
  supports CVE/GHSA/OSV/RUSTSEC/PYSEC advisories, creates the vulnerability entry in OSCRAT using cached
  sessions with a persistent retry queue, and can optionally send outbound deadline alerts via
  `ALERT_WEBHOOK_URL`.
- During `/v1/release` ingest, `triage-bridge` streams uploads to temp disk with SHA-256 digests and fans
  them out to Dependency-Track, SeaweedFS, and hawkBit (supporting both `os` and `app` distribution set
  types via `hawkbit_type`).
- SeaweedFS stores release archives (SBOMs, firmware, and optional detached signatures) on an internal-only
  S3 network. Append-only or WORM immutability is provided only by off-box Object Lock Restic targets
  configured via `host/backup.sh`.
- hawkBit receives the firmware artifact and distribution set so you can roll out updates to devices from
  its web UI.
- Grafana sits at `https://<domain>` (or `https://grafana.<domain>`) as the home page, showing per-product
  CVEs, OTA counts, and service health in one place.

## Drop-in GitHub Actions

This repository ships two reusable composite actions under `actions/sign` and `actions/release` so any
product workflow can sign and publish single files, multiple files, globs, or entire folders:

```yaml
- name: Sign release artifacts (file, glob, or folder)
  id: sign
  uses: arifbalik/crakit/actions/sign@main
  with:
    url: ${{ vars.CRA_SIGN_URL }}
    token: ${{ secrets.CRA_SIGN_TOKEN }}
    key: my-gateway
    files: artifacts/
    public-key-out: artifacts/my-gateway.pub.pem

- name: Publish release and SBOM to crakit
  uses: arifbalik/crakit/actions/release@main
  with:
    url: ${{ vars.CRA_INGEST_URL }}
    token: ${{ secrets.CRA_INGEST_TOKEN }}
    product: my-gateway
    version: ${{ github.ref_name }}
    sbom: sbom/my-gateway.cdx.json
    firmware: artifacts/my-gateway.raucb
    files: artifacts/
```

For embedded formats that embed signatures inside a header (such as MCUboot), pass `digest:` to
`actions/sign` instead of `file:` and assemble the container in your build step. See
[docs/signing.md](docs/signing.md) for full API and action inputs.

## Quick start

You need a Debian 13 (Trixie) `linux/amd64` or `linux/arm64` host (including Raspberry Pi 5 for the
non-GitLab stack). On a fresh machine, one script installs Docker, Go, and host hardening, builds
`crakit`, and starts the stack:

```sh
sudo ./host/bootstrap-host.sh --dev --profiles ota,signing,sso
```

If Docker Engine, Docker Compose v2, and Go 1.24+ are already installed, you can run the CLI directly:

1. Clone the repository, build `crakit` onto your `PATH`, and run the setup wizard (pass `--profiles` to
   enable optional stacks):

   ```sh
   git clone https://github.com/arifbalik/crakit.git
   cd crakit
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/crakit ./cmd/crakit
   crakit setup --profiles ota,signing,sso
   ```

   `crakit setup` creates `.env` and `./secrets/`, renders the Traefik, Headscale, Authelia, and Grafana
   configs, mints a local TLS certificate if you have not supplied one, starts the stack, rotates
   Dependency-Track's default admin password, mints the automation API key, provisions the DT v5 webhook
   secret (`CRAKIT_TRIAGE_WEBHOOK_SECRET`) and notification rule, and restarts `triage-bridge` and
   `crakit-exporter` once a new API key is minted.

2. Register your first product:

   ```sh
   crakit product add my-gateway --name "My Gateway"
   ```

   This creates the parent project in Dependency-Track, adds the product in OSCRAT (pass optional
   `--acronym`, `--type`, and `--category` flags to set OSCRAT required fields), and prints the CI upload
   snippet.

3. Configure DNS, wildcard TLS, or a Named Cloudflare Tunnel (see
   [docs/dns-and-tls.md](docs/dns-and-tls.md)), then open `https://<domain>` for the Grafana home hub.

4. Check host health, disk, swap, and rendered configs at any time:

   ```sh
   crakit doctor
   ```

## System requirements

Requires Debian 13 (Trixie), `linux/amd64` or `linux/arm64` (`gitlab-ce` is `linux/amd64` only).

| Profile | vCPU | RAM | Swap | Disk (SSD) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core` + `ota` + `signing` + `sso` + `observability` + `vpn` | 4 | 8 GiB | 4 GiB | 40 to 60 GiB | Verified on Raspberry Pi 5 (`arm64`, 8 GiB RAM, 64 GB SD/SSD) and x86_64 VMs. |
| Full stack (`core` + Git/CI + hawkBit) | 4 to 6 | 12 to 16 GiB | 4 to 8 GiB | 60 to 80 GiB | Uses about 7 GiB RAM and 21 GiB disk at idle. |
| Full stack + in-VM firmware builds | 8 (16 rec) | 16 GiB (32 rec) | 8 GiB | 150 to 200 GiB | Run heavy firmware or Linux CI runners on a separate host. |

For production, keep `crakit` on a dedicated 4 to 8 vCPU, 8 to 16 GiB RAM host and run heavy embedded
firmware or Linux builds on external CI runners (GitHub Actions, GitLab Runner, or Woodpecker agents over
Headscale VPN).

## What runs inside

`docker compose up -d` starts the core stack (each database runs in its own isolated `postgres:16-alpine`
container). Everything else is opt-in via `--profile`:

### Core (default)

| Service | Address | What it does |
| :--- | :--- | :--- |
| Traefik | ports 80 and 443 | TLS termination, security headers, and per-app network isolation |
| Grafana | `https://<domain>`, `https://grafana.<domain>` | Home dashboard with per-product CVE table and service health |
| Prometheus + `crakit-exporter` | internal (`obs_internal`) | Scrapes live metrics from Dependency-Track, hawkBit, triage, and host |
| OSCRAT (+ `oscrat-db`) | `https://oscrat.<domain>` | CRA technical file (Annex VII), risk workflow, and VEX triage |
| Dependency-Track (+ `dtrack-db`) | `https://sbom.<domain>`, `https://sbom-api.<domain>` | SBOM ingestion, CVE/KEV/OSV scanning, and policy checks (`5.2.3`, embedded Postgres queues) |
| SeaweedFS S3 | internal (`archive_internal`) | Internal-only release, SBOM, and signature archive |
| `triage-bridge` (`crakit serve`) | `https://ingest.<domain>/v1/release`, `https://sign.<domain>/v1/sign` | CI release ingest, generic signing proxy, DT webhooks, Art. 14 drafts, and OSCRAT sync |

### Optional profiles (`COMPOSE_PROFILES=...` in `.env` or `--profiles`)

| Profile | Services | Address | What it adds |
| :--- | :--- | :--- | :--- |
| `ota` | hawkBit (+ `hawkbit-db`, `hawkbit-ui`) | `ota-ui`, `ota`, `ota-ddi` | OTA fleet rollouts and device DDI API (`linux/amd64` and `linux/arm64`) |
| `signing` | OpenBao (`openbao/openbao:2.7.4`) | internal (`signing_internal`, via `sign.<domain>`) | Generic Transit KMS signing with non-exportable keys and audit logging |
| `gitea` | Gitea (+ `gitea-db`), Woodpecker Server | `git`, `ci` | Lightweight self-hosted Git and CI server |
| `gitlab` | GitLab CE, GitLab Runner | `git` | Self-hosted GitLab CE + runner (conflicts with `gitea`; `gitlab-ce` is `linux/amd64` only; mounts `docker.sock`) |
| `oscrat-worker` | `oscrat-jobrunner` | internal (`oscrat_internal`) | Background `syft`/`grype`/`oscap-report` scanner worker |
| `local-ca` | `step-ca` | internal (`ca_internal`) | Local CA for lab and air-gapped TLS certificates |
| `sso` | Authelia | `auth` | SSO portal (`admin` / `secrets/sso-admin.pass`): ForwardAuth + OIDC |
| `observability` | VictoriaMetrics, VictoriaLogs | internal (`obs_internal`) | Long-term metrics and log retention |
| `vpn` | Headscale | `vpn` | Self-hosted WireGuard mesh for remote ops and external runners |
| `backup` | Restic | internal (`backup_egress`) | Encrypted off-box backups via `host/backup.sh` |

Subdomains in the table above resolve under `https://<subdomain>.<domain>`. Enable any combination by
setting `COMPOSE_PROFILES=ota,signing,sso` in `.env` or passing `--profiles` to `crakit setup` or
`host/bootstrap-host.sh`.

## Day-to-day commands

```sh
crakit check                         # Validate shell, JSON, Compose, Go vet/tests, and hygiene
crakit render                        # Re-render Traefik, Headscale, Authelia, and Grafana configs
crakit clean                         # Remove the built binary and rendered config files
crakit vex in.vex out.cdx            # Convert OpenVEX v0.2.0 to CycloneDX 1.5 VEX for Dependency-Track
./host/backup.sh                     # Run off-box Restic backup (requires RESTIC_REPOSITORY + RESTIC_PASSWORD)
./host/backup.sh --allow-local-dev   # Allow local or loopback Restic target for dev testing only
```

## Documentation

- [docs/architecture.md](docs/architecture.md): Network isolation, data flow, and security boundaries.
- [docs/signing.md](docs/signing.md): Generic OpenBao Transit signing API, key management, and GitHub Actions.
- [docs/triage.md](docs/triage.md): How `/v1/release` ingest, DT webhooks, and OSCRAT forwarding work.
- [docs/dns-and-tls.md](docs/dns-and-tls.md): Wildcard DNS, TLS certificates, Cloudflare Tunnels, and lab `/etc/hosts`.
- [docs/licenses.md](docs/licenses.md): Third-party container and component licenses.
- [docs/airgap.md](docs/airgap.md) and [docs/provisioning.md](docs/provisioning.md): Offline workflow and
  device provisioning notes.
- [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md): Hardening defaults, reporting issues,
  and contributing changes.

## Disclaimer and support

`crakit` is provided as-is under the Apache-2.0 license with no warranty. It is an engineering tool, not
legal advice, and EU CRA compliance responsibility remains with the manufacturer. For custom deployment,
legacy firmware SBOM extraction, or VEX triage assistance, reach out via the maintainer's GitHub profile.

## License

Apache-2.0. See [LICENSE](LICENSE) and [docs/licenses.md](docs/licenses.md).
