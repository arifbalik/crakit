# crakit

A self-hosted EU Cyber Resilience Act (CRA) appliance covering CI release ingest, SBOM and CVE triage,
Article 14 incident deadlines, Annex VII documentation, release evidence archiving, OTA firmware
rollouts, internal CA/PKI, and live security observability on a hardened Debian 13 host.

If you ship embedded firmware or embedded Linux products into the EU, you end up wiring together the same
handful of services: an SBOM scanner, a CVE triage workflow for Article 14 deadlines, an evidence archive,
an OTA server, and a dashboard to see what is going on. `crakit` packages those pieces into one hardened
Docker Compose stack and a single zero-dependency Go binary.

## How it works

You keep using whatever Git host and CI you already have (GitHub Actions, GitLab, or the optional Git/CI
stack inside `crakit`). When CI cuts a release, it makes one HTTP call to `https://ingest.<domain>/v1/release`
with the SBOM and firmware image.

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
  them out to Dependency-Track, SeaweedFS, and hawkBit.
- SeaweedFS stores release archives on an internal-only S3 network. Append-only or WORM immutability is
  provided only by off-box Object Lock Restic targets configured via `host/backup.sh`.
- hawkBit receives the firmware artifact and distribution set so you can roll out updates to devices from
  its web UI.
- Grafana sits at `https://<domain>` as the home page, showing per-product CVEs, OTA counts, and service
  health in one place.

## Quick start

You need a Debian 13 (Trixie) `linux/amd64` host. On a fresh machine, one
script installs Docker, Go, and host hardening, builds `crakit`, and starts the stack:

```sh
sudo ./host/bootstrap-host.sh --dev --profiles ota,gitlab,sso
```

If Docker Engine, Docker Compose v2, and Go 1.24+ are already installed, you can run the CLI directly:

1. Clone the repository, build `crakit` onto your `PATH`, and run the setup wizard (pass `--profiles` to
   enable optional stacks):

   ```sh
   git clone https://github.com/arifbalik/crakit.git
   cd crakit
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/crakit ./cmd/crakit
   crakit setup --profiles ota,gitlab,sso
   ```

   Once the repository is public and tagged, `go install github.com/arifbalik/crakit/cmd/crakit@latest`
   also works (requires `$GOPATH/bin` on your `PATH`).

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
   `--acronym`, `--type`, and `--category` flags to set OSCRAT required fields), and prints the `curl`
   command to drop into your CI pipeline.

3. Configure DNS (or `/etc/hosts` and local CA trust for `cra.local`, see
   [docs/dns-and-tls.md](docs/dns-and-tls.md)), then open `https://<domain>` for the Grafana home hub.

4. Check host health, disk, swap, and rendered configs at any time:

   ```sh
   crakit doctor
   ```

## System requirements

Requires Debian 13 (Trixie), `linux/amd64`.

| Profile | vCPU | RAM | Swap | Disk (SSD) | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `core` only | 4 | 8 GiB | 4 GiB | 40 GiB | Dependency-Track 5.2.3 (`dtrack-db` defaults to `2g`, `4g` for prod) and its NVD mirror use most RAM. |
| Full stack (`core` + Git/CI + hawkBit) | 4 to 6 | 12 to 16 GiB | 4 to 8 GiB | 60 to 80 GiB | Uses about 7 GiB RAM and 21 GiB disk at idle. |
| Full stack + in-VM firmware builds | 8 (16 rec) | 16 GiB (32 rec) | 8 GiB | 150 to 200 GiB | Run heavy firmware or Linux CI runners on a separate host. |

For production, keep `crakit` on a 4 to 8 vCPU, 16 GiB RAM, 80 GiB SSD host and run heavy embedded
firmware or embedded Linux builds on a separate CI runner over your LAN or Headscale VPN.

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
| SeaweedFS S3 | internal (`archive_internal`) | Internal-only release and SBOM archive |
| `triage-bridge` (`crakit serve`) | `https://ingest.<domain>/v1/release` | CI release ingest, DT webhooks, Art. 14 drafts, and OSCRAT sync |

### Optional profiles (`COMPOSE_PROFILES=...` in `.env` or `--profiles`)

| Profile | Services | Address | What it adds |
| :--- | :--- | :--- | :--- |
| `ota` | hawkBit (+ `hawkbit-db`, `hawkbit-ui`) | `ota-ui`, `ota`, `ota-ddi` | OTA fleet rollouts and device DDI API (`linux/amd64` only) |
| `gitea` | Gitea (+ `gitea-db`), Woodpecker Server | `git`, `ci` | Lightweight self-hosted Git and CI server |
| `gitlab` | GitLab CE, GitLab Runner | `git` | Self-hosted GitLab CE + runner (conflicts with `gitea`; `gitlab-ce` is `linux/amd64` only; mounts `docker.sock`) |
| `oscrat-worker` | `oscrat-jobrunner` | internal (`oscrat_internal`) | Background `syft`/`grype`/`oscap-report` scanner worker |
| `local-ca` | `step-ca` | internal (`ca_internal`) | Local CA for lab and air-gapped TLS certificates |
| `sso` | Authelia | `auth` | SSO portal (`admin` / `secrets/sso-admin.pass`): ForwardAuth + OIDC |
| `observability` | VictoriaMetrics, VictoriaLogs | internal (`obs_internal`) | Long-term metrics and log retention |
| `vpn` | Headscale | `vpn` | Self-hosted WireGuard mesh for remote ops and external runners |
| `backup` | Restic | internal (`backup_egress`) | Encrypted off-box backups via `host/backup.sh` |

Subdomains in the table above resolve under `https://<subdomain>.<domain>`. Enable any combination by
setting `COMPOSE_PROFILES=ota,gitlab` (or `ota,gitea`) in `.env` or passing `--profiles ota,gitlab` to
`crakit setup` or `host/bootstrap-host.sh`.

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
- [docs/dns-and-tls.md](docs/dns-and-tls.md): Wildcard DNS, TLS certificates, and local `/etc/hosts` setup.
- [docs/triage.md](docs/triage.md): How `/v1/release` ingest, DT webhooks, and OSCRAT forwarding work.
- [docs/licenses.md](docs/licenses.md): Third-party container and component licenses.
- [docs/airgap.md](docs/airgap.md) and [docs/provisioning.md](docs/provisioning.md): Offline workflow and
  device signing notes.
- [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md): Hardening defaults, reporting issues,
  and contributing changes.

## Disclaimer and support

`crakit` is provided as-is under the Apache-2.0 license with no warranty. It is an engineering tool, not
legal advice, and EU CRA compliance responsibility remains with the manufacturer. For custom deployment,
legacy firmware SBOM extraction, or VEX triage assistance, reach out via the maintainer's GitHub profile.

## License

Apache-2.0. See [LICENSE](LICENSE) and [docs/licenses.md](docs/licenses.md).
