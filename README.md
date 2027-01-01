# crakit

Self-hosted EU Cyber Resilience Act (CRA) compliance toolkit for teams shipping connected hardware or
embedded Linux products. Delivered as one Docker Compose stack and a single Go CLI binary.

## What it does

Keep your existing Git host and CI pipelines. When a build cuts a release, `crakit` handles the rest:

- Sign releases without putting private keys on CI runners.
- Scan software bills of materials (SBOMs) for known vulnerabilities and track EU CRA reporting
  deadlines (24h, 72h, 14d).
- Manage CRA compliance checklists, EU Declarations of Conformity, Annex VII technical documentation
  dossiers, ENISA SRP Article 14 drafts, and vulnerability triage in one place.
- Archive release binaries, SBOMs, and signatures for the support lifecycle.
- Stage and roll out firmware updates to devices in the field.

## Quick start

Requirements: Debian 13 (Trixie) on `amd64` or `arm64` (including Raspberry Pi 5). Plan for at least
4 vCPU, 8 GiB RAM, and 60 GiB SSD for the core stack with signing, OTA, and dashboards, or 16 GiB RAM
if you also self-host Git and CI. Run heavy firmware builds on external CI runners.

On a fresh Debian 13 machine, run the bootstrap script to install Docker, Go, and host hardening, then
build and start the stack:

```sh
sudo ./host/bootstrap-host.sh --dev --profiles ota,signing,sso
```

If Docker Compose v2 and Go 1.24+ are already installed, run the CLI directly:

```sh
git clone https://github.com/arifbalik/crakit.git
cd crakit
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/crakit ./cmd/crakit
crakit setup --profiles ota,signing,sso
crakit product add my-gateway --name "My Gateway"
```

After setup, point your domain or lab `/etc/hosts` entries at the host (see
[docs/dns-and-tls.md](docs/dns-and-tls.md)) and run `crakit doctor` to verify services, disk, and
rendered configs.

## GitHub Actions

Drop the included actions into any release workflow to sign files or folders and publish the release
bundle and SBOM:

```yaml
- name: Sign release artifacts
  uses: arifbalik/crakit/actions/sign@main
  with:
    url: ${{ vars.CRA_SIGN_URL }}
    token: ${{ secrets.CRA_SIGN_TOKEN }}
    key: my-gateway
    files: artifacts/
    public-key-out: artifacts/my-gateway.pub.pem

- name: Publish release and SBOM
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

For bootloaders that embed signatures inside an image header (such as MCUboot), pass a precomputed
`digest:` to `actions/sign` instead of `files:`. See [docs/signing.md](docs/signing.md) for all inputs.

## Core and optional features

The core stack always runs TLS reverse proxy routing (Traefik), SBOM vulnerability scanning
(Dependency-Track), private release archiving (SeaweedFS), and `triage-bridge` with the embedded
native CRA compliance UI, EU DoC and Annex VII dossier generator, and ENISA SRP draft builder
(`https://compliance.<domain>`).

Enable optional features with `--profiles` during setup or `COMPOSE_PROFILES` in `.env`:

| Profile | Adds |
| :--- | :--- |
| `signing` | Remote artifact signing with non-exportable keys (OpenBao) |
| `ota` | Firmware update staging and fleet rollouts (Eclipse hawkBit) |
| `sso` | Single sign-on across web dashboards (Authelia) |
| `observability` | Live metrics, logs, and status dashboards (Grafana, Prometheus, VictoriaMetrics) |
| `gitea` | Lightweight self-hosted Git and CI (Gitea, Woodpecker) |
| `gitlab` | Self-hosted GitLab CE and runner (`amd64` only, conflicts with `gitea`) |
| `vpn` | Private WireGuard mesh for remote ops and CI runners (Headscale) |
| `local-ca` | Local certificate authority for lab or offline networks (step-ca) |
| `oscrat` | Optional legacy OSCRAT compliance web UI and database |
| `oscrat-worker` | Background SBOM and vulnerability scanner worker for OSCRAT |
| `backup` | Encrypted off-box backups via `./host/backup.sh` (Restic) |

## Common commands

```sh
crakit doctor        # Check host health, disk, swap, and service configs
crakit check         # Validate host scripts, configs, Compose files, and tests
crakit render        # Re-render service configs after editing .env
crakit dossier build # Build a CRA Annex VII technical documentation dossier ZIP
crakit dossier verify # Verify dossier SHA-256 manifest and optional signature offline
crakit sbom check    # Validate SBOM JSON against CRA and BSI TR-03183-2 rules
crakit vex in out    # Convert OpenVEX advisories to CycloneDX VEX
crakit sign keys     # Inspect and rotate signing keys
./host/backup.sh     # Run an encrypted off-box backup
```

## Learn more

- [docs/architecture.md](docs/architecture.md): Services, subdomains, sizing, and security boundaries.
- [docs/signing.md](docs/signing.md): Signing API, key rotation, HSM auto-unseal, and GitHub Actions options.
- [docs/triage.md](docs/triage.md): Release upload API, vulnerability webhooks, native CRA compliance UI, and optional OSCRAT sync.
- [docs/dns-and-tls.md](docs/dns-and-tls.md): Wildcard DNS, TLS certificates, Cloudflare Tunnels, and lab setups.
- [docs/airgap.md](docs/airgap.md): Offline image bundling, CVE feed mirroring, and air-gapped operation.
- [docs/provisioning.md](docs/provisioning.md): Factory provisioning, device PKI, and product end-of-life.
- [docs/alderson-shadow.md](docs/alderson-shadow.md): Optional Alderson shadow-mode log evaluation.
- [docs/licenses.md](docs/licenses.md): License policy and third-party component inventory.
- [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md): Security reporting and contribution rules.

## License

Apache-2.0. See [LICENSE](LICENSE) and [docs/licenses.md](docs/licenses.md). `crakit` is an
engineering tool, not legal advice; EU CRA compliance remains the manufacturer's responsibility.
