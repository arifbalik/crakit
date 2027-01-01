# License policy and audit

## Policy

Non-OSI and source-available licenses (`BSL`, `SSPL`, `ELv2`, proprietary EE images) are banned
across all profiles. The default `core` profile uses only OSI-approved permissive and weak-copyleft
licenses (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `MPL-2.0`, `EPL-2.0`, `PostgreSQL`).
Grafana (`AGPL-3.0`, unmodified upstream image) is opt-in under `--profile observability` as the sole
AGPL exception. Other AGPL or GPL-heavy tools (`Loki`, `MinIO`, `Forgejo`) were excluded in favor of
permissive alternatives (`VictoriaLogs`, `SeaweedFS`, `Gitea`).

`crakit` ships Compose files, a static Go binary (`Apache-2.0`), and digest-pinned multi-arch
container image references. Air-gapped sites pull and save images on their own connected staging PC
(see [airgap.md](airgap.md)) so the publisher does not redistribute Alpine or Debian GPL/LGPL layers.

> Engineering reference only, not legal advice. Have legal counsel review before commercial
> distribution.

## Component licenses

| Component | Profile | License | Notes |
| :--- | :--- | :--- | :--- |
| Traefik (`traefik:v3.7.23`) | `core` | MIT | Static routing, no `docker.sock`, JSON logs |
| OWASP Dependency-Track (`dependencytrack/*:5.2.3`) | `core` | Apache-2.0 | `DT_*` env vars, embedded Postgres queues; v4 upgrades require `v4-migrator:5.2.3` |
| OSCRAT (`arifbalik/OSCRAT`, fork of `UnicisTech/OSCRAT`) | `oscrat` / `oscrat-worker` | Apache-2.0 | Optional legacy UI; pinned to `2b01c16` in `publish-images.yml`; Matomo off; UID `1000`; `Dockerfile.jobrunner` installs `syft` unpinned |
| CRA compliance catalogs (`internal/compliance/catalogs/`) | `core` | Apache-2.0 | Embedded manufacturer and Annex VII requirement catalogs adapted from OSCRAT Platform compliance assessments |
| SeaweedFS (`chrislusf/seaweedfs:4.30`) | `core` | Apache-2.0 | Internal-only S3 archive with non-Admin IAM |
| PostgreSQL (`postgres:16-alpine`) | `core` / `gitea` / `ota` | PostgreSQL License | Isolated container per app |
| step-ca (`smallstep/step-ca:0.27.5`) | `local-ca` | Apache-2.0 | Optional dev/lab internal CA |
| Gitea (`gitea/gitea:1.27.3`) | `gitea` | MIT | Optional Git SCM |
| Woodpecker Server (`woodpeckerci/woodpecker-server:v3.20.1`) | `gitea` | Apache-2.0 | Agent runs on separate host or VM via `ci-grpc` |
| Eclipse hawkBit (`1.2.2`: `hawkbit`, `hawkbit-ui`) | `ota` | EPL-2.0 | Optional fleet OTA with OIDC support (multi-arch `amd64` and `arm64`) |
| OpenBao (`openbao/openbao:2.7.4`) | `signing` | MPL-2.0 | Optional isolated Transit KMS (`raft` storage, stdout audit) |
| Prometheus (`prom/prometheus:v3.0.1`) | `observability` | Apache-2.0 | Internal-only metrics scraping |
| Grafana (`grafana/grafana:11.5.2`) | `observability` | AGPL-3.0 | Sole AGPL exception; opt-in, unmodified upstream image |
| VictoriaMetrics / VictoriaLogs | `observability` | Apache-2.0 | `v1.106.1` / `v1.0.0-victorialogs`; internal-only |
| GitLab CE (`gitlab/gitlab-ce:17.8.7-ce.0`) | `gitlab` | MIT (CE) | Optional GitLab CE (conflicts with `gitea`; `linux/amd64` only) |
| GitLab Runner (`gitlab/gitlab-runner:v17.8.3`) | `gitlab` | MIT | Optional CI runner (mounts `docker.sock` in lab) |
| Headscale (`headscale/headscale:0.29.7`) | `vpn` | BSD-3-Clause | Opt-in remote ops mesh; non-endorsement clause |
| Authelia (`authelia/authelia:4.39.28`) | `sso` | Apache-2.0 | Optional SSO portal, Traefik `ForwardAuth`, and OIDC provider |
| Restic (`restic/restic:0.17.3`) | `backup` | BSD-2-Clause | Encrypted off-box backup on `backup_egress` |

## Explicitly banned or removed

| Excluded | Reason | Replacement / status |
| :--- | :--- | :--- |
| HashiCorp Vault (>= 1.15) | BSL 1.1 (non-OSI) | OpenBao (`MPL-2.0`, opt-in `signing` profile; core uses Docker secrets + host LUKS) |
| Nebula | Redundant second VPN profile | Standardized on Headscale (`vpn`) |
| ZeroTier (`ZeroTierOne`) | BSL 1.1 (core) / MPL (parts) | Headscale (BSD-3-Clause) |
| Tailscale SaaS | Proprietary control plane (BYO only) | Headscale (BSD-3-Clause) |
| Drone CI | Non-OSI / proprietary | Woodpecker CI (Apache-2.0) |
| GitLab EE / Mender EE | Proprietary | Gitea or GitLab CE / hawkBit OSS images only |
| Loki / MinIO / Forgejo | AGPLv3 / GPLv3+ avoided beyond Grafana | VictoriaLogs, SeaweedFS, Gitea |

## Release checklist

1. Verify all 22 upstream and published project images in `docker-compose.yml` remain pinned to
   `@sha256:` digests, and pin `CRAKIT_IMAGE` to its published GHCR digest for releases.
2. Generate and archive a release SPDX SBOM with `syft` (automated SBOM export helper scripts are not
   bundled in this repository).
3. Verify keyless Cosign signatures on `crakit`, `oscrat-frontend` (Matomo off, UID `1000`), and
   `oscrat-jobrunner` (pinned to `arifbalik/OSCRAT@2b01c16`; keyless Cosign runs on public repos or
   when `sign_on_private` is enabled; upstream `Dockerfile.jobrunner` installs `syft` unpinned).
4. Update this file whenever container images or vendored configs change.
5. Verify the manual air-gap `docker save` and `docker load` workflow on a staging host.
