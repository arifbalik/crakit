# Air-gap profile (active Stage-2 workflow)

Air-gapped deployments use a customer-side pull-and-save workflow so the publisher does not redistribute
GPL or AGPL container image layers. Automated air-gap bundle export scripts are not yet bundled in this
repository; operators run the manual `docker save` and offline mirror steps below on a connected staging
host.

1. Container bundle (customer staging PC):
   Pull the images defined in `docker-compose.yml` for your selected profiles on an internet-connected
   staging PC (all 19 upstream images are pinned to verified `@sha256:` digests; `oscrat-frontend`,
   `oscrat-jobrunner`, and `crakit` remain `:local` until published to GHCR, and `hawkbit`, `hawkbit-ui`,
   and `gitlab-ce` are `linux/amd64`-only), save them with
   `docker save <images...> | gzip > crakit-images.tar.gz`, and record
   `sha256sum crakit-images.tar.gz > SHA256SUMS`. Transfer the archive and checksums via USB to the
   air-gapped host, verify with `sha256sum -c SHA256SUMS`, and load with
   `gunzip -c crakit-images.tar.gz | docker load`. If upgrading an existing air-gapped Dependency-Track
   v4 installation to `5.2.3`, also pull `dependencytrack/v4-migrator:5.2.3` and run the offline
   migration before booting v5.
2. CVE/KEV feed import (USB bundle):
   On the staging PC, mirror the NVD, OSV, and CISA KEV snapshots. Verify archive integrity (and Cosign
   signatures if your staging pipeline signs mirrors) before importing into Dependency-Track `5.2.3`'s
   `mirror` directory.
3. Offline OTA export:
   Export the signed release metadata, firmware binary, and MCUboot or RAUC signature onto read-only USB
   media for air-gapped field sites.
4. ENISA Art. 14 filings:
   Export draft report JSON or PDF files onto USB. A human reviews and submits them from a networked
   workstation (`auto_submit` is always `false`).
5. Backups:
   Run `./host/backup.sh` pointing `RESTIC_REPOSITORY` at an encrypted, physically removable USB drive
   rotated off-site, with at least 5-year retention and client-held `RESTIC_PASSWORD` escrow.
6. Network enforcement:
   Set `AIRGAP=true` in `/etc/crakit/firewall.env` and re-run `host/apply-firewall.sh` (installed to
   `/usr/local/sbin/crakit-apply-firewall.sh` by `host/bootstrap-host.sh`), or remove the default
   gateway. Disable the `vpn` (Headscale) profile.
