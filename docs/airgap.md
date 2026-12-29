# Air-gap workflow

Air-gapped deployments use a customer-side pull-and-save workflow so the publisher does not
redistribute GPL or AGPL container layers. This repository does not bundle automated air-gap export
scripts; operators run the steps below on an internet-connected staging PC and transfer verified
bundles via USB.

## 1. Container image bundle

Pull the images defined in `docker-compose.yml` for your selected profiles on the staging PC. All
images are pinned to verified `@sha256:` digests, and every image except `gitlab-ce` is published
multi-arch for `linux/amd64` and `linux/arm64`.

```sh
docker save <images...> | gzip > crakit-images.tar.gz
sha256sum crakit-images.tar.gz > SHA256SUMS
```

Transfer both files via USB to the air-gapped host, verify checksums, and load the archive:

```sh
sha256sum -c SHA256SUMS
gunzip -c crakit-images.tar.gz | docker load
```

If upgrading an existing air-gapped Dependency-Track v4 deployment to `5.2.3`, also bundle
`dependencytrack/v4-migrator:5.2.3` and run the offline migration before booting v5.

## 2. CVE and KEV feed import

Mirror NVD, OSV, and CISA KEV snapshots on the staging PC. Verify archive integrity (and Cosign
signatures if your staging pipeline signs mirrors) before importing them into Dependency-Track
`5.2.3`'s `mirror` directory.

## 3. Offline OTA export

Export the signed release metadata, firmware binary, and MCUboot or RAUC signature onto read-only USB
media for air-gapped field sites.

## 4. ENISA Article 14 filings

Export draft report JSON or PDF files onto USB. A human reviews and submits them from a networked
workstation (`auto_submit` is always `false`).

## 5. Offline backups

Run `./host/backup.sh` with `RESTIC_REPOSITORY` pointing to an encrypted, removable USB drive rotated
off-site. Keep snapshots for at least 5 years with an escrowed `RESTIC_PASSWORD`.

## 6. Network enforcement

Set `AIRGAP=true` in `/etc/crakit/firewall.env` and run `host/apply-firewall.sh` (installed at
`/usr/local/sbin/crakit-apply-firewall.sh` by `host/bootstrap-host.sh`) to drop all outbound traffic,
including DNS, from egress bridges, or remove the default gateway. Leave the `vpn` (Headscale) profile
disabled.
