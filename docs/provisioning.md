# Factory provisioning, device PKI, and EOL lifecycle

> Procedural Stage-2 baseline (checklist and architecture boundary, not automated container tooling
> inside `docker-compose.yml`). Device/factory PKI is completely separate from the optional `local-ca`
> (`step-ca`) instance used for lab or internal Traefik TLS.

## 1. Factory station flow

1. Flash a signed bootloader (MCUboot with immutable public root key) and factory firmware using
   `OpenOCD`, `pyOCD`, `STM32CubeProg`, `esptool`, or `uuu`.
2. Generate the device keypair on the device (TPM 2.0, ATECC608, PSA Crypto, or TF-M) when hardware
   supports it; otherwise generate a per-device key on the isolated station.
3. Request a per-device certificate from the dedicated device CA, bound to serial, `hw_rev`, and product
   ID.
4. Record `{serial, hw_rev, cert_fingerprint, provisioned_at, fw_version}` into the provisioning log and
   archive to internal SeaweedFS (`archive_internal`).
5. Lock debug/SWD fuses (or enable authenticated debug) before shipment.

## 2. Field onboarding options

Default: pre-flashed per-device mTLS certificate. For constrained or cellular devices, use LwM2M
Bootstrap (`Eclipse Leshan`) with rotating PSK or DTLS client cert. For zero-touch provisioning, use FDO
(FIDO Device Onboard) or EST (RFC 7030).

## 3. Secrets and production signing boundary

Core per-service secrets live in `./secrets/` (mode `0700` on a LUKS-encrypted host disk), mounted
read-only per container via Docker `secrets:` so the core stack self-heals on reboot with no manual
unseal.

External CI runners never hold private firmware signing keys. Enable the opt-in `--profile signing`
(OpenBao Transit KMS on `signing_internal`) so CI calls `POST https://sign.<domain>/v1/sign` with a
dedicated `CRA_SIGN_TOKEN` while non-exportable private keys remain encrypted inside the box with every
signature operation audit-logged (see [signing.md](signing.md)). For higher-assurance production roots,
keep the root signing key offline or inside a PKCS#11 HSM or YubiKey, unlocked only after HIL gates pass
and human approval is recorded.

## 4. Release ingest and EOL

After signing, CI publishes releases through `POST https://ingest.<domain>/v1/release` (or the reusable
`actions/release` GitHub Action) using `multipart/form-data` fields `product`, `version`, optional
`vendor`, optional `hawkbit_type` (`os` or `app`), plus `sbom`, `firmware`, and optional `signature`
files (see [triage.md](triage.md)).

When a product version reaches end of life, publish revoked serials to the device CA CRL or OCSP and
stop targeting the distribution set in hawkBit while Dependency-Track keeps its archived SBOM under KEV
monitoring for the CRA support period (at least 5 years).
