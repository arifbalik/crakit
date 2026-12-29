# Factory provisioning, device PKI, and EOL lifecycle

This guide is a procedural baseline and architecture boundary, not automated container tooling inside
`docker-compose.yml`. Device and factory PKI must remain completely separate from the optional
`local-ca` (`step-ca`) instance used for lab or internal Traefik TLS.

## 1. Factory station flow

1. Flash a signed bootloader (such as MCUboot with an immutable public root key) and factory firmware
   using `OpenOCD`, `pyOCD`, `STM32CubeProg`, `esptool`, or `uuu`.
2. Generate the device keypair on the device (TPM 2.0, ATECC608, PSA Crypto, or TF-M) when hardware
   supports it; otherwise generate a per-device key on the isolated factory station.
3. Request a per-device certificate from the dedicated device CA, bound to serial, `hw_rev`, and
   product ID.
4. Record `{serial, hw_rev, cert_fingerprint, provisioned_at, fw_version}` in the provisioning log and
   archive it to internal SeaweedFS (`archive_internal`).
5. Lock debug and SWD fuses (or enable authenticated debug) before shipment.

## 2. Field onboarding

The default model is a pre-flashed per-device mTLS certificate. For constrained or cellular devices,
use LwM2M Bootstrap (`Eclipse Leshan`) with a rotating PSK or DTLS client certificate. For zero-touch
provisioning, use FDO (FIDO Device Onboard) or EST (RFC 7030).

## 3. Secrets and production signing boundary

Core per-service secrets live in `./secrets/` (mode `0700` on a LUKS-encrypted host disk) and mount
read-only via Docker `secrets:` so the core stack recovers on reboot without manual unseal.

External CI runners never hold private signing keys. With `--profile signing`, CI calls
`POST https://sign.<domain>/v1/sign` using `CRA_SIGN_TOKEN` while non-exportable keys stay in OpenBao
on `signing_internal` with audit logging (see [signing.md](signing.md)). For higher-assurance roots,
keep the root signing key offline or in a PKCS#11 HSM or YubiKey, unlocked only after HIL gates pass
and human approval is recorded.

## 4. Release ingest and end of life

CI publishes signed releases to `POST https://ingest.<domain>/v1/release` (or via `actions/release`)
with `product`, `version`, optional `vendor` and `hawkbit_type` (`os` or `app`), plus `sbom`,
`firmware`, and optional `signature` files (see [triage.md](triage.md)).

At end of life, publish revoked serials to the device CA CRL or OCSP and stop targeting the
distribution set in hawkBit. Keep the archived SBOM under KEV monitoring in Dependency-Track for the
CRA support period (at least 5 years).
