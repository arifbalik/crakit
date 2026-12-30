# Generic signing service (`--profile signing`)

`crakit` includes an optional, format-agnostic signing service backed by OpenBao Transit KMS
(`openbao/openbao:2.7.4`, MPL-2.0) on an isolated `signing_internal` Docker network. Private keys stay
encrypted in OpenBao Raft storage (`exportable=false`) and never enter external CI runners.

`crakit` does not hardcode firmware container formats such as MCUboot, RAUC, or SWUpdate. The API
signs an uploaded artifact stream or a caller-computed digest and returns the signature plus public
key metadata. Product pipelines wrap or store that signature in the format their verifier expects.

## Separation of duties

Signing and release ingestion use separate endpoints and credentials:

- `https://sign.<domain>/v1/sign` and `https://sign.<domain>/v1/sign/keys/<key>` require
  `Authorization: Bearer <token>` matching `secrets/sign.token` (or a per-key entry in
  `SIGN_TOKENS_FILE`).
- `https://ingest.<domain>/v1/release` requires `Authorization: Bearer <token>` matching
  `secrets/ingest.token` (or `INGEST_TOKENS_FILE`).
- `triage-bridge` calls OpenBao over `signing_internal` using a least-privilege orphan token
  (`secrets/openbao-signer.token`) restricted to `update` on `transit/sign/*` and `read` on
  `transit/keys/*`. It cannot export keys, rotate keys, or administer OpenBao.

## Initial OpenBao setup

1. Enable the `signing` profile in `.env` (`COMPOSE_PROFILES=...,signing`) and start OpenBao:

   ```sh
   docker compose up -d openbao
   ```

2. Initialize and unseal OpenBao. Store the unseal key and root token outside the repository with
   mode `0400`:

   ```sh
   docker exec -e BAO_ADDR=http://127.0.0.1:8200 crakit-openbao-1 \
     bao operator init -key-shares=1 -key-threshold=1 -format=json
   docker exec -e BAO_ADDR=http://127.0.0.1:8200 crakit-openbao-1 \
     bao operator unseal <UNSEAL_KEY>
   ```

3. Enable Transit, write the `crakit-signer` policy, mint a scoped token into
   `./secrets/openbao-signer.token` (mode `0444` so UID 1000 `triage-bridge` can read it), and restart
   `triage-bridge`:

   ```sh
   docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
     bao secrets enable transit

   docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
     bao policy write crakit-signer - << 'HCL'
   path "transit/sign/*" {
     capabilities = ["update"]
   }
   path "transit/keys/*" {
     capabilities = ["read"]
   }
   HCL

   docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
     bao token create -policy=crakit-signer -orphan -no-default-policy -period=8760h -format=json \
     | jq -r '.auth.client_token' > secrets/openbao-signer.token
   chmod 0444 secrets/openbao-signer.token
   docker compose up -d --force-recreate triage-bridge
   ```

   Declarative audit logging (`stdout/`) is enabled in `config/openbao/config.hcl`. Every
   `transit/sign/*` request is written to container logs and collected by `victorialogs` when
   `observability` is enabled.

   After a host reboot, OpenBao starts sealed by design so an offline or stolen host cannot sign
   artifacts. Run `bao operator unseal <UNSEAL_KEY>` once after boot to re-enable `POST /v1/sign`. All
   other services, including `ota-ddi` and `/v1/release`, recover automatically without unsealing.

4. Create a key in OpenBao or BYOK-import an existing PKCS#8 key with `exportable=false`:

   ```sh
   # Generate a non-exportable key (supports ecdsa-p256, ecdsa-p384, ed25519, rsa-4096):
   docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
     bao write -f transit/keys/my-gateway type=ecdsa-p256 exportable=false

   # Or BYOK-import an existing PEM private key in memory without writing plaintext to disk:
   openssl pkcs8 -topk8 -nocrypt -in existing.pem -outform DER | base64 -w0 \
     | docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
       sh -c 'K=$(cat); bao transit import transit/keys/my-gateway "$K" type=ecdsa-p256 hash_function=SHA256 exportable=false'
   ```

## HTTP API

### `POST /v1/sign`

Accepts `multipart/form-data` (streaming file hash) or `application/json` (precomputed digest or
base64 payload).

#### Multipart file, multi-file, and folder signing

```sh
# Single artifact:
curl -sfS -X POST "https://sign.<domain>/v1/sign" \
  -H "Authorization: Bearer ${CRA_SIGN_TOKEN}" \
  -F "key=my-gateway" \
  -F "hash_algorithm=sha2-256" \
  -F "file=@artifacts/my-gateway.raucb"

# Multiple files (relative folder paths preserved, path traversal rejected):
curl -sfS -X POST "https://sign.<domain>/v1/sign" \
  -H "Authorization: Bearer ${CRA_SIGN_TOKEN}" \
  -F "key=my-gateway" \
  -F "files=@dist/boot/u-boot.bin;filename=boot/u-boot.bin" \
  -F "files=@dist/rootfs/os.squashfs;filename=rootfs/os.squashfs"
```

Supported `hash_algorithm` values for streamed files: `sha2-256` (default), `sha2-384`, `sha2-512`.
Optional fields: `signature_algorithm` (`pss` or `pkcs1v15` for RSA) and `marshaling_algorithm`
(`asn1` default, or `jws`). When multiple `files` parts or JSON `items` are sent, `/v1/sign` returns
`count` and a `signatures` array with each item's `name`, `digest`, `signature`, and `vault_signature`
alongside the shared `public_key_pem` and `key_hash_sha256`.

#### JSON single or batch digest signing

Use JSON mode for MCUboot, custom headers, or Sigstore workflows:

```sh
curl -sfS -X POST "https://sign.<domain>/v1/sign" \
  -H "Authorization: Bearer ${CRA_SIGN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"key":"my-gateway","digest":"<64-hex-sha256>","hash_algorithm":"sha2-256"}'

# Batch JSON:
curl -sfS -X POST "https://sign.<domain>/v1/sign" \
  -H "Authorization: Bearer ${CRA_SIGN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"key":"my-gateway","items":[{"name":"boot/a.bin","digest":"<hex>"},{"name":"app/b.bin","digest":"<hex>"}]}'
```

Supply either `digest` (32-, 48-, or 64-byte hex or base64, defaults to `prehashed: true`) or `input`
(base64 raw bytes, defaults to `prehashed: false`).

#### Response (`200 OK`)

```json
{
  "status": "signed",
  "backend": "openbao-transit",
  "key": "my-gateway",
  "key_version": 1,
  "key_type": "ecdsa-p256",
  "key_hash_sha256": "<hex sha256 of SPKI DER public key>",
  "hash_algorithm": "sha2-256",
  "prehashed": true,
  "digest": "<hex digest>",
  "signature": "<base64 signature bytes>",
  "vault_signature": "vault:v1:<base64>",
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
}
```

### `GET /v1/sign/keys/<key>`

Returns public key metadata (`key`, `key_type`, `key_version`, `latest_version`,
`min_decryption_version`, `key_hash_sha256`, `public_key_pem`) for verification or factory provisioning
without granting OpenBao access. Pass `?version=<n>` to fetch a specific historical key version after
rotation (returns `404` if that version does not exist).

## GitHub Actions integration

Use the reusable composite actions in `actions/sign` and `actions/release` as separate workflow steps:

```yaml
- name: Sign release folder
  id: sign
  uses: arifbalik/crakit/actions/sign@main
  with:
    url: ${{ vars.CRA_SIGN_URL }}
    token: ${{ secrets.CRA_SIGN_TOKEN }}
    key: my-gateway
    files: dist/
    public-key-out: dist/release.pub.pem

- name: Publish release folder and SBOM to crakit
  uses: arifbalik/crakit/actions/release@main
  with:
    url: ${{ vars.CRA_INGEST_URL }}
    token: ${{ secrets.CRA_INGEST_TOKEN }}
    product: my-gateway
    version: ${{ github.ref_name }}
    sbom: spdx/my-gateway.cdx.json
    firmware: dist/my-gateway.raucb
    files: dist/
```

For embedded bootloaders that place the signature inside an image header (such as MCUboot), compute
the digest in your build step, pass `digest:` to `actions/sign`, and embed
`steps.sign.outputs.signature` and `steps.sign.outputs.key-hash` before calling `actions/release`.

## Per-key token scoping

Set `SIGN_TOKENS_FILE` on `triage-bridge` to a file containing `key=token` lines (one per line) to
scope each CI repository to its own Transit key. When a key appears in `SIGN_TOKENS_FILE`, only its
mapped token is accepted for `POST /v1/sign` and `GET /v1/sign/keys/<key>`.

## Key rotation and lifecycle (`crakit sign`)

`triage-bridge` intentionally holds a read-and-sign-only token (`crakit-signer`) and cannot rotate keys.
For routine key management without using the OpenBao root token, create a separate `crakit-key-admin`
policy and mint a short-lived or operator-held token (store it outside the repo with mode `0400`):

```sh
docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=<ROOT_TOKEN> crakit-openbao-1 \
  bao policy write crakit-key-admin - << 'HCL'
path "transit/keys" {
  capabilities = ["list"]
}
path "transit/keys/*" {
  capabilities = ["read"]
}
path "transit/keys/+/rotate" {
  capabilities = ["update"]
}
path "transit/keys/+/config" {
  capabilities = ["update"]
}
HCL
```

`crakit sign` talks directly to OpenBao over the local Docker bridge by auto-discovering the running
`openbao` container (or using `--addr` / `BAO_ADDR`), and never accepts tokens as CLI flag values. Pass
the operator token via `BAO_TOKEN` or `--token-file <path>` (`-` reads from stdin).

```sh
# Check OpenBao seal status (no token required):
crakit sign status

# List all Transit keys, versions, auto-rotate policy, and public key hashes:
crakit sign keys --token-file /path/to/key-admin.token

# Inspect all versions of one key (falls back to secrets/openbao-signer.token for read-only lookup):
crakit sign show my-gateway
crakit sign show my-gateway --version 1 --out my-gateway-v1.pub.pem

# Rotate a key, export the new public key PEM, and optionally schedule automatic rotation:
crakit sign rotate my-gateway \
  --token-file /path/to/key-admin.token \
  --public-key-out my-gateway-v2.pub.pem \
  --auto-rotate-period 90d

# Later, after devices and verifiers have migrated to v2, retire v1 from Transit verification:
crakit sign config my-gateway \
  --token-file /path/to/key-admin.token \
  --min-decryption-version 2
```

Add `--json` to any `crakit sign` subcommand for machine-readable output.

Recommended staged rotation procedure for embedded fleets:

1. Rotate the key (`crakit sign rotate <key> --public-key-out <key>-vN.pub.pem`) while leaving
   `min_decryption_version` unchanged so older releases remain verifiable via
   `GET /v1/sign/keys/<key>?version=<old>`.
2. Roll out the new public key to devices, bootloaders, and CI verifiers. All new `POST /v1/sign` calls
   sign immediately with the new `latest_version` and return its `key_version` and `key_hash_sha256`.
3. Once older versions no longer need verification (or immediately during key compromise response), raise
   `min_decryption_version` with `crakit sign config <key> --min-decryption-version <N>`.

## Optional PKCS#11 and HSM auto-unseal

By default, `crakit` runs OpenBao with Shamir manual unseal so a stolen or powered-off appliance cannot
sign artifacts until an operator supplies the unseal key after boot. If your deployment requires unattended
reboots backed by hardware key protection, OpenBao supports optional auto-unseal.

### OpenBao 2.7 PKCS#11 architecture notes

OpenBao is MPL-2.0 open source and does not require an Enterprise license for PKCS#11 auto-unseal.
However, starting in OpenBao 2.6 and finalized in 2.7 (`openbao/openbao:2.7.4`), PKCS#11 auto-unseal is no
longer compiled into the core `bao` binary and upstream retired the dedicated `openbao-hsm` images.
Instead, PKCS#11 runs as an external CGO KMS plugin (`openbao-plugin-kms-pkcs11`).

Three practical constraints apply to `crakit`'s container setup:

1. No runtime plugin downloads on `signing_internal`: because `signing_internal` is `internal: true` with
   no internet egress, pre-stage the `openbao-plugin-kms-pkcs11` binary on the host, mount it read-only
   into `plugin_directory`, and pin its `sha256sum` in `config/openbao/config.hcl`.
2. Libc and device compatibility: `openbao/openbao:2.7.4` is Alpine (`musl`), while many vendor PKCS#11
   shared libraries (`.so`) are built against `glibc` and require USB or PCIe pass-through (such as
   `/dev/bus/usb`) or a host-side PKCS#11 proxy (such as `p11-kit` or a network HSM client). Use a
   glibc-compatible container image or build the plugin against matching system libraries for your HSM
   vendor module.
3. Pre-created wrapping key: OpenBao does not generate the wrapping key inside the HSM automatically.
   Create a non-extractable AES-256 (or RSA) key on the HSM token before initializing or migrating OpenBao:

   ```sh
   pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
     --token-label "crakit-seal" \
     --pin "<HSM_USER_PIN>" \
     --keygen \
     --key-type aes:32 \
     --label "openbao-unseal-key" \
     --sensitive \
     --undestroyable
   ```

### Example OpenBao 2.7 PKCS#11 configuration

Mount the pre-staged plugin binary and vendor PKCS#11 module read-only into the `openbao` container via a
local Compose override, inject the token PIN via a secret-backed `BAO_HSM_PIN` environment variable rather
than committing `pin` into git, and add the `plugin` and `seal` stanzas to `config/openbao/config.hcl`:

```hcl
plugin_directory = "/openbao/plugins"

plugin "kms" "pkcs11" {
  command     = "openbao-plugin-kms-pkcs11"
  binary_name = "openbao-plugin-kms-pkcs11"
  sha256sum   = "<SHA256_OF_PLUGIN_BINARY>"
  version     = "v0.3.0"
}

seal "pkcs11" {
  lib         = "/usr/lib/pkcs11/vendor-pkcs11.so"
  token_label = "crakit-seal"
  key_label   = "openbao-unseal-key"
  # Supply the user PIN via BAO_HSM_PIN from a host secret instead of hardcoding pin here.
}
```

### Built-in auto-unseal alternatives (no CGO plugin)

OpenBao 2.7 keeps two auto-unseal mechanisms built into the core binary:

- Transit seal (`seal "transit"`): delegates auto-unseal to a separate upstream OpenBao instance's Transit
  engine (which may itself be backed by an HSM). Requires permitting egress from `openbao` to that upstream
  OpenBao endpoint.
- Static seal (`seal "static"`): uses a 32-byte AES-256 key loaded via `file://` or `env://`. Only use
  this when the host platform already provides hardware-backed secret release (for example LUKS plus TPM2);
  storing a static key on an unencrypted or auto-unlocked root disk removes offline-theft protection.

### Migrating between Shamir and auto-unseal

Always capture a verified Raft backup (`./host/backup.sh` or `bao operator raft snapshot save`) before
changing the seal configuration.

Shamir to auto-unseal:

1. Add the `seal "pkcs11"` (plus `plugin "kms" "pkcs11"`), `seal "transit"`, or `seal "static"` stanza to
   `config/openbao/config.hcl` and restart `openbao`.
2. Verify OpenBao reports a pending seal migration (`crakit sign status`), then supply your existing
   Shamir unseal key share(s) with `-migrate`:

   ```sh
   docker exec -e BAO_ADDR=http://127.0.0.1:8200 crakit-openbao-1 \
     bao operator unseal -migrate
   ```

3. Once the threshold is met, OpenBao re-wraps the root key with the new seal. Your former Shamir unseal
   keys become recovery keys: store them offline for root-token generation or future seal migration. They
   do not unseal the server while auto-unseal is active.

Auto-unseal back to Shamir:

1. Keep the HSM or auto-unseal backend reachable during migration.
2. Add `disabled = "true"` inside the existing `seal` stanza in `config/openbao/config.hcl` and restart
   `openbao`.
3. Run `bao operator unseal -migrate` and supply the recovery keys. Once complete, remove the disabled
   `seal` stanza and restart `openbao`.

For operators who prefer manual Shamir unseal without SSH, open the admin web UI at
`https://admin.<domain>` (gated behind `admin-allowlist` and Authelia SSO or `secrets/admin-ui.pass`)
to inspect seal status, submit Shamir unseal key shares over HTTPS, inspect Transit public keys, and
review recent signing audit entries. Unseal shares are forwarded directly to OpenBao and are never
persisted or logged.
