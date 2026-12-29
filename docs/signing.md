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

Returns public key metadata (`key`, `key_type`, `latest_version`, `key_hash_sha256`, `public_key_pem`)
for verification or factory provisioning without granting OpenBao access.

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
