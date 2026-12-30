import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  buildMultipartBody,
  CRAKIT_BIN,
  CRAKIT_DIR,
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  INGEST_TOKEN_FILE,
  pollUntil,
  readSecretFile,
  runExec,
  serviceUrl,
  sha256Hex,
} from './helpers.mjs';

const SIGNER_POLICY_HCL = `path "transit/sign/*" {
  capabilities = ["update"]
}
path "transit/keys/*" {
  capabilities = ["read"]
}
`;

const KEY_ADMIN_POLICY_HCL = `path "transit/keys" {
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
`;

// ASN.1 SubjectPublicKeyInfo header for a 32-byte raw Ed25519 public key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function parseEd25519PublicKey(rawKey) {
  const trimmed = (rawKey || '').trim();
  if (!trimmed) {
    throw new Error('Empty public key returned by signing API');
  }
  if (trimmed.includes('-----BEGIN ')) {
    return crypto.createPublicKey(trimmed);
  }
  const rawBytes = Buffer.from(trimmed, 'base64');
  if (rawBytes.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${rawBytes.length} bytes`);
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawBytes]);
  return crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
}

function verifyEd25519DigestSignature(digestBytes, signatureBase64, rawPublicKey) {
  const pubKey = parseEd25519PublicKey(rawPublicKey);
  const sigBytes = Buffer.from(signatureBase64, 'base64');
  expect(sigBytes.length, 'Ed25519 signature must be 64 bytes').toBe(64);
  return crypto.verify(null, digestBytes, pubKey, sigBytes);
}

function baoExec(args, { token = '', input = undefined, allowFailure = false } = {}) {
  const execArgs = ['exec', '-T', '-e', 'BAO_ADDR=http://127.0.0.1:8200'];
  const env = { ...process.env };
  if (token) {
    execArgs.push('-e', 'BAO_TOKEN');
    env.BAO_TOKEN = token;
  }
  execArgs.push('openbao', ...args);
  return dockerCompose(execArgs, {
    profiles: ['signing'],
    env,
    input,
    allowFailure,
  });
}

test.describe('OpenBao Transit KMS signing profile', () => {
  test('initializes OpenBao, signs via HTTPS API, verifies Ed25519 signatures, and rotates keys via crakit sign', async () => {
    test.setTimeout(240_000);
    test.skip(!hasProfile('signing'), 'signing profile not in CRA_PROFILES');
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (signing lifecycle drill requires host-local Compose stack)');

    const signTokenFile = (process.env.SIGN_TOKEN_FILE || '').trim()
      ? path.resolve(process.env.SIGN_TOKEN_FILE.trim())
      : path.join(CRAKIT_DIR, 'secrets', 'sign.token');
    const signToken = readSecretFile(signTokenFile, 'SIGN_TOKEN_FILE');
    const ingestToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');

    // Keep sensitive OpenBao bootstrap materials inside a 0700 temp dir inside the disposable stack dir.
    const tmpDir = fs.mkdtempSync(path.join(CRAKIT_DIR, '.e2e-signing-'));
    fs.chmodSync(tmpDir, 0o700);
    const unsealKeyFile = path.join(tmpDir, 'unseal.key');
    const rootTokenFile = path.join(tmpDir, 'root.token');
    const keyAdminTokenFile = path.join(tmpDir, 'key-admin.token');
    const rotatedPubOut = path.join(tmpDir, 'demo-fw-v2.pub');

    const crakitSign = (args, { allowFailure = false } = {}) =>
      runExec(CRAKIT_BIN, ['sign', ...args], {
        cwd: CRAKIT_DIR,
        allowFailure,
      });

    try {
      // 1. Wait for OpenBao HTTP API to come up and report seal-status via `crakit sign status`.
      const initialStatus = await pollUntil(
        async () => {
          const res = crakitSign(['status', '--json'], { allowFailure: true });
          if (res.status !== 0) {
            return null;
          }
          return JSON.parse(res.stdout);
        },
        { timeoutMs: 90_000, intervalMs: 2_000, label: 'crakit sign status (openbao reachable)' },
      );

      // 2. Initialize and unseal OpenBao (never printing secrets or passing them in argv).
      expect(initialStatus.initialized, 'Disposable OpenBao stack should start uninitialized').toBe(false);

      const initRes = baoExec(['bao', 'operator', 'init', '-key-shares=1', '-key-threshold=1', '-format=json']);
      const initJson = JSON.parse(initRes.stdout);
      const unsealKey = initJson?.unseal_keys_b64?.[0] || '';
      const rootToken = initJson?.root_token || '';
      expect(unsealKey.length, 'OpenBao init must return an unseal key').toBeGreaterThan(0);
      expect(rootToken.length, 'OpenBao init must return a root token').toBeGreaterThan(0);

      fs.writeFileSync(unsealKeyFile, `${unsealKey}\n`, { mode: 0o600 });
      fs.writeFileSync(rootTokenFile, `${rootToken}\n`, { mode: 0o600 });

      baoExec(['sh', '-eu', '-c', 'bao operator unseal "$(cat)" >/dev/null'], {
        input: `${unsealKey}\n`,
      });

      const unsealedStatus = await pollUntil(
        async () => {
          const res = crakitSign(['status', '--json'], { allowFailure: true });
          if (res.status !== 0) {
            return null;
          }
          const st = JSON.parse(res.stdout);
          return st.initialized && !st.sealed ? st : null;
        },
        { timeoutMs: 30_000, intervalMs: 1_000, label: 'OpenBao unsealed status' },
      );
      expect(unsealedStatus.initialized).toBe(true);
      expect(unsealedStatus.sealed).toBe(false);

      // 3. Enable Transit engine, create non-exportable ed25519 key `demo-fw`, and configure least-privilege policies.
      baoExec(['bao', 'secrets', 'enable', 'transit'], { token: rootToken });
      baoExec(['bao', 'write', '-f', 'transit/keys/demo-fw', 'type=ed25519', 'exportable=false'], {
        token: rootToken,
      });

      baoExec(['bao', 'policy', 'write', 'crakit-signer', '-'], {
        token: rootToken,
        input: SIGNER_POLICY_HCL,
      });
      baoExec(['bao', 'policy', 'write', 'crakit-key-admin', '-'], {
        token: rootToken,
        input: KEY_ADMIN_POLICY_HCL,
      });

      const signerTokRes = baoExec(
        ['bao', 'token', 'create', '-policy=crakit-signer', '-orphan', '-no-default-policy', '-period=1h', '-format=json'],
        { token: rootToken },
      );
      const signerToken = JSON.parse(signerTokRes.stdout)?.auth?.client_token || '';
      expect(signerToken.length, 'crakit-signer token must be minted').toBeGreaterThan(0);

      const keyAdminTokRes = baoExec(
        ['bao', 'token', 'create', '-policy=crakit-key-admin', '-orphan', '-no-default-policy', '-period=1h', '-format=json'],
        { token: rootToken },
      );
      const keyAdminToken = JSON.parse(keyAdminTokRes.stdout)?.auth?.client_token || '';
      expect(keyAdminToken.length, 'crakit-key-admin token must be minted').toBeGreaterThan(0);
      fs.writeFileSync(keyAdminTokenFile, `${keyAdminToken}\n`, { mode: 0o600 });

      // Wire secrets/openbao-signer.token (mode 0444 so UID 1000 triage-bridge can read it) and recreate triage-bridge.
      const signerTokenPath = path.join(CRAKIT_DIR, 'secrets', 'openbao-signer.token');
      const signerTokenTmp = path.join(CRAKIT_DIR, 'secrets', '.openbao-signer.token.tmp');
      fs.writeFileSync(signerTokenTmp, `${signerToken}\n`, { mode: 0o444 });
      fs.chmodSync(signerTokenTmp, 0o444);
      fs.renameSync(signerTokenTmp, signerTokenPath);

      dockerCompose(['up', '-d', '--force-recreate', '--no-deps', 'triage-bridge'], {
        profiles: ['signing'],
      });

      await pollUntil(
        async () => {
          const res = dockerCompose(
            ['exec', '-T', 'triage-bridge', '/crakit', 'health', 'http://127.0.0.1:8090/health'],
            { profiles: ['signing'], allowFailure: true },
          );
          return res.status === 0;
        },
        { timeoutMs: 45_000, intervalMs: 1_500, label: 'triage-bridge /health after signer token wire-up' },
      );

      // 4. Negative auth checks: missing Bearer token and ingest token must return 401.
      const signUrl = serviceUrl('sign', '/v1/sign');
      const keyUrl = serviceUrl('sign', '/v1/sign/keys/demo-fw');

      const noAuthSign = await httpsRequest(signUrl, {
        method: 'POST',
        json: { key: 'demo-fw', digest: sha256Hex('unauthenticated') },
      });
      expect(noAuthSign.status, `Expected 401 without Bearer token, got ${noAuthSign.status}: ${noAuthSign.body}`).toBe(401);

      const noAuthKey = await httpsRequest(keyUrl);
      expect(noAuthKey.status, `Expected 401 on key lookup without Bearer token, got ${noAuthKey.status}`).toBe(401);

      const ingestAuthSign = await httpsRequest(signUrl, {
        method: 'POST',
        headers: { Authorization: `Bearer ${ingestToken}` },
        json: { key: 'demo-fw', digest: sha256Hex('wrong-scope') },
      });
      expect(ingestAuthSign.status, 'Ingest token must not be accepted on /v1/sign').toBe(401);

      // 5. Fetch v1 public key via GET /v1/sign/keys/demo-fw.
      const keyV1Resp = await httpsRequest(keyUrl, {
        headers: { Authorization: `Bearer ${signToken}`, Accept: 'application/json' },
      });
      expect(keyV1Resp.status, `GET /v1/sign/keys/demo-fw failed: ${keyV1Resp.body}`).toBe(200);
      const keyV1 = keyV1Resp.json();
      expect(keyV1.backend).toBe('openbao-transit');
      expect(keyV1.key).toBe('demo-fw');
      expect(keyV1.key_type).toBe('ed25519');
      expect(keyV1.key_version).toBe(1);
      expect(keyV1.latest_version).toBe(1);
      expect(keyV1.key_hash_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(keyV1.public_key_pem).toBeTruthy();

      // 6. Test POST /v1/sign with multipart file stream upload and verify Ed25519 signature.
      const fwBytes = crypto.randomBytes(65536);
      const fwDigestBytes = crypto.createHash('sha256').update(fwBytes).digest();
      const fwDigestHex = fwDigestBytes.toString('hex');
      const mp = buildMultipartBody(
        { key: 'demo-fw', hash_algorithm: 'sha2-256' },
        [{ field: 'file', filename: 'demo-fw-1.0.0.bin', contentType: 'application/octet-stream', data: fwBytes }],
      );
      const streamSignResp = await httpsRequest(signUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${signToken}`,
          Accept: 'application/json',
          'Content-Type': mp.contentType,
        },
        body: mp.body,
      });
      expect(streamSignResp.status, `Multipart POST /v1/sign failed: ${streamSignResp.body}`).toBe(200);
      const streamSign = streamSignResp.json();
      expect(streamSign.status).toBe('signed');
      expect(streamSign.key).toBe('demo-fw');
      expect(streamSign.key_version).toBe(1);
      expect(streamSign.file).toBe('demo-fw-1.0.0.bin');
      expect(streamSign.file_size).toBe(fwBytes.length);
      expect(streamSign.digest).toBe(fwDigestHex);
      expect(streamSign.public_key_pem).toBe(keyV1.public_key_pem);
      expect(
        verifyEd25519DigestSignature(fwDigestBytes, streamSign.signature, keyV1.public_key_pem),
        'Ed25519 signature over streamed file SHA-256 digest failed crypto.verify',
      ).toBe(true);

      // 7. Test POST /v1/sign with caller-computed SHA-256 digest JSON and verify Ed25519 signature.
      const jsonPayload = Buffer.from('crakit-e2e-ed25519-digest-verification-payload', 'utf8');
      const jsonDigestBytes = crypto.createHash('sha256').update(jsonPayload).digest();
      const jsonDigestHex = jsonDigestBytes.toString('hex');
      const digestSignResp = await httpsRequest(signUrl, {
        method: 'POST',
        headers: { Authorization: `Bearer ${signToken}`, Accept: 'application/json' },
        json: {
          key: 'demo-fw',
          digest: jsonDigestHex,
          hash_algorithm: 'sha2-256',
        },
      });
      expect(digestSignResp.status, `JSON digest POST /v1/sign failed: ${digestSignResp.body}`).toBe(200);
      const digestSign = digestSignResp.json();
      expect(digestSign.status).toBe('signed');
      expect(digestSign.key_version).toBe(1);
      expect(digestSign.digest).toBe(jsonDigestHex);
      expect(
        verifyEd25519DigestSignature(jsonDigestBytes, digestSign.signature, keyV1.public_key_pem),
        'Ed25519 signature over caller-computed SHA-256 digest failed crypto.verify',
      ).toBe(true);

      // 8. Exercise `crakit sign` CLI lifecycle: status, keys, show, least-privilege refusal, rotate, config.
      const statusText = crakitSign(['status']).stdout;
      expect(statusText).toContain('unsealed');

      const keysJson = JSON.parse(crakitSign(['keys', '--token-file', keyAdminTokenFile, '--json']).stdout);
      const demoKey = keysJson.find((k) => k.key === 'demo-fw');
      expect(demoKey, 'crakit sign keys must list demo-fw').toBeTruthy();
      expect(demoKey.key_type).toBe('ed25519');
      expect(demoKey.latest_version).toBe(1);
      expect(demoKey.exportable).toBe(false);

      // `crakit sign show` falls back to secrets/openbao-signer.token for read-only lookup.
      const showJson = JSON.parse(crakitSign(['show', 'demo-fw', '--json']).stdout);
      expect(showJson.key).toBe('demo-fw');
      expect(showJson.latest_version).toBe(1);
      expect(showJson.key_hash_sha256).toBe(keyV1.key_hash_sha256);

      // Confirm least-privilege signer token is refused on `rotate`.
      const refusedRotate = crakitSign(['rotate', 'demo-fw', '--token-file', signerTokenPath], {
        allowFailure: true,
      });
      expect(refusedRotate.status, 'crakit-signer token must be refused on key rotation').not.toBe(0);
      expect((refusedRotate.stderr + refusedRotate.stdout).toLowerCase()).toMatch(/permission denied|403/);

      // Rotate key to v2 with operator `crakit-key-admin` token and export public key.
      const rotateJson = JSON.parse(
        crakitSign([
          'rotate', 'demo-fw',
          '--token-file', keyAdminTokenFile,
          '--public-key-out', rotatedPubOut,
          '--json',
        ]).stdout,
      );
      expect(rotateJson.status).toBe('rotated');
      expect(rotateJson.previous_version).toBe(1);
      expect(rotateJson.latest_version).toBe(2);
      expect(rotateJson.key_hash_sha256).not.toBe(keyV1.key_hash_sha256);
      expect(fs.existsSync(rotatedPubOut), 'Rotated public key file must be written').toBe(true);
      const exportedV2Pub = fs.readFileSync(rotatedPubOut, 'utf8').trim();
      expect(exportedV2Pub).toBeTruthy();

      // Update min-decryption-version to 2 via `crakit sign config`.
      const configJson = JSON.parse(
        crakitSign([
          'config', 'demo-fw',
          '--token-file', keyAdminTokenFile,
          '--min-decryption-version', '2',
          '--json',
        ]).stdout,
      );
      expect(configJson.status).toBe('configured');
      expect(configJson.latest_version).toBe(2);
      expect(configJson.min_decryption_version).toBe(2);

      // 9. Sign again with v2 and verify against GET /v1/sign/keys/demo-fw?version=2.
      const v2Payload = Buffer.from('crakit-e2e-ed25519-rotated-v2-payload', 'utf8');
      const v2DigestBytes = crypto.createHash('sha256').update(v2Payload).digest();
      const v2SignResp = await httpsRequest(signUrl, {
        method: 'POST',
        headers: { Authorization: `Bearer ${signToken}`, Accept: 'application/json' },
        json: {
          key: 'demo-fw',
          digest: v2DigestBytes.toString('hex'),
          hash_algorithm: 'sha2-256',
        },
      });
      expect(v2SignResp.status, `POST /v1/sign after rotation failed: ${v2SignResp.body}`).toBe(200);
      const v2Sign = v2SignResp.json();
      expect(v2Sign.key_version).toBe(2);

      const keyV2Resp = await httpsRequest(`${keyUrl}?version=2`, {
        headers: { Authorization: `Bearer ${signToken}`, Accept: 'application/json' },
      });
      expect(keyV2Resp.status, `GET /v1/sign/keys/demo-fw?version=2 failed: ${keyV2Resp.body}`).toBe(200);
      const keyV2 = keyV2Resp.json();
      expect(keyV2.key_version).toBe(2);
      expect(keyV2.latest_version).toBe(2);
      expect(keyV2.min_decryption_version).toBe(2);
      expect(keyV2.public_key_pem.trim()).toBe(exportedV2Pub);
      expect(
        verifyEd25519DigestSignature(v2DigestBytes, v2Sign.signature, keyV2.public_key_pem),
        'Ed25519 v2 signature failed crypto.verify against v2 public key',
      ).toBe(true);
      expect(
        verifyEd25519DigestSignature(v2DigestBytes, v2Sign.signature, keyV1.public_key_pem),
        'Ed25519 v2 signature must NOT verify against retired v1 public key',
      ).toBe(false);

      // 10. Verify Admin Web UI browser Shamir unseal + key inspection + signing audit over HTTPS.
      // Seal OpenBao first, then unseal it through POST /admin/api/signing/unseal with local session login.
      const adminPass = readSecretFile(path.join(CRAKIT_DIR, 'secrets', 'admin-ui.pass'), 'admin-ui.pass');
      baoExec(['bao', 'operator', 'seal'], { token: rootToken });

      const loginResp = await httpsRequest(serviceUrl('admin', '/admin/api/login'), {
        method: 'POST',
        headers: { 'X-Requested-With': 'crakit-admin', Accept: 'application/json' },
        json: { username: 'admin', password: adminPass },
      });
      expect(loginResp.status, `Admin UI login failed: ${loginResp.body}`).toBe(200);
      const rawSetCookie = loginResp.headers['set-cookie'];
      const cookieVal = (Array.isArray(rawSetCookie) ? rawSetCookie[0] : rawSetCookie || '').split(';')[0];
      expect(cookieVal).toContain('crakit_admin_session=');

      const adminHeaders = {
        Cookie: cookieVal,
        'X-Requested-With': 'crakit-admin',
        Accept: 'application/json',
      };

      const sealedStatusResp = await httpsRequest(serviceUrl('admin', '/admin/api/signing/status'), {
        headers: adminHeaders,
      });
      expect(sealedStatusResp.status).toBe(200);
      expect(sealedStatusResp.json()?.seal?.sealed).toBe(true);

      const unsealResp = await httpsRequest(serviceUrl('admin', '/admin/api/signing/unseal'), {
        method: 'POST',
        headers: adminHeaders,
        json: { key: unsealKey },
      });
      expect(unsealResp.status, `Admin UI unseal failed: ${unsealResp.body}`).toBe(200);
      expect(unsealResp.json()?.seal?.sealed).toBe(false);
      expect(unsealResp.body).not.toContain(unsealKey);

      const adminAuditResp = await httpsRequest(serviceUrl('admin', '/admin/api/signing/audit'), {
        headers: adminHeaders,
      });
      expect(adminAuditResp.status).toBe(200);
      expect(adminAuditResp.body).not.toContain(unsealKey);
      const auditEntries = adminAuditResp.json()?.entries || [];
      expect(auditEntries.some((e) => e.action === 'unseal' && e.status === 'unsealed')).toBe(true);
      expect(auditEntries.some((e) => e.action === 'sign' && e.key === 'demo-fw')).toBe(true);

      const adminKeyResp = await httpsRequest(serviceUrl('admin', '/admin/api/signing/keys?key=demo-fw'), {
        headers: adminHeaders,
      });
      expect(adminKeyResp.status).toBe(200);
      expect(adminKeyResp.json()?.keys?.[0]?.latest_version).toBe(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
