import crypto from 'node:crypto';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  buildMultipartBody,
  composeNetwork,
  CRA_DOMAIN,
  CRAKIT_BIN,
  CRAKIT_DIR,
  dockerRunNode,
  DTRACK_API_KEY_FILE,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  INGEST_TOKEN_FILE,
  OSCRAT_EMAIL,
  OSCRAT_PASS_FILE,
  OSCRAT_TEAM_SLUG,
  oscratApiLogin,
  pollUntil,
  readEnvFile,
  readSecretFile,
  runExec,
  serviceUrl,
  sha256Hex,
} from './helpers.mjs';

test.describe('Product onboarding and CI release ingest', () => {
  test('registers demo-gw product via crakit product add and verifies DT v5 + OSCRAT', async () => {
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping host-local CLI product add)');

    // Retry once if OSCRAT's per-IP credentials login rate limiter triggers right after UI login tests.
    await pollUntil(
      async () => {
        const res = runExec(CRAKIT_BIN, ['product', 'add', 'demo-gw', '--name', 'Demo Gateway'], {
          cwd: CRAKIT_DIR,
          timeoutMs: 60_000,
          allowFailure: true,
        });
        if (res.status === 0) {
          return true;
        }
        if ((res.stderr || '').includes('oscrat_auth_401')) {
          return false;
        }
        throw new Error(`crakit product add failed (exit ${res.status}):\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
      },
      { timeoutMs: 75_000, intervalMs: 10_000, label: 'crakit product add demo-gw' },
    );

    const dtKey = readSecretFile(DTRACK_API_KEY_FILE, 'DTRACK_API_KEY_FILE');
    const dtResp = await httpsRequest(serviceUrl('sbom-api', '/api/v1/project?name=demo-gw'), {
      headers: { 'X-Api-Key': dtKey, Accept: 'application/json' },
    });
    expect(dtResp.status).toBe(200);
    const projects = dtResp.json();
    expect(projects.some((p) => p.name === 'demo-gw')).toBe(true);

    const oscrat = await oscratApiLogin();
    const prodResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
      headers: { Accept: 'application/json' },
    });
    expect(prodResp.status).toBe(200);
    const products = prodResp.json()?.data || [];
    expect(products.some((p) => p.name === 'Demo Gateway')).toBe(true);
  });

  test('ingests SBOM and 2 MiB firmware via POST /v1/release into DT v5 and SeaweedFS', async () => {
    const ingestToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
    const dtKey = readSecretFile(DTRACK_API_KEY_FILE, 'DTRACK_API_KEY_FILE');

    const sbomObj = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        component: {
          type: 'firmware',
          name: 'demo-gw',
          version: '1.0.0',
        },
      },
      components: [
        {
          type: 'library',
          name: 'openssl',
          version: '3.0.13',
          purl: 'pkg:deb/debian/openssl@3.0.13-1',
        },
      ],
    };
    const sbomBuf = Buffer.from(JSON.stringify(sbomObj, null, 2) + '\n', 'utf8');
    const fwBuf = crypto.randomBytes(2 * 1024 * 1024);

    const sbomSha = sha256Hex(sbomBuf);
    const fwSha = sha256Hex(fwBuf);

    const mp = buildMultipartBody(
      { product: 'demo-gw', version: '1.0.0' },
      [
        { field: 'sbom', filename: 'demo-gw.cdx.json', contentType: 'application/json', data: sbomBuf },
        { field: 'firmware', filename: 'demo-gw-1.0.0.raucb', contentType: 'application/octet-stream', data: fwBuf },
      ],
    );

    const resp = await httpsRequest(serviceUrl('ingest', '/v1/release'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ingestToken}`,
        'Content-Type': mp.contentType,
        Accept: 'application/json',
      },
      body: mp.body,
      timeoutMs: 60_000,
    });

    expect(resp.status, `Ingest failed: HTTP ${resp.status}: ${resp.body}`).toBe(201);
    const body = resp.json();
    expect(body?.sha256?.['demo-gw.cdx.json']).toBe(sbomSha);
    expect(body?.sha256?.['demo-gw-1.0.0.raucb']).toBe(fwSha);
    expect(['http_200', 'http_201', 'http_202']).toContain(body?.results?.dtrack);
    expect(['http_200', 'http_201']).toContain(body?.results?.seaweedfs?.['demo-gw.cdx.json']);
    expect(['http_200', 'http_201']).toContain(body?.results?.seaweedfs?.['demo-gw-1.0.0.raucb']);

    // Poll Dependency-Track v5 until demo-gw@1.0.0 is visible.
    await pollUntil(
      async () => {
        const dtResp = await httpsRequest(serviceUrl('sbom-api', '/api/v1/project?name=demo-gw'), {
          headers: { 'X-Api-Key': dtKey, Accept: 'application/json' },
        });
        if (dtResp.status !== 200) {
          return false;
        }
        return dtResp.json().some((p) => p.name === 'demo-gw' && p.version === '1.0.0');
      },
      { timeoutMs: 45_000, intervalMs: 2_000, label: 'DT v5 demo-gw@1.0.0 project' },
    );

    // When running host-local, verify SeaweedFS S3 SigV4 readback & SHA-256 inside archive_internal.
    if (HAS_CRAKIT_DIR) {
      const env = readEnvFile(path.join(CRAKIT_DIR, '.env'));
      const s3Bucket = env.S3_BUCKET || 'cra-evidence';

      dockerRunNode({
        network: composeNetwork('archive_internal'),
        volumes: [`${path.join(CRAKIT_DIR, 'secrets/seaweed-s3.json')}:/run/secrets/seaweed-s3.json:ro`],
        env: {
          S3_BUCKET: s3Bucket,
          SBOM_SHA: sbomSha,
          SBOM_LEN: String(sbomBuf.length),
          FW_SHA: fwSha,
          FW_LEN: String(fwBuf.length),
        },
        script: `
          import crypto from "node:crypto";
          import fs from "node:fs";

          const cfg = JSON.parse(fs.readFileSync("/run/secrets/seaweed-s3.json", "utf8"));
          const ident = (cfg.identities || []).find((i) => i.name === "cra-archive") || (cfg.identities || [])[0];
          const cred = ident?.credentials?.[0];
          if (!cred?.accessKey || !cred?.secretKey) {
            throw new Error("Missing cra-archive credentials in seaweed-s3.json");
          }

          const bucket = process.env.S3_BUCKET || "cra-evidence";
          const host = "seaweedfs:8333";
          const emptyHash = crypto.createHash("sha256").update("").digest("hex");
          const sha256Hex = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
          const hmac = (key, msg) => crypto.createHmac("sha256", key).update(msg, "utf8").digest();

          async function getAndVerify(name, expectedSha, expectedLen) {
            const objPath = \`/\${bucket}/demo-gw/v1.0.0/\${name}\`;
            const now = new Date();
            const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\\.\\d{3}Z$/, "Z");
            const dateStamp = amzDate.slice(0, 8);
            const canonHdrs = \`host:\${host}\\nx-amz-content-sha256:\${emptyHash}\\nx-amz-date:\${amzDate}\\n\`;
            const signedHdrs = "host;x-amz-content-sha256;x-amz-date";
            const canonReq = \`GET\\n\${objPath}\\n\\n\${canonHdrs}\\n\${signedHdrs}\\n\${emptyHash}\`;
            const scope = \`\${dateStamp}/us-east-1/s3/aws4_request\`;
            const sts = \`AWS4-HMAC-SHA256\\n\${amzDate}\\n\${scope}\\n\${sha256Hex(canonReq)}\`;
            const kDate = hmac("AWS4" + cred.secretKey, dateStamp);
            const kRegion = hmac(kDate, "us-east-1");
            const kService = hmac(kRegion, "s3");
            const kSigning = hmac(kService, "aws4_request");
            const sig = crypto.createHmac("sha256", kSigning).update(sts, "utf8").digest("hex");

            const resp = await fetch(\`http://\${host}\${objPath}\`, {
              method: "GET",
              headers: {
                "x-amz-date": amzDate,
                "x-amz-content-sha256": emptyHash,
                Authorization: \`AWS4-HMAC-SHA256 Credential=\${cred.accessKey}/\${scope}, SignedHeaders=\${signedHdrs}, Signature=\${sig}\`,
              },
            });
            if (resp.status !== 200) {
              throw new Error(\`SeaweedFS GET \${objPath} expected 200, got \${resp.status}: \${await resp.text()}\`);
            }
            const buf = Buffer.from(await resp.arrayBuffer());
            if (buf.length !== expectedLen) {
              throw new Error(\`SeaweedFS \${name} size mismatch: got \${buf.length}, want \${expectedLen}\`);
            }
            const gotSha = sha256Hex(buf);
            if (gotSha !== expectedSha) {
              throw new Error(\`SeaweedFS \${name} sha256 mismatch: got \${gotSha}, want \${expectedSha}\`);
            }
          }

          await getAndVerify("demo-gw.cdx.json", process.env.SBOM_SHA, Number(process.env.SBOM_LEN));
          await getAndVerify("demo-gw-1.0.0.raucb", process.env.FW_SHA, Number(process.env.FW_LEN));
        `,
      });
    }
  });

  test('renders ingested product in OSCRAT UI and Dependency-Track UI', async ({ browser }) => {
    const ssoEnabled = hasProfile('sso');

    // 1. OSCRAT UI: confirm Demo Gateway renders in team products list.
    const oscratCtx = await browser.newContext(ssoEnabled ? { storageState: authStatePath() } : {});
    const oscratPage = await oscratCtx.newPage();
    const oscratWatcher = attachErrorWatchers(oscratPage);
    try {
      await oscratPage.goto(serviceUrl('oscrat', '/auth/login'), { waitUntil: 'networkidle' });
      if (ssoEnabled) {
        const ssoBtn = oscratPage.getByRole('button', { name: /Authelia SSO/i });
        if (await ssoBtn.isVisible({ timeout: 5_000 }).catch(() => false)) {
          await ssoBtn.click();
          await oscratPage.waitForURL(
            (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
            { timeout: 45_000 },
          );
        }
      } else {
        const password = readSecretFile(OSCRAT_PASS_FILE, 'OSCRAT_PASS_FILE');
        await oscratPage.locator('input[name="email"]').fill(OSCRAT_EMAIL);
        await oscratPage.locator('input[name="password"]').fill(password);
        await oscratPage.locator('button[type="submit"]').click();
        await oscratPage.waitForURL(
          (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
          { timeout: 30_000 },
        );
      }

      await oscratPage.goto(serviceUrl('oscrat', `/teams/${OSCRAT_TEAM_SLUG}/products`), {
        waitUntil: 'networkidle',
      });
      await expect(oscratPage.getByText(/Demo Gateway|demo-gw/i).first()).toBeVisible({ timeout: 25_000 });
      oscratWatcher.assertClean();
    } finally {
      await oscratCtx.close();
    }

    // 2. Dependency-Track UI: confirm demo-gw project renders under /projects (when SSO is active).
    if (ssoEnabled) {
      const dtCtx = await browser.newContext({ storageState: authStatePath() });
      const dtPage = await dtCtx.newPage();
      const dtWatcher = attachErrorWatchers(dtPage);
      try {
        await dtPage.goto(serviceUrl('sbom', '/'), { waitUntil: 'networkidle' });
        const oidcButton = dtPage.locator('button:has(img[alt*="OpenID" i])').first();
        await expect(oidcButton).toBeVisible({ timeout: 20_000 });
        await oidcButton.click();
        await dtPage.waitForURL(
          (url) =>
            url.hostname === `sbom.${CRA_DOMAIN}` &&
            !url.pathname.startsWith('/login') &&
            !url.pathname.includes('oidc-callback'),
          { timeout: 45_000 },
        );
        await dtPage.waitForLoadState('networkidle');
        await expect(dtPage.getByText(/Portfolio Vulnerabilities/i).first()).toBeVisible({ timeout: 25_000 });
        await dtPage.getByRole('link', { name: /Projects/i }).first().click();
        await dtPage.waitForURL((url) => url.pathname.startsWith('/projects'), { timeout: 20_000 });
        await expect(dtPage.getByText('demo-gw').first()).toBeVisible({ timeout: 25_000 });
        dtWatcher.assertClean();
      } finally {
        await dtCtx.close();
      }
    }
  });
});
