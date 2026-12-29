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

  test('ingests SBOM and 2 MiB firmware via POST /v1/release into DT v5, SeaweedFS, and OSCRAT', async () => {
    const ingestToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
    const dtKey = readSecretFile(DTRACK_API_KEY_FILE, 'DTRACK_API_KEY_FILE');
    const demoCommitSha = '1111111122222222333333334444444455555555';

    const sbomObj = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      version: 1,
      metadata: {
        timestamp: '2026-06-01T12:00:00Z',
        tools: {
          components: [{ type: 'application', author: 'Anchore', name: 'syft', version: '1.19.0' }],
        },
        component: {
          type: 'firmware',
          name: 'demo-gw',
          version: '1.0.0',
          description: 'Demo edge gateway firmware image',
          supplier: { name: 'Demo Embedded Labs' },
          licenses: [{ license: { id: 'Apache-2.0' } }],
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
      {
        product: 'demo-gw',
        version: '1.0.0',
        repository_url: 'https://github.com/acme/demo-gw',
        git_ref: 'v1.0.0',
        git_ref_type: 'tag',
        commit_sha: demoCommitSha,
        ci_workflow: 'Release Firmware',
        ci_run_id: '4242',
        ci_run_url: 'https://github.com/acme/demo-gw/actions/runs/4242',
        support_end_date: '2031-06-01',
      },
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
    expect(body?.results?.oscrat).toBe('synced');
    expect(['created', 'exists']).toContain(body?.results?.oscrat_sbom_report);
    expect(['created', 'updated']).toContain(body?.results?.oscrat_repository);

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

    // Verify OSCRAT product/version metadata, SbomReport, OscratRepository, attachments, and Annex VII doc.
    const oscrat = await oscratApiLogin();
    const prodsResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
      headers: { Accept: 'application/json' },
    });
    expect(prodsResp.status).toBe(200);
    const demoProd = (prodsResp.json()?.data || []).find(
      (p) => p.name === 'Demo Gateway' || p.name === 'demo-gw',
    );
    expect(demoProd?.id, `Missing Demo Gateway product in OSCRAT: ${prodsResp.body}`).toBeTruthy();
    expect(demoProd.type).toBe('CONNECTED_DEVICE');
    expect(demoProd.description || '').toContain('Demo edge gateway firmware image');
    expect(demoProd.description || '').toContain('https://github.com/acme/demo-gw');
    expect(demoProd.description || '').toContain('SBOM: 1 components');

    const versResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions`,
      { headers: { Accept: 'application/json' } },
    );
    expect(versResp.status).toBe(200);
    const demoVer = (versResp.json()?.data || []).find((v) => v.version === '1.0.0');
    expect(demoVer?.id, `Missing version 1.0.0 in OSCRAT: ${versResp.body}`).toBeTruthy();
    expect(String(demoVer.releaseDate || '')).toContain('2026-06-01');
    expect(String(demoVer.supportEndDate || '')).toContain('2031-06-01');

    const repoResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions/${demoVer.id}/repositories`,
      { headers: { Accept: 'application/json' } },
    );
    expect(repoResp.status).toBe(200);
    const demoRepo = repoResp.json()?.data;
    expect(demoRepo?.id, `Missing OscratRepository in ${repoResp.body}`).toBeTruthy();
    expect(demoRepo.provider).toBe('GITHUB');
    expect(demoRepo.user).toBe('acme');
    expect(demoRepo.name).toBe('demo-gw');
    expect(demoRepo.repositoryUrl).toBe('https://github.com/acme/demo-gw');
    expect(demoRepo.targetTag).toBe('v1.0.0');
    expect(demoRepo.targetCommit).toBe(demoCommitSha);

    const sbomReportsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions/${demoVer.id}/sbom-reports`,
      { headers: { Accept: 'application/json' } },
    );
    expect(sbomReportsResp.status).toBe(200);
    const sbomReports = sbomReportsResp.json()?.data || [];
    expect(sbomReports.length, `Expected SbomReport row in ${sbomReportsResp.body}`).toBeGreaterThanOrEqual(1);
    if (hasProfile('oscrat-worker')) {
      const doneReport = await pollUntil(
        async () => {
          const r = await oscrat.request(
            'GET',
            `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions/${demoVer.id}/sbom-reports`,
            { headers: { Accept: 'application/json' } },
          );
          if (r.status !== 200) return null;
          const items = r.json()?.data || [];
          const completed = items.find((item) => (item.status || item?.job?.status) === 'COMPLETED');
          const failed = items.find((item) => (item.status || item?.job?.status) === 'FAILED');
          if (failed) {
            throw new Error(`OSCRAT SbomReport import FAILED: ${JSON.stringify(failed)}`);
          }
          return completed || null;
        },
        { timeoutMs: 120_000, intervalMs: 3_000, label: 'OSCRAT SbomReport COMPLETED for demo-gw@1.0.0' },
      );
      expect(doneReport?.sbomData?.overview?.totalComponents || 0).toBeGreaterThanOrEqual(1);
    }

    const attsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions/${demoVer.id}/attachments`,
      { headers: { Accept: 'application/json' } },
    );
    expect(attsResp.status).toBe(200);
    const attNames = (attsResp.json()?.data || []).map((a) => a.name);
    expect(attNames, `Missing SBOM attachment in ${attsResp.body}`).toContain('demo-gw.cdx.json');
    expect(attNames, `Missing release evidence manifest in ${attsResp.body}`).toContain(
      'crakit-release-evidence-1.0.0.json',
    );

    const docsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/documentation?productId=${encodeURIComponent(demoProd.id)}&versionId=${encodeURIComponent(demoVer.id)}`,
      { headers: { Accept: 'application/json' } },
    );
    expect(docsResp.status).toBe(200);
    const docSummary = (docsResp.json()?.data || []).find((d) =>
      String(d.title || '').includes('Release Evidence demo-gw 1.0.0'),
    );
    expect(docSummary?.id, `Missing Release Evidence doc in ${docsResp.body}`).toBeTruthy();

    const docDetailResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/documentation/${docSummary.id}`,
      { headers: { Accept: 'application/json' } },
    );
    expect(docDetailResp.status).toBe(200);
    const docContent = docDetailResp.json()?.data?.content || '';
    expect(docContent).toContain('# Release Evidence: demo-gw 1.0.0');
    expect(docContent).toContain(sbomSha);
    expect(docContent).toContain(fwSha);
    expect(docContent).toContain('https://github.com/acme/demo-gw');
    expect(docContent).toContain('Demo Embedded Labs');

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

  test('converts raw SPDX 2.3 SBOM to CycloneDX 1.5 and auto-creates unregistered product in OSCRAT', async () => {
    const ingestToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
    const dtKey = readSecretFile(DTRACK_API_KEY_FILE, 'DTRACK_API_KEY_FILE');

    const spdxText = [
      'SPDXVersion: SPDX-2.3',
      'DataLicense: CC0-1.0',
      'SPDXID: SPDXRef-DOCUMENT',
      'DocumentName: spdx-auto-gw-2.1.0',
      'DocumentNamespace: https://example.invalid/spdx/spdx-auto-gw-2.1.0',
      'Creator: Tool: crakit-e2e',
      '',
      'PackageName: mbedtls',
      'SPDXID: SPDXRef-Package-mbedtls',
      'PackageVersion: 3.6.0',
      'PackageLicenseConcluded: Apache-2.0',
      'ExternalRef: PACKAGE-MANAGER purl pkg:generic/mbedtls@3.6.0',
      '',
      'PackageName: zephyr',
      'SPDXID: SPDXRef-Package-zephyr',
      'PackageVersion: 3.7.0',
      'PackageLicenseConcluded: Apache-2.0',
      '',
    ].join('\n');
    const spdxBuf = Buffer.from(spdxText, 'utf8');
    const fwBuf = crypto.randomBytes(4096);
    const sigBuf = crypto.randomBytes(64);

    const spdxSha = sha256Hex(spdxBuf);
    const fwSha = sha256Hex(fwBuf);
    const sigSha = sha256Hex(sigBuf);

    const mp = buildMultipartBody(
      {
        product: 'spdx-auto-gw',
        version: '2.1.0',
        hawkbit_type: 'app',
        repository_url: 'https://github.com/acme/spdx-auto-gw',
        git_ref: 'main',
        git_ref_type: 'branch',
      },
      [
        { field: 'sbom', filename: 'spdx-auto-gw.spdx', contentType: 'text/plain', data: spdxBuf },
        { field: 'firmware', filename: 'spdx-auto-gw-2.1.0.bin', contentType: 'application/octet-stream', data: fwBuf },
        { field: 'signature', filename: 'spdx-auto-gw-2.1.0.bin.sig', contentType: 'application/octet-stream', data: sigBuf },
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

    expect(resp.status, `SPDX ingest failed: HTTP ${resp.status}: ${resp.body}`).toBe(201);
    const body = resp.json();
    expect(body?.sha256?.['spdx-auto-gw.spdx']).toBe(spdxSha);
    expect(body?.sha256?.['spdx-auto-gw-2.1.0.bin']).toBe(fwSha);
    expect(body?.sha256?.['spdx-auto-gw-2.1.0.bin.sig']).toBe(sigSha);
    expect(['http_200', 'http_201', 'http_202']).toContain(body?.results?.dtrack);
    expect(['http_200', 'http_201']).toContain(body?.results?.seaweedfs?.['spdx-auto-gw.spdx']);
    expect(['http_200', 'http_201']).toContain(body?.results?.seaweedfs?.['spdx-auto-gw-2.1.0.bin']);
    expect(['http_200', 'http_201']).toContain(body?.results?.seaweedfs?.['spdx-auto-gw-2.1.0.bin.sig']);
    expect(body?.results?.oscrat).toBe('synced');

    // Poll Dependency-Track v5 to verify converted CycloneDX 1.5 BOM + components were ingested.
    const dtProj = await pollUntil(
      async () => {
        const dtResp = await httpsRequest(serviceUrl('sbom-api', '/api/v1/project?name=spdx-auto-gw'), {
          headers: { 'X-Api-Key': dtKey, Accept: 'application/json' },
        });
        if (dtResp.status !== 200) {
          return null;
        }
        return dtResp.json().find((p) => p.name === 'spdx-auto-gw' && p.version === '2.1.0') || null;
      },
      { timeoutMs: 45_000, intervalMs: 2_000, label: 'DT v5 spdx-auto-gw@2.1.0 project' },
    );

    await pollUntil(
      async () => {
        const compResp = await httpsRequest(serviceUrl('sbom-api', `/api/v1/component/project/${dtProj.uuid}`), {
          headers: { 'X-Api-Key': dtKey, Accept: 'application/json' },
        });
        if (compResp.status !== 200) {
          return false;
        }
        const comps = compResp.json();
        return (
          comps.some((c) => c.name === 'mbedtls' && c.version === '3.6.0' && c.purl === 'pkg:generic/mbedtls@3.6.0') &&
          comps.some((c) => c.name === 'zephyr' && c.version === '3.7.0')
        );
      },
      { timeoutMs: 60_000, intervalMs: 2_000, label: 'DT v5 converted SPDX components for spdx-auto-gw@2.1.0' },
    );

    // When host-local, verify SeaweedFS archived the unmodified .spdx file, firmware, and .sig.
    if (HAS_CRAKIT_DIR) {
      const env = readEnvFile(path.join(CRAKIT_DIR, '.env'));
      const s3Bucket = env.S3_BUCKET || 'cra-evidence';

      dockerRunNode({
        network: composeNetwork('archive_internal'),
        volumes: [`${path.join(CRAKIT_DIR, 'secrets/seaweed-s3.json')}:/run/secrets/seaweed-s3.json:ro`],
        env: {
          S3_BUCKET: s3Bucket,
          SPDX_SHA: spdxSha,
          SPDX_LEN: String(spdxBuf.length),
          FW_SHA: fwSha,
          FW_LEN: String(fwBuf.length),
          SIG_SHA: sigSha,
          SIG_LEN: String(sigBuf.length),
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

          async function getAndVerify(name, expectedSha, expectedLen, expectPrefix = "") {
            const objPath = \`/\${bucket}/spdx-auto-gw/v2.1.0/\${name}\`;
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
            if (expectPrefix && !buf.toString("utf8").startsWith(expectPrefix)) {
              throw new Error(\`SeaweedFS \${name} did not retain raw SPDX prefix\`);
            }
          }

          await getAndVerify("spdx-auto-gw.spdx", process.env.SPDX_SHA, Number(process.env.SPDX_LEN), "SPDXVersion: SPDX-2.3");
          await getAndVerify("spdx-auto-gw-2.1.0.bin", process.env.FW_SHA, Number(process.env.FW_LEN));
          await getAndVerify("spdx-auto-gw-2.1.0.bin.sig", process.env.SIG_SHA, Number(process.env.SIG_LEN));
        `,
      });
    }

    // Verify OSCRAT auto-created the unregistered spdx-auto-gw product, version 2.1.0, SbomReport, repo, attachments, and doc.
    const oscrat = await oscratApiLogin();
    const prodsResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
      headers: { Accept: 'application/json' },
    });
    expect(prodsResp.status).toBe(200);
    const autoProd = (prodsResp.json()?.data || []).find((p) => p.name === 'spdx-auto-gw');
    expect(autoProd?.id, `Missing auto-created spdx-auto-gw product in OSCRAT: ${prodsResp.body}`).toBeTruthy();
    expect(autoProd.type).toBe('CONNECTED_DEVICE');

    const versResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${autoProd.id}/versions`,
      { headers: { Accept: 'application/json' } },
    );
    expect(versResp.status).toBe(200);
    const autoVer = (versResp.json()?.data || []).find((v) => v.version === '2.1.0');
    expect(autoVer?.id, `Missing auto-created version 2.1.0 in OSCRAT: ${versResp.body}`).toBeTruthy();

    const spdxSbomReportsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${autoProd.id}/versions/${autoVer.id}/sbom-reports`,
      { headers: { Accept: 'application/json' } },
    );
    expect(spdxSbomReportsResp.status).toBe(200);
    expect((spdxSbomReportsResp.json()?.data || []).length).toBeGreaterThanOrEqual(1);

    const spdxRepoResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${autoProd.id}/versions/${autoVer.id}/repositories`,
      { headers: { Accept: 'application/json' } },
    );
    expect(spdxRepoResp.status).toBe(200);
    expect(spdxRepoResp.json()?.data?.repositoryUrl).toBe('https://github.com/acme/spdx-auto-gw');
    expect(spdxRepoResp.json()?.data?.targetBranch).toBe('main');

    const attsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${autoProd.id}/versions/${autoVer.id}/attachments`,
      { headers: { Accept: 'application/json' } },
    );
    expect(attsResp.status).toBe(200);
    const attNames = (attsResp.json()?.data || []).map((a) => a.name);
    expect(attNames, `Missing converted SBOM attachment in ${attsResp.body}`).toContain('spdx-auto-gw.cdx.json');
    expect(attNames, `Missing release evidence manifest in ${attsResp.body}`).toContain(
      'crakit-release-evidence-2.1.0.json',
    );

    const docsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/documentation?productId=${encodeURIComponent(autoProd.id)}&versionId=${encodeURIComponent(autoVer.id)}`,
      { headers: { Accept: 'application/json' } },
    );
    expect(docsResp.status).toBe(200);
    const docSummary = (docsResp.json()?.data || []).find((d) =>
      String(d.title || '').includes('Release Evidence spdx-auto-gw 2.1.0'),
    );
    expect(docSummary?.id, `Missing Release Evidence doc for spdx-auto-gw in ${docsResp.body}`).toBeTruthy();

    const docDetailResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/documentation/${docSummary.id}`,
      { headers: { Accept: 'application/json' } },
    );
    expect(docDetailResp.status).toBe(200);
    const docContent = docDetailResp.json()?.data?.content || '';
    expect(docContent).toContain('# Release Evidence: spdx-auto-gw 2.1.0');
    expect(docContent).toContain('spdx-auto-gw.spdx');
    expect(docContent).toContain('spdx-auto-gw-2.1.0.bin.sig');
    expect(docContent).toContain(spdxSha);
    expect(docContent).toContain(fwSha);
    expect(docContent).toContain(sigSha);
    expect(docContent).toContain('Cryptographic Signing and Verification Evidence');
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

      // Navigate into Demo Gateway 1.0.0 and verify auto-populated SBOM and Repository tabs in OSCRAT UI.
      const oscrat = await oscratApiLogin();
      const prodsResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
        headers: { Accept: 'application/json' },
      });
      const demoProd = (prodsResp.json()?.data || []).find(
        (p) => p.name === 'Demo Gateway' || p.name === 'demo-gw',
      );
      expect(demoProd?.id).toBeTruthy();
      const versResp = await oscrat.request(
        'GET',
        `/api/teams/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions`,
        { headers: { Accept: 'application/json' } },
      );
      const demoVer = (versResp.json()?.data || []).find((v) => v.version === '1.0.0');
      expect(demoVer?.id).toBeTruthy();

      await oscratPage.goto(
        serviceUrl('oscrat', `/organization/${OSCRAT_TEAM_SLUG}/products/${demoProd.id}/versions/${demoVer.id}`),
        { waitUntil: 'networkidle' },
      );

      // SBOM tab should show an imported SBOM report row (not empty).
      const sbomTab = oscratPage
        .getByRole('tab', { name: /sbom/i })
        .or(oscratPage.getByRole('button', { name: /sbom/i }))
        .first();
      await expect(sbomTab).toBeVisible({ timeout: 20_000 });
      await sbomTab.click();
      const sbomPanel = oscratPage.getByRole('tabpanel', { name: /sbom/i });
      await expect(sbomPanel.getByText(/File Import/i).first()).toBeVisible({ timeout: 25_000 });
      await expect(sbomPanel.getByText(/Completed|Pending|In Progress/i).first()).toBeVisible({ timeout: 25_000 });

      // Repository tab should display the auto-populated GitHub repository, tag, and commit SHA.
      const repoTab = oscratPage
        .getByRole('tab', { name: /repository/i })
        .or(oscratPage.getByRole('button', { name: /repository/i }))
        .first();
      await expect(repoTab).toBeVisible({ timeout: 20_000 });
      await repoTab.click();
      const repoPanel = oscratPage.getByRole('tabpanel', { name: /repository/i });
      await expect(repoPanel.getByText('https://github.com/acme/demo-gw').first()).toBeVisible({ timeout: 25_000 });
      await expect(repoPanel.getByText('v1.0.0').first()).toBeVisible({ timeout: 15_000 });
      await expect(repoPanel.getByText('1111111122222222333333334444444455555555').first()).toBeVisible({
        timeout: 15_000,
      });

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
