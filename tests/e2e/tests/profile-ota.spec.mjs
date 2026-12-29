import crypto from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  buildMultipartBody,
  CRA_DOMAIN,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  INGEST_TOKEN_FILE,
  isServiceRunning,
  parseHawkbitCredentials,
  pollUntil,
  readSecretFile,
  serviceUrl,
  sha256Hex,
} from './helpers.mjs';

test.describe('hawkBit OTA profile (Management API, DDI, and UI)', () => {
  test('uploads artifact, creates distribution set, polls DDI, and verifies ota-ddi path isolation', async () => {
    test.setTimeout(300_000);
    test.skip(!hasProfile('ota'), 'ota profile not in CRA_PROFILES');

    const { basicAuth } = parseHawkbitCredentials();
    const mgmt = serviceUrl('ota', '');
    const ddi = serviceUrl('ota-ddi', '');
    const mgmtHdrs = { Authorization: basicAuth, Accept: 'application/json' };

    // Wait for hawkBit Management API and UI to become ready.
    await pollUntil(
      async () => {
        const resp = await httpsRequest(`${mgmt}/rest/v1/softwaremoduletypes`, {
          headers: mgmtHdrs,
          timeoutMs: 10_000,
        });
        return resp.status >= 200 && resp.status < 400;
      },
      { timeoutMs: 270_000, intervalMs: 3_000, label: 'hawkBit Management API' },
    );

    await pollUntil(
      async () => {
        const resp = await httpsRequest(serviceUrl('ota-ui', '/'), { timeoutMs: 10_000 });
        return resp.status >= 200 && resp.status < 400;
      },
      { timeoutMs: 120_000, intervalMs: 3_000, label: 'hawkBit UI' },
    );

    // 1. Create software module.
    const smResp = await httpsRequest(`${mgmt}/rest/v1/softwaremodules`, {
      method: 'POST',
      headers: mgmtHdrs,
      json: [
        {
          name: 'ota-e2e-os',
          version: '1.0.0',
          type: 'os',
          vendor: 'crakit-e2e',
          description: 'E2E OTA firmware image',
        },
      ],
    });
    expect(smResp.status, `Create software module failed: ${smResp.body}`).toBe(201);
    const smId = smResp.json()[0].id;
    expect(smId).toBeTruthy();

    // 2. Upload 64 KiB firmware artifact and verify SHA-256.
    const fwBytes = crypto.randomBytes(65536);
    const fwSha256 = sha256Hex(fwBytes);
    const mp = buildMultipartBody({}, [
      { field: 'file', filename: 'ota-e2e-1.0.0.raucb', contentType: 'application/octet-stream', data: fwBytes },
    ]);
    const upResp = await httpsRequest(`${mgmt}/rest/v1/softwaremodules/${smId}/artifacts`, {
      method: 'POST',
      headers: {
        Authorization: basicAuth,
        Accept: 'application/json',
        'Content-Type': mp.contentType,
      },
      body: mp.body,
      timeoutMs: 30_000,
    });
    expect(upResp.status, `Artifact upload failed: ${upResp.body}`).toBe(201);
    expect(upResp.json()?.hashes?.sha256).toBe(fwSha256);

    // 3. Create distribution set containing the software module.
    const dsResp = await httpsRequest(`${mgmt}/rest/v1/distributionsets`, {
      method: 'POST',
      headers: mgmtHdrs,
      json: [
        {
          name: 'ota-e2e-release',
          version: '1.0.0',
          type: 'os',
          description: 'E2E distribution set',
          modules: [{ id: smId }],
        },
      ],
    });
    expect(dsResp.status, `Create distribution set failed: ${dsResp.body}`).toBe(201);
    const dsId = dsResp.json()[0].id;
    expect(dsId).toBeTruthy();

    // 4. Enable target security token auth, create target, assign DS, and poll DDI.
    const cfgResp = await httpsRequest(`${mgmt}/rest/v1/system/configs/authentication.targettoken.enabled`, {
      method: 'PUT',
      headers: mgmtHdrs,
      json: { value: true },
    });
    expect([200, 204]).toContain(cfgResp.status);

    const tgtResp = await httpsRequest(`${mgmt}/rest/v1/targets`, {
      method: 'POST',
      headers: mgmtHdrs,
      json: [{ controllerId: 'ota-e2e-001', name: 'OTA E2E Gateway 001' }],
    });
    expect(tgtResp.status, `Create target failed: ${tgtResp.body}`).toBe(201);
    const targetToken = tgtResp.json()[0]?.securityToken || '';
    expect(targetToken).toBeTruthy();

    const assignResp = await httpsRequest(`${mgmt}/rest/v1/targets/ota-e2e-001/assignedDS`, {
      method: 'POST',
      headers: mgmtHdrs,
      json: { id: dsId },
    });
    expect(assignResp.status, `Assign DS failed: ${assignResp.body}`).toBe(200);

    const ddiResp = await httpsRequest(`${ddi}/DEFAULT/controller/v1/ota-e2e-001`, {
      headers: { Authorization: `TargetToken ${targetToken}`, Accept: 'application/json' },
    });
    expect(ddiResp.status, `DDI poll failed: ${ddiResp.body}`).toBe(200);
    expect(ddiResp.json()?._links?.deploymentBase).toBeTruthy();

    // 5. Confirm Traefik ota-ddi route blocks Management API paths.
    const blockedResp = await httpsRequest(`${ddi}/rest/v1/targets`, {
      headers: mgmtHdrs,
    });
    expect(blockedResp.status).toBe(404);
  });

  test('fans out POST /v1/release with hawkbit_type=app into hawkBit Software Module and Distribution Set', async () => {
    test.skip(!hasProfile('ota'), 'ota profile not in CRA_PROFILES');
    if (HAS_CRAKIT_DIR) {
      test.skip(!isServiceRunning('triage-bridge'), 'triage-bridge service not running');
    }

    const ingestToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
    const { basicAuth } = parseHawkbitCredentials();
    const mgmt = serviceUrl('ota', '');
    const mgmtHdrs = { Authorization: basicAuth, Accept: 'application/json' };

    const product = 'zephyr-app-e2e';
    const version = '1.2.0';
    const filename = `${product}-${version}.bin`;
    const fwBytes = crypto.randomBytes(32768);
    const fwSha256 = sha256Hex(fwBytes);

    const mp = buildMultipartBody(
      {
        product,
        version,
        vendor: 'crakit-e2e',
        hawkbit_type: 'app',
      },
      [
        { field: 'firmware', filename, contentType: 'application/octet-stream', data: fwBytes },
      ],
    );

    const ingestResp = await httpsRequest(serviceUrl('ingest', '/v1/release'), {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${ingestToken}`,
        'Content-Type': mp.contentType,
        Accept: 'application/json',
      },
      body: mp.body,
      timeoutMs: 60_000,
    });
    expect(ingestResp.status, `POST /v1/release failed: HTTP ${ingestResp.status}: ${ingestResp.body}`).toBe(201);
    const ingestBody = ingestResp.json();
    expect(ingestBody?.sha256?.[filename]).toBe(fwSha256);
    expect(['created', 'exists'], `Unexpected hawkBit ingest result: ${ingestResp.body}`).toContain(
      ingestBody?.results?.hawkbit,
    );

    // Verify Software Module (type=application) and uploaded artifact SHA-256 in hawkBit Management API.
    const smResp = await httpsRequest(
      `${mgmt}/rest/v1/softwaremodules?q=${encodeURIComponent(`name==${product}-app;version==${version}`)}`,
      { headers: mgmtHdrs },
    );
    expect(smResp.status, `hawkBit SM query failed: ${smResp.body}`).toBe(200);
    const sm = (smResp.json()?.content || []).find(
      (m) => m.name === `${product}-app` && m.version === version,
    );
    expect(sm?.id, `Missing hawkBit Software Module ${product}-app@${version}: ${smResp.body}`).toBeTruthy();
    expect(sm.type).toBe('application');
    expect(sm.vendor).toBe('crakit-e2e');

    const artResp = await httpsRequest(`${mgmt}/rest/v1/softwaremodules/${sm.id}/artifacts`, {
      headers: mgmtHdrs,
    });
    expect(artResp.status, `hawkBit SM artifacts query failed: ${artResp.body}`).toBe(200);
    const art = (artResp.json() || []).find(
      (a) => a.providedFilename === filename || a.filename === filename,
    );
    expect(art?.hashes?.sha256, `Missing artifact ${filename} in ${artResp.body}`).toBe(fwSha256);

    // Verify Distribution Set (type=app) linking the Software Module.
    const dsResp = await httpsRequest(
      `${mgmt}/rest/v1/distributionsets?q=${encodeURIComponent(`name==${product}-release;version==${version}`)}`,
      { headers: mgmtHdrs },
    );
    expect(dsResp.status, `hawkBit DS query failed: ${dsResp.body}`).toBe(200);
    const ds = (dsResp.json()?.content || []).find(
      (d) => d.name === `${product}-release` && d.version === version,
    );
    expect(ds?.id, `Missing hawkBit Distribution Set ${product}-release@${version}: ${dsResp.body}`).toBeTruthy();
    expect(ds.type).toBe('app');
    expect((ds.modules || []).some((m) => m.id === sm.id)).toBe(true);
  });

  test('authenticates via Authelia OIDC and loads hawkBit UI cleanly', async ({ browser }) => {
    test.skip(!hasProfile('ota'), 'ota profile not in CRA_PROFILES');

    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(
      ssoEnabled ? { storageState: authStatePath() } : {},
    );
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page, { failOnStatuses: [401, 403] });

    try {
      await page.goto(serviceUrl('ota-ui', '/'), { waitUntil: 'domcontentloaded' });

      if (ssoEnabled) {
        // Spring Security OAuth2 client redirects to Authelia, which auto-approves via
        // the existing Authelia session and redirects back to /login/oauth2/code/authelia -> /.
        await page.waitForURL(
          (url) =>
            url.hostname === `ota-ui.${CRA_DOMAIN}` &&
            !url.pathname.startsWith('/login') &&
            !url.pathname.startsWith('/oauth2/'),
          { timeout: 45_000 },
        );
      }

      await page.waitForLoadState('networkidle');
      const finalUrl = new URL(page.url());
      expect(finalUrl.hostname).toBe(`ota-ui.${CRA_DOMAIN}`);
      expect(finalUrl.searchParams.get('error')).toBeNull();

      await expect(page.locator('body')).not.toBeEmpty();
      await expect(page.getByText(/whitelabel error page|access denied|unauthorized/i)).toHaveCount(0);
      if (ssoEnabled) {
        await expect(page.getByText(/Targets/i).first()).toBeVisible({ timeout: 20_000 });
        await expect(page.getByText(/Distribution Sets/i).first()).toBeVisible({ timeout: 20_000 });
      }

      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
