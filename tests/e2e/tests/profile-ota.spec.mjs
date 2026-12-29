import crypto from 'node:crypto';
import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  buildMultipartBody,
  CRA_DOMAIN,
  hasProfile,
  httpsRequest,
  parseHawkbitCredentials,
  pollUntil,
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
          name: 'demo-gw-os',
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
      { field: 'file', filename: 'demo-gw-1.0.0.raucb', contentType: 'application/octet-stream', data: fwBytes },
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
          name: 'demo-gw-release',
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
      json: [{ controllerId: 'demo-gw-001', name: 'Demo Gateway 001' }],
    });
    expect(tgtResp.status, `Create target failed: ${tgtResp.body}`).toBe(201);
    const targetToken = tgtResp.json()[0]?.securityToken || '';
    expect(targetToken).toBeTruthy();

    const assignResp = await httpsRequest(`${mgmt}/rest/v1/targets/demo-gw-001/assignedDS`, {
      method: 'POST',
      headers: mgmtHdrs,
      json: { id: dsId },
    });
    expect(assignResp.status, `Assign DS failed: ${assignResp.body}`).toBe(200);

    const ddiResp = await httpsRequest(`${ddi}/DEFAULT/controller/v1/demo-gw-001`, {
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
