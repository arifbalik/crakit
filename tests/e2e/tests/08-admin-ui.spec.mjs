import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  CRA_DOMAIN,
  CRAKIT_DIR,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  readSecretFile,
  serviceUrl,
} from './helpers.mjs';

test.describe('CRAKit Admin Web UI', () => {
  test('enforces ForwardAuth when SSO is enabled and renders overview, signing, and backups tabs', async ({ browser }) => {
    const ssoEnabled = hasProfile('sso');

    if (ssoEnabled) {
      const unauth = await httpsRequest(serviceUrl('admin', '/'), {
        headers: { Accept: 'text/html' },
      });
      expect([302, 401]).toContain(unauth.status);
      const loc = unauth.headers.location || '';
      expect(loc.startsWith(`https://auth.${CRA_DOMAIN}/`)).toBe(true);
    }

    const context = await browser.newContext(
      ssoEnabled ? { storageState: authStatePath() } : {},
    );
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('admin', '/'), { waitUntil: 'networkidle' });

      if (!ssoEnabled) {
        test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR required to read secrets/admin-ui.pass when SSO is off');
        const pw = readSecretFile(path.join(CRAKIT_DIR, 'secrets', 'admin-ui.pass'), 'admin-ui.pass');
        await expect(page.locator('#login-view')).toBeVisible();
        await page.locator('#login-username').fill('admin');
        await page.locator('#login-password').fill(pw);
        await page.locator('#login-submit').click();
      }

      await expect(page.locator('#app-view')).toBeVisible({ timeout: 20_000 });
      await expect(page.locator('#topbar-domain')).toHaveText(CRA_DOMAIN);
      await expect(page.locator('#service-links .service-card').first()).toBeVisible();

      // Switch to Signing & OpenBao tab.
      await page.getByRole('tab', { name: /Signing & OpenBao/i }).click();
      await expect(page.locator('#tab-signing')).toBeVisible();
      await expect(page.locator('#seal-pill')).toBeVisible();

      // Switch to Backups tab.
      await page.getByRole('tab', { name: /Backups/i }).click();
      await expect(page.locator('#tab-backups')).toBeVisible();
      await expect(page.locator('#backup-agent-pill')).toBeVisible();

      // Switch back to Overview & trigger OSCRAT sync button.
      await page.getByRole('tab', { name: /Overview & OSCRAT/i }).click();
      await expect(page.locator('#oscrat-sync-btn')).toBeVisible();

      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
