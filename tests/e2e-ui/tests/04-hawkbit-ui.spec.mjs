import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  CRA_DOMAIN,
  hasProfile,
  serviceUrl,
} from './helpers.mjs';

test.describe('hawkBit OTA UI', () => {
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
