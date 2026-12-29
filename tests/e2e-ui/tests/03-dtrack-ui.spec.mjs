import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  CRA_DOMAIN,
  hasProfile,
  serviceUrl,
} from './helpers.mjs';

test.describe('Dependency-Track UI', () => {
  test('loads UI and completes OpenID Connect login when SSO is enabled', async ({ browser }) => {
    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(
      ssoEnabled ? { storageState: authStatePath() } : {},
    );
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('sbom', '/'), { waitUntil: 'networkidle' });
      await expect(page.getByRole('heading', { name: /login/i })).toBeVisible({ timeout: 30_000 });

      if (ssoEnabled) {
        const oidcButton = page.locator('button:has(img[alt*="OpenID" i])').first();
        await expect(oidcButton).toBeVisible({ timeout: 20_000 });

        await oidcButton.click();

        // Follow real OIDC PKCE flow through Authelia -> /static/oidc-callback.html -> /dashboard.
        await page.waitForURL(
          (url) =>
            url.hostname === `sbom.${CRA_DOMAIN}` &&
            !url.pathname.startsWith('/login') &&
            !url.pathname.includes('oidc-callback'),
          { timeout: 45_000 },
        );

        await page.waitForLoadState('networkidle');
        await expect(page).toHaveURL(new RegExp(`^https://sbom\\.${CRA_DOMAIN.replace(/\./g, '\\.')}/`));
        await expect(page.getByRole('heading', { name: /^login$/i })).toHaveCount(0);
        await expect(page.getByText(/Portfolio Vulnerabilities/i).first()).toBeVisible({ timeout: 20_000 });
      } else {
        await expect(page.locator('#username-input')).toBeVisible({ timeout: 20_000 });
      }

      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
