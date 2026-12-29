import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  CRA_DOMAIN,
  hasProfile,
  serviceUrl,
  SSO_USER,
} from './helpers.mjs';

test.describe('Grafana UI', () => {
  test('passes through ForwardAuth and renders crakit Overview dashboard', async ({ browser }) => {
    test.skip(!hasProfile('observability'), 'observability profile not in CRA_PROFILES');

    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(
      ssoEnabled ? { storageState: authStatePath() } : {},
    );
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('grafana', '/'), { waitUntil: 'networkidle' });

      if (ssoEnabled) {
        const finalUrl = new URL(page.url());
        expect([`grafana.${CRA_DOMAIN}`, CRA_DOMAIN]).toContain(finalUrl.hostname);
        expect(finalUrl.pathname).not.toMatch(/^\/login/i);

        // Must not show Grafana's login form when ForwardAuth is active.
        await expect(page.locator('input[name="user"]')).toHaveCount(0);

        const userResp = await page.evaluate(async () => {
          const resp = await fetch('/api/user', { credentials: 'include' });
          return { status: resp.status, body: await resp.json() };
        });
        expect(userResp.status).toBe(200);
        expect(userResp.body?.login).toBe(SSO_USER);

        // Confirm default crakit Overview home dashboard renders its core sections.
        await expect(page.getByRole('heading', { name: /Service Hub/i }).first()).toBeVisible({ timeout: 30_000 });
        await expect(page.getByRole('heading', { name: /CRA Security Posture/i }).first()).toBeVisible({ timeout: 30_000 });
      } else {
        await expect(page.locator('input[name="user"]')).toBeVisible({ timeout: 20_000 });
      }

      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
