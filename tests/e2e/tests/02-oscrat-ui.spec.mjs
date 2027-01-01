import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  CRA_DOMAIN,
  hasProfile,
  OSCRAT_EMAIL,
  OSCRAT_PASS_FILE,
  OSCRAT_TEAM_SLUG,
  oscratApiLogin,
  readSecretFile,
  serviceUrl,
  SSO_USER,
} from './helpers.mjs';

async function verifyAuthenticatedOSCRAT(page, expectedEmail) {
  await expect(page).not.toHaveURL(/\/auth\/login/i, { timeout: 30_000 });
  const currentUrl = new URL(page.url());
  expect(currentUrl.hostname).toBe(`oscrat.${CRA_DOMAIN}`);
  expect(currentUrl.searchParams.get('error')).toBeNull();

  const session = await page.evaluate(async () => {
    const resp = await fetch('/api/auth/session', { credentials: 'include' });
    return { status: resp.status, body: await resp.json() };
  });

  expect(session.status).toBe(200);
  expect(session.body?.user?.email).toBeTruthy();
  if (expectedEmail) {
    expect(session.body.user.email.toLowerCase()).toBe(expectedEmail.toLowerCase());
  }

  // Verify the configured team workspace renders cleanly.
  await page.goto(serviceUrl('oscrat', `/teams/${OSCRAT_TEAM_SLUG}/products`), {
    waitUntil: 'networkidle',
  });
  await expect(page).not.toHaveURL(/\/auth\/login/i);
  await expect(page.locator('body')).not.toBeEmpty();
  await expect(page.getByText(/application error|internal server error|404/i)).toHaveCount(0);
}

test.describe('OSCRAT bootstrap and browser UI', () => {
  test('verifies auto-bootstrapped admin user and team via NextAuth API', async () => {
    test.skip(!hasProfile('oscrat'), 'oscrat profile not in CRA_PROFILES');
    const client = await oscratApiLogin();
    const teamsResp = await client.request('GET', '/api/teams', {
      headers: { Accept: 'application/json' },
    });
    expect(teamsResp.status).toBe(200);
    const teams = teamsResp.json()?.data || [];
    expect(
      teams.some((t) => t.slug === OSCRAT_TEAM_SLUG),
      `Expected auto-bootstrapped team ${OSCRAT_TEAM_SLUG} in ${teamsResp.body}`,
    ).toBe(true);
  });

  test('logs in via Authelia OIDC PKCE and renders team workspace', async ({ browser }) => {
    test.skip(!hasProfile('oscrat'), 'oscrat profile not in CRA_PROFILES');
    test.skip(!hasProfile('sso'), 'sso profile not in CRA_PROFILES');

    const context = await browser.newContext({ storageState: authStatePath() });
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('oscrat', '/auth/login'), { waitUntil: 'networkidle' });

      const ssoButton = page.getByRole('button', { name: /Authelia SSO/i });
      await expect(ssoButton).toBeVisible();

      await ssoButton.click();

      // Wait for real OIDC PKCE round-trip through Authelia back into OSCRAT.
      await page.waitForURL(
        (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
        { timeout: 45_000 },
      );

      await verifyAuthenticatedOSCRAT(page, SSO_USER === 'admin' ? OSCRAT_EMAIL : null);
      watcher.assertClean();
    } finally {
      await context.close();
    }
  });

  test('logs in via credentials form in a fresh context and renders team workspace', async ({ browser }) => {
    test.skip(!hasProfile('oscrat'), 'oscrat profile not in CRA_PROFILES');
    const password = readSecretFile(OSCRAT_PASS_FILE, 'OSCRAT_PASS_FILE');
    const context = await browser.newContext();
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('oscrat', '/auth/login'), { waitUntil: 'networkidle' });

      const emailInput = page.locator('input[name="email"]');
      const passwordInput = page.locator('input[name="password"]');
      const submitButton = page.locator('button[type="submit"]');

      await expect(emailInput).toBeVisible();
      await expect(passwordInput).toBeVisible();

      await emailInput.fill(OSCRAT_EMAIL);
      await passwordInput.fill(password);
      await submitButton.click();

      await page.waitForURL(
        (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
        { timeout: 30_000 },
      );

      await verifyAuthenticatedOSCRAT(page, OSCRAT_EMAIL);
      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
