import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  hasProfile,
  readSecretFile,
  saveAuthStateFile,
  serviceUrl,
  SSO_PASS_FILE,
  SSO_USER,
} from './helpers.mjs';

test.describe('Authelia SSO portal', () => {
  test('logs in via Authelia form and saves authenticated storageState', async ({ context, page }) => {
    const stateFile = authStatePath();

    if (!hasProfile('sso')) {
      saveAuthStateFile(stateFile, { cookies: [], origins: [] });
      test.skip(true, 'sso profile not in CRA_PROFILES');
      return;
    }

    const password = readSecretFile(SSO_PASS_FILE, 'SSO_PASS_FILE');
    const watcher = attachErrorWatchers(page);

    await page.goto(serviceUrl('auth', '/'), { waitUntil: 'domcontentloaded' });

    const usernameField = page.locator('#username-textfield');
    const passwordField = page.locator('#password-textfield');
    const signInButton = page.locator('#sign-in-button');

    await expect(usernameField).toBeVisible();
    await expect(passwordField).toBeVisible();

    await usernameField.fill(SSO_USER);
    await passwordField.fill(password);
    await signInButton.click();

    await expect(usernameField).toBeHidden({ timeout: 25_000 });

    // Confirm Authelia issued a session cookie and reports an authenticated portal state.
    await expect
      .poll(async () => {
        const cookies = await context.cookies(serviceUrl('auth', '/'));
        return cookies.some((c) => c.name === 'authelia_session' && c.value.length > 0);
      }, { timeout: 20_000 })
      .toBe(true);

    // Visit the Authelia portal directly and verify authenticated state + portal UI.
    await page.goto(serviceUrl('auth', '/'), { waitUntil: 'networkidle' });
    await expect(page.locator('#username-textfield')).toHaveCount(0);

    const authState = await page.evaluate(async () => {
      const resp = await fetch('/api/state', { credentials: 'include' });
      return { status: resp.status, body: await resp.json() };
    });

    expect(authState.status).toBe(200);
    expect(authState.body?.status).toBe('OK');
    expect(authState.body?.data?.username).toBe(SSO_USER);
    expect(authState.body?.data?.authentication_level).toBeGreaterThanOrEqual(1);

    await expect(page.getByRole('button', { name: /sign out|logout/i }).or(page.getByText(/authenticated/i)).first()).toBeVisible();

    watcher.assertClean();

    const state = await context.storageState();
    saveAuthStateFile(stateFile, state);
  });
});
