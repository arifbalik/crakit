import fs from 'node:fs';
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
  isServiceRunning,
  pollUntil,
  readSecretFile,
  saveAuthStateFile,
  serviceUrl,
  SSO_PASS_FILE,
  SSO_USER,
} from './helpers.mjs';

// Ensure storageState file exists even when SSO is disabled so dependent projects never fail to load it.
if (!hasProfile('sso')) {
  saveAuthStateFile(authStatePath(), { cookies: [], origins: [] });
}

test.describe('Authelia SSO portal and OIDC/ForwardAuth', () => {
  test.skip(!hasProfile('sso'), 'sso profile not in CRA_PROFILES');

  test('verifies Authelia OIDC discovery, JWKS, Traefik middleware, and ForwardAuth redirect', async () => {
    // 1. Verify Authelia OIDC discovery + JWKS.
    const oidcResp = await httpsRequest(serviceUrl('auth', '/.well-known/openid-configuration'));
    expect(oidcResp.status).toBe(200);
    const oidc = oidcResp.json();
    expect(oidc.issuer).toBe(`https://auth.${CRA_DOMAIN}`);
    expect(oidc.jwks_uri).toBeTruthy();

    const jwksResp = await httpsRequest(oidc.jwks_uri);
    expect(jwksResp.status).toBe(200);
    const jwks = jwksResp.json();
    expect(Array.isArray(jwks.keys) && jwks.keys.length > 0).toBe(true);

    // 2. When running host-local, confirm rendered Traefik config wires authelia-auth middleware.
    if (HAS_CRAKIT_DIR) {
      const dynamicYml = fs.readFileSync(path.join(CRAKIT_DIR, 'config/traefik/dynamic.yml'), 'utf8');
      expect(dynamicYml).toContain('"authelia-auth"');
    }

    // 3. Verify unauthenticated Grafana request is intercepted by Traefik ForwardAuth -> Authelia.
    const grafanaActive = hasProfile('observability') && (!HAS_CRAKIT_DIR || isServiceRunning('grafana', ['observability']));
    if (grafanaActive) {
      const resp = await httpsRequest(serviceUrl('grafana', '/'), {
        headers: { Accept: 'text/html' },
      });
      expect([302, 401]).toContain(resp.status);
      const loc = resp.headers.location || '';
      expect(loc.startsWith(`https://auth.${CRA_DOMAIN}/`)).toBe(true);
    }
  });

  test('logs in via Authelia portal form, saves storageState, and verifies ForwardAuth pass-through', async ({ context, page }) => {
    const stateFile = authStatePath();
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

    const grafanaActive = hasProfile('observability') && (!HAS_CRAKIT_DIR || isServiceRunning('grafana', ['observability']));

    // Visit the Authelia portal directly and verify authenticated state + portal UI.
    // When Grafana is not running, Authelia's default post-login redirect to https://<domain>/
    // legitimately returns 502 from Traefik; reset the watcher before asserting the portal UI.
    if (!grafanaActive) {
      watcher.reset();
    }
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

    await expect(
      page.getByRole('button', { name: /sign out|logout/i }).or(page.getByText(/authenticated/i)).first(),
    ).toBeVisible();

    watcher.assertClean();

    const state = await context.storageState();
    saveAuthStateFile(stateFile, state);

    // Confirm Authelia ForwardAuth authenticates Grafana /api/user when Grafana is running.
    if (grafanaActive) {
      const cookieHeader = state.cookies
        .filter((c) => c.name === 'authelia_session')
        .map((c) => `${c.name}=${c.value}`)
        .join('; ');
      expect(cookieHeader).toContain('authelia_session=');

      const user = await pollUntil(
        async () => {
          const resp = await httpsRequest(serviceUrl('grafana', '/api/user'), {
            headers: { Cookie: cookieHeader, Accept: 'application/json' },
          });
          if (resp.status === 200) {
            const parsed = resp.json();
            if (parsed?.login === SSO_USER) {
              return parsed;
            }
          }
          return null;
        },
        { timeoutMs: 30_000, intervalMs: 2_000, label: 'Grafana ForwardAuth /api/user' },
      );
      expect(user.login).toBe(SSO_USER);
    }
  });
});
