import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  pollUntil,
  runExec,
  serviceUrl,
} from './helpers.mjs';

test.describe('Gitea and Woodpecker CI profile', () => {
  test('verifies Gitea and Woodpecker health, DB readiness, and absence of on-host woodpecker-agent', async () => {
    test.setTimeout(240_000);
    test.skip(!hasProfile('gitea'), 'gitea profile not in CRA_PROFILES');

    await pollUntil(
      async () => {
        const resp = await httpsRequest(serviceUrl('git', '/api/healthz'), { timeoutMs: 10_000 });
        return resp.status === 200;
      },
      { timeoutMs: 180_000, intervalMs: 3_000, label: 'Gitea /api/healthz' },
    );

    await pollUntil(
      async () => {
        const resp = await httpsRequest(serviceUrl('ci', '/healthz'), { timeoutMs: 10_000 });
        return resp.status === 200 || resp.status === 204;
      },
      { timeoutMs: 180_000, intervalMs: 3_000, label: 'Woodpecker /healthz' },
    );

    const verResp = await httpsRequest(serviceUrl('ci', '/version'));
    expect(verResp.status).toBe(200);
    expect(verResp.body).toContain('"version"');

    if (HAS_CRAKIT_DIR) {
      dockerCompose(['exec', '-T', 'gitea-db', 'pg_isready', '-U', 'gitea', '-d', 'gitea'], {
        profiles: ['gitea'],
      });

      const runningNames = runExec('docker', ['ps', '--format', '{{.Names}}']).stdout;
      expect(
        runningNames.toLowerCase().includes('woodpecker-agent'),
        'woodpecker-agent must stay off-host per AGENTS.md',
      ).toBe(false);
    }
  });

  test('renders Gitea web UI cleanly in Chromium', async ({ browser }) => {
    test.skip(!hasProfile('gitea'), 'gitea profile not in CRA_PROFILES');

    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(
      ssoEnabled ? { storageState: authStatePath() } : {},
    );
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('git', '/'), { waitUntil: 'networkidle' });
      await expect(page.locator('body')).not.toBeEmpty();
      await expect(page.getByText(/gitea|sign in|explore/i).first()).toBeVisible({ timeout: 20_000 });
      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
