import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  pollUntil,
  serviceUrl,
} from './helpers.mjs';

test.describe('GitLab CE and Runner profile', () => {
  test('verifies GitLab readiness, Traefik HTTPS route, and gitlab-runner container', async () => {
    test.setTimeout(1_320_000);
    test.skip(!hasProfile('gitlab'), 'gitlab profile not in CRA_PROFILES');

    await pollUntil(
      async () => {
        const resp = await httpsRequest(serviceUrl('git', '/users/sign_in'), { timeoutMs: 15_000 });
        return resp.status === 200;
      },
      { timeoutMs: 1_200_000, intervalMs: 10_000, label: 'GitLab /users/sign_in via Traefik' },
    );

    if (HAS_CRAKIT_DIR) {
      const readiness = dockerCompose(
        ['exec', '-T', 'gitlab', 'curl', '-sfS', 'http://127.0.0.1:3000/-/readiness'],
        { profiles: ['gitlab'] },
      ).stdout;
      expect(readiness).toContain('"status":"ok"');

      dockerCompose(['exec', '-T', 'gitlab-runner', 'gitlab-runner', '--version'], {
        profiles: ['gitlab'],
      });
    }
  });

  test('renders GitLab sign-in page cleanly in Chromium', async ({ browser }) => {
    test.skip(!hasProfile('gitlab'), 'gitlab profile not in CRA_PROFILES');

    const context = await browser.newContext();
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('git', '/users/sign_in'), { waitUntil: 'networkidle' });
      await expect(page.locator('#user_login, input[name="user[login]"]').first()).toBeVisible({ timeout: 30_000 });
      watcher.assertClean({ checkConsole: false });
    } finally {
      await context.close();
    }
  });
});
