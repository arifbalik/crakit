import { expect, test } from '@playwright/test';
import {
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  pollUntil,
  serviceUrl,
} from './helpers.mjs';

test.describe('Headscale VPN profile', () => {
  test('verifies Headscale /health, CLI, authenticated /api/v1/user, and blocked /metrics edge route', async () => {
    test.setTimeout(180_000);
    test.skip(!hasProfile('vpn'), 'vpn profile not in CRA_PROFILES');

    await pollUntil(
      async () => {
        const resp = await httpsRequest(serviceUrl('vpn', '/health'), { timeoutMs: 10_000 });
        return resp.status === 200;
      },
      { timeoutMs: 90_000, intervalMs: 2_000, label: 'Headscale /health via Traefik' },
    );

    // Confirm loopback-only metrics endpoint is not exposed on edge route.
    const metricsResp = await httpsRequest(serviceUrl('vpn', '/metrics'));
    expect(metricsResp.status, 'Headscale /metrics must not be exposed via Traefik').not.toBe(200);

    if (HAS_CRAKIT_DIR) {
      dockerCompose(['exec', '-T', 'headscale', 'headscale', 'version'], { profiles: ['vpn'] });
      dockerCompose(['exec', '-T', 'headscale', 'headscale', 'users', 'list'], { profiles: ['vpn'] });

      // Mint short-lived API key in memory (never passed on curl argv or logged).
      const keyOut = dockerCompose(
        ['exec', '-T', 'headscale', 'headscale', 'apikeys', 'create', '--expiration', '1h'],
        { profiles: ['vpn'] },
      ).stdout;
      const lines = keyOut.trim().split('\n').filter(Boolean);
      const apiKey = (lines[lines.length - 1] || '').trim();
      expect(apiKey).toBeTruthy();

      const apiResp = await httpsRequest(serviceUrl('vpn', '/api/v1/user'), {
        headers: { Authorization: `Bearer ${apiKey}`, Accept: 'application/json' },
      });
      expect(apiResp.status).toBe(200);
      expect(apiResp.body).toContain('"users"');
    }
  });
});
