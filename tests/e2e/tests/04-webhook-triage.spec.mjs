import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  composeNetwork,
  composeVolume,
  CRA_DOMAIN,
  CRAKIT_DIR,
  dockerRunNode,
  dtApiLogin,
  HAS_CRAKIT_DIR,
  hasProfile,
  OSCRAT_EMAIL,
  OSCRAT_PASS_FILE,
  OSCRAT_TEAM_SLUG,
  oscratApiLogin,
  pollUntil,
  readSecretFile,
  serviceUrl,
  TRIAGE_WEBHOOK_SECRET_FILE,
} from './helpers.mjs';

test.describe('Dependency-Track webhook delivery, Art. 14 deadlines, and OSCRAT sync', () => {
  test('delivers live DT v5 internal vulnerability webhook through triage-bridge to OSCRAT', async () => {
    test.setTimeout(240_000);

    const dtReq = await dtApiLogin();
    const rawWebhookSecret = readSecretFile(TRIAGE_WEBHOOK_SECRET_FILE, 'TRIAGE_WEBHOOK_SECRET_FILE');

    // 1. Verify provisioned notification rule references Secret Manager entry (never raw secret).
    const rulesResp = await dtReq('GET', '/api/v1/notification/rule');
    expect(rulesResp.status).toBe(200);
    const rule = rulesResp.json().find((r) => r.name === 'crakit-triage-bridge');
    expect(rule, `Missing crakit-triage-bridge notification rule: ${rulesResp.body}`).toBeTruthy();
    expect(rule.enabled).toBe(true);
    expect(rule.notifyOn || []).toContain('NEW_VULNERABILITY');
    const pubCfgRaw = rule.publisherConfig || '';
    expect(pubCfgRaw).toContain('CRAKIT_TRIAGE_WEBHOOK_SECRET');
    expect(pubCfgRaw).not.toContain(rawWebhookSecret);

    // 2. Locate demo-gw@1.0.0 project UUID and wait for openssl component import to settle.
    const projResp = await dtReq('GET', '/api/v1/project?name=demo-gw');
    expect(projResp.status).toBe(200);
    const proj = projResp.json().find((p) => p.name === 'demo-gw' && p.version === '1.0.0');
    expect(proj?.uuid, `Missing DT project demo-gw@1.0.0: ${projResp.body}`).toBeTruthy();
    const projUuid = proj.uuid;

    await pollUntil(
      async () => {
        const compResp = await dtReq('GET', `/api/v1/component/project/${projUuid}`);
        if (compResp.status !== 200) {
          return false;
        }
        return compResp.json().some((c) => c.purl === 'pkg:deb/debian/openssl@3.0.13-1');
      },
      { timeoutMs: 60_000, intervalMs: 2_000, label: 'DT component pkg:deb/debian/openssl@3.0.13-1' },
    );

    // 3. Create internal vulnerability matching demo-gw@1.0.0's openssl PURL.
    const vulnResp = await dtReq('PUT', '/api/v1/vulnerability', {
      vulnId: 'CVE-2026-99001',
      title: 'E2E Internal OpenSSL Vulnerability',
      description: 'Synthetic internal vulnerability to verify live DT v5 webhook delivery.',
      cvssV3Vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cwes: [787],
      affectedComponents: [
        {
          identityType: 'PURL',
          identity: 'pkg:deb/debian/openssl@3.0.13-1',
          versionType: 'EXACT',
        },
      ],
    });
    expect([200, 201, 409]).toContain(vulnResp.status);

    // 4. Trigger project vulnerability analysis and wait for workflow completion.
    const token = await pollUntil(
      async () => {
        const analyzeResp = await dtReq('POST', `/api/v1/finding/project/${projUuid}/analyze`);
        if (analyzeResp.status === 200) {
          return analyzeResp.json()?.token || '';
        }
        if (analyzeResp.status === 409) {
          return '';
        }
        throw new Error(`DT analyze failed: HTTP ${analyzeResp.status}: ${analyzeResp.body}`);
      },
      { timeoutMs: 35_000, intervalMs: 2_000, label: 'DT analyze workflow token' },
    );

    await pollUntil(
      async () => {
        const evResp = await dtReq('GET', `/api/v1/event/token/${token}`);
        return evResp.status === 200 && evResp.json()?.processing === false;
      },
      { timeoutMs: 90_000, intervalMs: 2_000, label: `DT analysis token ${token}` },
    );

    const findingsResp = await dtReq('GET', `/api/v1/finding/project/${projUuid}`);
    expect(findingsResp.status).toBe(200);
    const matched = findingsResp.json().filter(
      (f) => f?.vulnerability?.vulnId === 'CVE-2026-99001' && f?.attribution?.analyzerIdentity === 'internal',
    );
    expect(matched.length).toBeGreaterThan(0);

    // 5. When host-local, wait for triage-bridge state.json to record real DT delivery + oscrat_created.
    if (HAS_CRAKIT_DIR) {
      dockerRunNode({
        volumes: [`${composeVolume('triage_data')}:/data:ro`],
        script: `
          import fs from "node:fs";
          let lastState = "missing";
          for (let attempt = 1; attempt <= 30; attempt++) {
            if (fs.existsSync("/data/state.json")) {
              try {
                lastState = fs.readFileSync("/data/state.json", "utf8");
                const list = JSON.parse(lastState);
                const ev = list.find(
                  (e) => e.cve === "CVE-2026-99001" && e.product === "demo-gw" && e.version === "1.0.0"
                );
                if (ev) {
                  if (ev.source !== "dependency-track") {
                    throw new Error(\`Unexpected source for real DT event: \${JSON.stringify(ev)}\`);
                  }
                  if (ev.forward_status === "oscrat_created") {
                    process.exit(0);
                  }
                  if (ev.forward_status && ev.forward_status !== "pending_retry") {
                    throw new Error(\`Unexpected forward_status for real DT event: \${JSON.stringify(ev)}\`);
                  }
                }
              } catch (err) {
                if (!(err instanceof SyntaxError)) throw err;
              }
            }
            await new Promise((r) => setTimeout(r, 2000));
          }
          throw new Error("Timed out waiting for live DT webhook CVE-2026-99001 in triage-bridge: " + lastState);
        `,
      });
    }

    // 6. Verify OSCRAT API lists CVE-2026-99001 under Demo Gateway 1.0.0.
    const oscrat = await oscratApiLogin();
    const vulnFound = await pollUntil(
      async () => {
        const productsResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
          headers: { Accept: 'application/json' },
        });
        const prod = (productsResp.json()?.data || []).find((p) => p.name === 'Demo Gateway');
        if (!prod) {
          return false;
        }
        const versionsResp = await oscrat.request(
          'GET',
          `/api/teams/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions`,
          { headers: { Accept: 'application/json' } },
        );
        const ver = (versionsResp.json()?.data || []).find((v) => v.version === '1.0.0');
        if (!ver) {
          return false;
        }
        const vulnsResp = await oscrat.request(
          'GET',
          `/api/teams/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions/${ver.id}/vulnerabilities`,
          { headers: { Accept: 'application/json' } },
        );
        const vulns = vulnsResp.json()?.data || [];
        return vulns.some((v) => v.cve === 'CVE-2026-99001' || v.name === 'CVE-2026-99001');
      },
      { timeoutMs: 60_000, intervalMs: 2_000, label: 'OSCRAT CVE-2026-99001 vulnerability' },
    );
    expect(vulnFound).toBe(true);
  });

  test('handles HMAC-signed GROUP_NEW_VULNERABLE_DEPENDENCY fan-out and Art. 14 deadlines (auto_submit=false)', async () => {
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping internal triage_internal HMAC webhook test)');

    dockerRunNode({
      network: composeNetwork('triage_internal'),
      volumes: [
        `${path.join(CRAKIT_DIR, 'secrets/triage-webhook.secret')}:/run/secrets/triage-webhook.secret:ro`,
        `${composeVolume('triage_data')}:/data:ro`,
      ],
      script: `
        import crypto from "node:crypto";
        import fs from "node:fs";

        const secret = fs.readFileSync("/run/secrets/triage-webhook.secret", "utf8").trim();
        const nowIso = new Date().toISOString().replace(/\\.\\d{3}Z$/, "Z");

        const depPayload = JSON.stringify({
          notification: {
            level: "LEVEL_INFORMATIONAL",
            scope: "SCOPE_PORTFOLIO",
            group: "GROUP_NEW_VULNERABLE_DEPENDENCY",
            timestamp: nowIso,
            title: "Vulnerable Dependency Introduced",
            content: "Vulnerable component libcurl 8.4.0 introduced with 2 CVEs",
            subject: {
              component: {
                uuid: "44444444-4444-4444-8444-444444444444",
                name: "libcurl",
                version: "8.4.0",
                purl: "pkg:deb/debian/libcurl4@8.4.0-1",
              },
              project: {
                uuid: "22222222-2222-4222-8222-222222222222",
                name: "demo-gw",
                version: "1.0.0",
              },
              vulnerabilities: [
                {
                  uuid: "55555555-5555-4555-8555-555555555551",
                  vulnId: "CVE-2025-90002",
                  source: "NVD",
                  cvssv3: 8.8,
                  severity: "HIGH",
                  isKev: true,
                },
                {
                  uuid: "55555555-5555-4555-8555-555555555552",
                  vulnId: "CVE-2025-90003",
                  source: "NVD",
                  cvssv3: 5.3,
                  severity: "MEDIUM",
                  isKev: false,
                },
              ],
            },
          },
        });

        const sig = "sha256=" + crypto.createHmac("sha256", secret).update(depPayload, "utf8").digest("hex");
        const depResp = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Webhook-Signature": sig,
          },
          body: depPayload,
        });
        const depBody = await depResp.text();
        if (depResp.status !== 201) {
          throw new Error(\`Vulnerable dependency webhook expected 201, got \${depResp.status}: \${depBody}\`);
        }
        const depJson = JSON.parse(depBody);
        const okForward = ["oscrat_created", "oscrat_exists"].includes(depJson.forward_status);
        if (depJson.accepted_count !== 2 || depJson.draft_created !== true || !okForward) {
          throw new Error(\`Unexpected GROUP_NEW_VULNERABLE_DEPENDENCY response: \${depBody}\`);
        }

        const dlResp = await fetch("http://triage-bridge:8090/deadlines", {
          headers: { "X-Triage-Token": secret },
        });
        const dlBody = await dlResp.text();
        if (dlResp.status !== 200) {
          throw new Error(\`GET /deadlines expected 200, got \${dlResp.status}: \${dlBody}\`);
        }
        const incidents = JSON.parse(dlBody).incidents || [];
        const kevInc = incidents.find((inc) => inc.cve === "CVE-2025-90002");
        if (!kevInc || !kevInc.early_warning_24h || !kevInc.notification_72h || !kevInc.final_report_14d) {
          throw new Error(\`Expected CVE-2025-90002 with Art. 14 deadlines in /deadlines, got: \${dlBody}\`);
        }

        // Verify Art. 14 draft JSON enforces human-in-the-loop (auto_submit=false, enisa_submitted=false).
        if (!kevInc.draft_path || !fs.existsSync(kevInc.draft_path)) {
          throw new Error(\`Expected Art. 14 draft file on disk at \${kevInc.draft_path}\`);
        }
        const draft = JSON.parse(fs.readFileSync(kevInc.draft_path, "utf8"));
        if (draft.auto_submit !== false || draft.enisa_submitted !== false) {
          throw new Error(\`Art. 14 draft must have auto_submit=false and enisa_submitted=false: \${JSON.stringify(draft)}\`);
        }
      `,
    });
  });

  test('renders synced vulnerability CVE-2026-99001 in OSCRAT UI', async ({ browser }) => {
    const oscrat = await oscratApiLogin();
    const productsResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
      headers: { Accept: 'application/json' },
    });
    const prod = (productsResp.json()?.data || []).find((p) => p.name === 'Demo Gateway');
    expect(prod?.id).toBeTruthy();

    const versionsResp = await oscrat.request(
      'GET',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions`,
      { headers: { Accept: 'application/json' } },
    );
    const ver = (versionsResp.json()?.data || []).find((v) => v.version === '1.0.0');
    expect(ver?.id).toBeTruthy();

    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(ssoEnabled ? { storageState: authStatePath() } : {});
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    try {
      await page.goto(serviceUrl('oscrat', '/auth/login'), { waitUntil: 'networkidle' });
      if (ssoEnabled) {
        const ssoBtn = page.getByRole('button', { name: /Authelia SSO/i });
        if (await ssoBtn.isVisible({ timeout: 5_000 }).catch(() => false)) {
          await ssoBtn.click();
          await page.waitForURL(
            (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
            { timeout: 45_000 },
          );
        }
      } else {
        const password = readSecretFile(OSCRAT_PASS_FILE, 'OSCRAT_PASS_FILE');
        await page.locator('input[name="email"]').fill(OSCRAT_EMAIL);
        await page.locator('input[name="password"]').fill(password);
        await page.locator('button[type="submit"]').click();
        await page.waitForURL(
          (url) => url.hostname === `oscrat.${CRA_DOMAIN}` && !url.pathname.startsWith('/auth/login'),
          { timeout: 30_000 },
        );
      }

      await page.goto(
        serviceUrl('oscrat', `/organization/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions/${ver.id}`),
        { waitUntil: 'networkidle' },
      );
      const vulnTab = page
        .getByRole('tab', { name: /vulnerabilities/i })
        .or(page.getByRole('button', { name: /vulnerabilities/i }))
        .first();
      await expect(vulnTab).toBeVisible({ timeout: 20_000 });
      await vulnTab.click();
      await expect(page.getByText('CVE-2026-99001').first()).toBeVisible({ timeout: 25_000 });
      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
