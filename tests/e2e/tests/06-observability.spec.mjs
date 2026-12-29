import { expect, test } from '@playwright/test';
import {
  attachErrorWatchers,
  authStatePath,
  composeNetwork,
  CRA_DOMAIN,
  dockerRunNode,
  dtApiLogin,
  GRAFANA_ADMIN_PASS_FILE,
  HAS_CRAKIT_DIR,
  hasProfile,
  httpsRequest,
  isServiceRunning,
  readSecretFile,
  serviceUrl,
  SSO_USER,
} from './helpers.mjs';

function assertGrafanaQueryValues(qResp) {
  const results = qResp?.results || {};
  const checks = [
    ['A', 'cra_dtrack_projects_total', (v) => v >= 1],
    ['B', 'cra_triage_incidents_total', (v) => v >= 1],
    ['C', 'cra_service_up{service="dtrack-api"}', (v) => v === 1],
  ];
  for (const [refId, label, pred] of checks) {
    const entry = results[refId] || {};
    expect(entry.error, `Grafana /api/ds/query error for ${label}: ${JSON.stringify(entry)}`).toBeFalsy();
    const frames = entry.frames || [];
    expect(frames.length, `Grafana /api/ds/query returned no frames for ${label}`).toBeGreaterThan(0);
    const fields = frames[0]?.schema?.fields || [];
    const colValues = frames[0]?.data?.values || [];
    const numIdx = fields.findIndex((f) => f.type === 'number');
    expect(numIdx, `Grafana /api/ds/query missing numeric column for ${label}`).toBeGreaterThanOrEqual(0);
    const seriesVals = colValues[numIdx] || [];
    expect(seriesVals.length, `Grafana /api/ds/query empty numeric values for ${label}`).toBeGreaterThan(0);
    const val = Number(seriesVals[seriesVals.length - 1]);
    expect(pred(val), `Grafana /api/ds/query unexpected value for ${label}: ${val}`).toBe(true);
  }
}

test.describe('Observability stack (exporter, Prometheus, VictoriaMetrics, VictoriaLogs, Grafana)', () => {
  test('verifies crakit-exporter metrics and Prometheus live scrape', async () => {
    test.setTimeout(240_000);
    test.skip(!hasProfile('observability'), 'observability profile not in CRA_PROFILES');
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping internal obs_internal scrape check)');
    test.skip(
      !isServiceRunning('crakit-exporter', ['observability']) || !isServiceRunning('prometheus', ['observability']),
      'crakit-exporter or prometheus not running',
    );

    // Trigger DT portfolio metrics refresh so /api/v1/metrics/portfolio/current is populated.
    try {
      const dtReq = await dtApiLogin();
      await dtReq('GET', '/api/v1/metrics/portfolio/refresh');
    } catch {
      // Non-fatal if DT is not part of a minimal observability-only run.
    }

    // 1. Verify crakit-exporter /metrics exposes expected CRA series.
    dockerRunNode({
      network: composeNetwork('obs_internal'),
      timeoutMs: 120_000,
      script: `
        const required = [
          /^cra_dtrack_projects_total\\s+[1-9][0-9]*/m,
          /^cra_triage_incidents_total\\s+[1-9][0-9]*/m,
          /^cra_service_up\\{service="dtrack-api"\\}\\s+1$/m,
        ];
        let lastBody = "";
        for (let attempt = 1; attempt <= 20; attempt++) {
          const resp = await fetch("http://crakit-exporter:9108/metrics");
          if (resp.status !== 200) {
            throw new Error(\`crakit-exporter /metrics expected 200, got \${resp.status}\`);
          }
          lastBody = await resp.text();
          if (required.every((re) => re.test(lastBody))) {
            process.exit(0);
          }
          await new Promise((r) => setTimeout(r, 3000));
        }
        throw new Error("crakit-exporter /metrics missing expected series:\\n" + lastBody);
      `,
    });

    // 2. Verify Prometheus scraped live non-empty samples (scrape_interval=30s).
    dockerRunNode({
      network: composeNetwork('obs_internal'),
      timeoutMs: 180_000,
      script: `
        const checks = [
          { expr: "cra_dtrack_projects_total", pred: (v) => v >= 1 },
          { expr: "cra_triage_incidents_total", pred: (v) => v >= 1 },
          { expr: 'cra_service_up{service="dtrack-api"}', pred: (v) => v === 1 },
        ];
        let lastSnapshot = {};
        for (let attempt = 1; attempt <= 24; attempt++) {
          let allOk = true;
          const snapshot = {};
          for (const chk of checks) {
            const url = \`http://prometheus:9090/api/v1/query?query=\${encodeURIComponent(chk.expr)}\`;
            const resp = await fetch(url);
            if (resp.status !== 200) {
              allOk = false;
              snapshot[chk.expr] = \`http_\${resp.status}\`;
              continue;
            }
            const data = await resp.json();
            const res = data?.data?.result || [];
            if (data.status !== "success" || res.length === 0) {
              allOk = false;
              snapshot[chk.expr] = "empty";
              continue;
            }
            const val = Number(res[0].value?.[1]);
            snapshot[chk.expr] = val;
            if (!Number.isFinite(val) || !chk.pred(val)) {
              allOk = false;
            }
          }
          lastSnapshot = snapshot;
          if (allOk) {
            process.exit(0);
          }
          await new Promise((r) => setTimeout(r, 5000));
        }
        throw new Error(\`Prometheus missing live samples: \${JSON.stringify(lastSnapshot)}\`);
      `,
    });
  });

  test('verifies VictoriaMetrics and VictoriaLogs health, ingestion, remote_write, and queries', async () => {
    test.setTimeout(240_000);
    test.skip(!hasProfile('observability'), 'observability profile not in CRA_PROFILES');
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping internal VictoriaMetrics/VictoriaLogs check)');
    test.skip(
      !isServiceRunning('victoriametrics', ['observability']) || !isServiceRunning('victorialogs', ['observability']),
      'victoriametrics or victorialogs not running',
    );

    dockerRunNode({
      network: composeNetwork('obs_internal'),
      timeoutMs: 210_000,
      script: `
        async function waitHealth(url, label) {
          for (let i = 1; i <= 40; i++) {
            try {
              const resp = await fetch(url);
              if (resp.status === 200) {
                return;
              }
            } catch {}
            await new Promise((r) => setTimeout(r, 2000));
          }
          throw new Error(\`Timed out waiting for \${label} at \${url}\`);
        }

        await waitHealth("http://victoriametrics:8428/health", "VictoriaMetrics");
        await waitHealth("http://victorialogs:9428/health", "VictoriaLogs");

        // 1. VictoriaMetrics direct ingestion and PromQL query (backdate 60s to clear default 30s latencyOffset).
        const probeTs = Date.now() - 60000;
        const metricLine = \`crakit_e2e_probe{job="observability-e2e"} 42 \${probeTs}\\n\`;
        const vmIn = await fetch("http://victoriametrics:8428/api/v1/import/prometheus", {
          method: "POST",
          headers: { "Content-Type": "text/plain" },
          body: metricLine,
        });
        if (vmIn.status !== 204 && vmIn.status !== 200) {
          throw new Error(\`VictoriaMetrics import expected 204/200, got \${vmIn.status}\`);
        }
        await fetch("http://victoriametrics:8428/internal/force_flush");

        let vmFound = false;
        for (let i = 1; i <= 20; i++) {
          const q = await fetch("http://victoriametrics:8428/api/v1/query?query=crakit_e2e_probe");
          if (q.status === 200) {
            const data = await q.json();
            const res = data?.data?.result || [];
            if (res.some((r) => r.value?.[1] === "42")) {
              vmFound = true;
              break;
            }
          }
          await new Promise((r) => setTimeout(r, 1500));
        }
        if (!vmFound) {
          throw new Error("VictoriaMetrics did not return ingested crakit_e2e_probe series");
        }

        // 2. Verify Prometheus remote_write delivers live scrape series into VictoriaMetrics.
        let rwFound = false;
        for (let i = 1; i <= 45; i++) {
          if (i % 3 === 1) {
            await fetch("http://victoriametrics:8428/internal/force_flush").catch(() => {});
          }
          const q = await fetch('http://victoriametrics:8428/api/v1/query?query=up%7Bjob%3D%22victoriametrics%22%7D');
          if (q.status === 200) {
            const data = await q.json();
            const res = data?.data?.result || [];
            if (res.some((r) => r.value?.[1] === "1")) {
              rwFound = true;
              break;
            }
          }
          await new Promise((r) => setTimeout(r, 2000));
        }
        if (!rwFound) {
          throw new Error('Prometheus remote_write did not land up{job="victoriametrics"} in VictoriaMetrics');
        }

        // 3. VictoriaLogs JSONL ingestion and LogsQL query.
        const logPayload = JSON.stringify({
          _msg: "crakit e2e observability log probe",
          service: "crakit-e2e",
          level: "info",
        }) + "\\n";
        const vlIn = await fetch(
          "http://victorialogs:9428/insert/jsonline?_stream_fields=service&_msg_field=_msg",
          {
            method: "POST",
            headers: { "Content-Type": "application/stream+json" },
            body: logPayload,
          }
        );
        if (vlIn.status !== 200 && vlIn.status !== 204) {
          throw new Error(\`VictoriaLogs insert expected 200/204, got \${vlIn.status}: \${await vlIn.text()}\`);
        }

        let vlFound = false;
        for (let i = 1; i <= 20; i++) {
          const q = await fetch("http://victorialogs:9428/select/logsql/query", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: "query=service%3Acrakit-e2e",
          });
          if (q.status === 200) {
            const text = await q.text();
            if (text.includes("crakit e2e observability log probe")) {
              vlFound = true;
              break;
            }
          }
          await new Promise((r) => setTimeout(r, 1500));
        }
        if (!vlFound) {
          throw new Error("VictoriaLogs query did not return ingested log entry");
        }
      `,
    });
  });

  test('verifies Grafana provisioned dashboard, live /api/ds/query, and browser UI via ForwardAuth', async ({ browser }) => {
    test.skip(!hasProfile('observability'), 'observability profile not in CRA_PROFILES');
    test.skip(HAS_CRAKIT_DIR && !isServiceRunning('grafana', ['observability']), 'grafana container not running');

    const ssoEnabled = hasProfile('sso');
    const context = await browser.newContext(ssoEnabled ? { storageState: authStatePath() } : {});
    const page = await context.newPage();
    const watcher = attachErrorWatchers(page);

    const dsQueryPayload = {
      from: 'now-15m',
      to: 'now',
      queries: [
        {
          refId: 'A',
          datasource: { type: 'prometheus', uid: 'Prometheus' },
          expr: 'cra_dtrack_projects_total',
          instant: true,
          range: false,
        },
        {
          refId: 'B',
          datasource: { type: 'prometheus', uid: 'Prometheus' },
          expr: 'cra_triage_incidents_total',
          instant: true,
          range: false,
        },
        {
          refId: 'C',
          datasource: { type: 'prometheus', uid: 'Prometheus' },
          expr: 'cra_service_up{service="dtrack-api"}',
          instant: true,
          range: false,
        },
      ],
    };

    try {
      await page.goto(serviceUrl('grafana', '/'), { waitUntil: 'networkidle' });

      if (ssoEnabled) {
        const finalUrl = new URL(page.url());
        expect([`grafana.${CRA_DOMAIN}`, CRA_DOMAIN]).toContain(finalUrl.hostname);
        expect(finalUrl.pathname).not.toMatch(/^\/login/i);

        // Must not show Grafana's login form when ForwardAuth is active.
        await expect(page.locator('input[name="user"]')).toHaveCount(0);

        const apiChecks = await page.evaluate(async (queryPayload) => {
          const userResp = await fetch('/api/user', { credentials: 'include' });
          const user = await userResp.json();

          const dashResp = await fetch('/api/dashboards/uid/crakit-overview', { credentials: 'include' });
          const dash = await dashResp.json();

          const dsResp = await fetch('/api/datasources/uid/Prometheus', { credentials: 'include' });
          const ds = await dsResp.json();

          const qResp = await fetch('/api/ds/query', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(queryPayload),
          });
          const query = await qResp.json();

          return {
            userStatus: userResp.status,
            user,
            dashStatus: dashResp.status,
            dash,
            dsStatus: dsResp.status,
            ds,
            qStatus: qResp.status,
            query,
          };
        }, dsQueryPayload);

        expect(apiChecks.userStatus).toBe(200);
        expect(apiChecks.user?.login).toBe(SSO_USER);

        expect(apiChecks.dashStatus).toBe(200);
        expect(apiChecks.dash?.dashboard?.uid).toBe('crakit-overview');
        expect((apiChecks.dash?.dashboard?.panels || []).length).toBeGreaterThan(0);

        expect(apiChecks.dsStatus).toBe(200);
        expect(apiChecks.ds?.type).toBe('prometheus');

        if (!HAS_CRAKIT_DIR || isServiceRunning('crakit-exporter', ['observability'])) {
          expect(apiChecks.qStatus).toBe(200);
          assertGrafanaQueryValues(apiChecks.query);
        }

        // Confirm default crakit Overview home dashboard renders its core sections.
        await expect(page.getByRole('heading', { name: /Service Hub/i }).first()).toBeVisible({ timeout: 30_000 });
        await expect(page.getByRole('heading', { name: /CRA Security Posture/i }).first()).toBeVisible({
          timeout: 30_000,
        });
      } else {
        await expect(page.locator('input[name="user"]')).toBeVisible({ timeout: 20_000 });

        const pw = readSecretFile(GRAFANA_ADMIN_PASS_FILE, 'GRAFANA_ADMIN_PASS_FILE');
        const auth = 'Basic ' + Buffer.from(`admin:${pw}`, 'utf8').toString('base64');
        const hdrs = { Authorization: auth, Accept: 'application/json' };

        const dashResp = await httpsRequest(serviceUrl('', '/api/dashboards/uid/crakit-overview'), { headers: hdrs });
        expect(dashResp.status).toBe(200);
        const dash = dashResp.json()?.dashboard || {};
        expect(dash.uid).toBe('crakit-overview');
        expect((dash.panels || []).length).toBeGreaterThan(0);

        const dsResp = await httpsRequest(serviceUrl('', '/api/datasources/uid/Prometheus'), { headers: hdrs });
        expect(dsResp.status).toBe(200);
        expect(dsResp.json()?.type).toBe('prometheus');

        if (!HAS_CRAKIT_DIR || isServiceRunning('crakit-exporter', ['observability'])) {
          const qResp = await httpsRequest(serviceUrl('', '/api/ds/query'), {
            method: 'POST',
            headers: hdrs,
            json: dsQueryPayload,
          });
          expect(qResp.status).toBe(200);
          assertGrafanaQueryValues(qResp.json());
        }
      }

      watcher.assertClean();
    } finally {
      await context.close();
    }
  });
});
