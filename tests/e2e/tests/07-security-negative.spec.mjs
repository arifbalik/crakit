import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  buildMultipartBody,
  COMPOSE_PROJECT_NAME,
  composeNetwork,
  composeVolume,
  CRA_DOMAIN,
  CRA_INSECURE_TLS,
  CRAKIT_DIR,
  customDnsLookup,
  dockerCompose,
  dockerRunNode,
  getCaPem,
  HAS_CRAKIT_DIR,
  httpsRequest,
  INGEST_TOKEN_FILE,
  NODE_TOOL_IMAGE,
  OSCRAT_TEAM_SLUG,
  oscratApiLogin,
  pollUntil,
  readSecretFile,
  runExec,
  serviceUrl,
} from './helpers.mjs';

const MINIMAL_SBOM = JSON.stringify({
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  version: 1,
  metadata: {
    component: {
      type: 'firmware',
      name: 'demo-gw',
      version: '1.0.1',
    },
  },
  components: [],
});

async function postRelease(token, { product = 'demo-gw', version = '1.0.1' } = {}) {
  const mp = buildMultipartBody(
    { product, version },
    [{ field: 'sbom', filename: 'demo-gw-1.0.1.cdx.json', contentType: 'application/json', data: MINIMAL_SBOM }],
  );
  const headers = {
    'Content-Type': mp.contentType,
    Accept: 'application/json',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return httpsRequest(serviceUrl('ingest', '/v1/release'), {
    method: 'POST',
    headers,
    body: mp.body,
    timeoutMs: 30_000,
  });
}

function sendOversizedViaTraefik(token, totalBytes = 101 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let done = false;
    let gotRes = false;
    const timer = setTimeout(() => {
      if (!done) {
        done = true;
        reject(new Error('Timed out waiting for 413 through Traefik'));
      }
    }, 30_000);

    const req = https.request(
      {
        hostname: `ingest.${CRA_DOMAIN}`,
        port: 443,
        path: '/v1/release',
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'multipart/form-data; boundary=e2e-big',
          'Content-Length': String(totalBytes),
        },
        lookup: customDnsLookup,
        rejectUnauthorized: !CRA_INSECURE_TLS,
        ...(getCaPem() ? { ca: getCaPem() } : {}),
      },
      (res) => {
        gotRes = true;
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if (!done) {
            done = true;
            clearTimeout(timer);
            resolve({ status: res.statusCode || 0, body: Buffer.concat(chunks).toString('utf8') });
          }
        });
      },
    );

    req.on('error', (err) => {
      if (done || gotRes) {
        return;
      }
      if (err.code === 'EPIPE' || err.code === 'ECONNRESET') {
        return;
      }
      done = true;
      clearTimeout(timer);
      reject(err);
    });

    req.flushHeaders();
    const chunk = Buffer.alloc(65536, 0x41);
    let sent = 0;
    function pump() {
      while (!done && !gotRes && sent < totalBytes) {
        const n = Math.min(chunk.length, totalBytes - sent);
        sent += n;
        if (!req.write(n === chunk.length ? chunk : chunk.subarray(0, n))) {
          req.once('drain', pump);
          return;
        }
      }
      if (!done && !gotRes && sent >= totalBytes) {
        req.end();
      }
    }
    pump();
  });
}

test.describe('Negative security and resilience checks', () => {
  test('rejects unauthenticated requests, invalid tokens, and path traversal slugs on /v1/release', async () => {
    const noToken = await postRelease('');
    expect(noToken.status).toBe(401);

    const badToken = await postRelease('invalid-e2e-bearer-token');
    expect(badToken.status).toBe(401);

    const validToken = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
    for (const badProduct of ['../etc/passwd', 'demo/gw', '..']) {
      const resp = await postRelease(validToken, { product: badProduct, version: '1.0.1' });
      expect(resp.status, `Expected 400 for product=${badProduct}, got ${resp.status}: ${resp.body}`).toBe(400);
    }
    for (const badVersion of ['../../1.0.0', '1.0/bad']) {
      const resp = await postRelease(validToken, { product: 'demo-gw', version: badVersion });
      expect(resp.status, `Expected 400 for version=${badVersion}, got ${resp.status}: ${resp.body}`).toBe(400);
    }
  });

  test('rejects bad webhook auth/HMAC, enforces replay 409, and verifies internal network isolation', async () => {
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping internal webhook auth, replay, and Docker isolation checks)');

    // 1. Bad webhook auth/HMAC (401) and duplicate/replay rejection (409).
    dockerRunNode({
      network: composeNetwork('triage_internal'),
      volumes: [`${path.join(CRAKIT_DIR, 'secrets/triage-webhook.secret')}:/run/secrets/triage-webhook.secret:ro`],
      script: `
        import crypto from "node:crypto";
        import fs from "node:fs";

        const secret = fs.readFileSync("/run/secrets/triage-webhook.secret", "utf8").trim();
        const fixedTs = "2026-06-01T12:00:00Z";
        const payload = JSON.stringify({
          notification: {
            level: "LEVEL_INFORMATIONAL",
            scope: "SCOPE_PORTFOLIO",
            group: "GROUP_NEW_VULNERABILITY",
            timestamp: fixedTs,
            title: "Replay & Auth Negative Check",
            content: "Negative security check for CVE-2026-99099",
            subject: {
              component: {
                uuid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                name: "expat",
                version: "2.5.0",
                purl: "pkg:generic/expat@2.5.0",
              },
              project: {
                uuid: "22222222-2222-4222-8222-222222222222",
                name: "demo-gw",
                version: "1.0.0",
              },
              vulnerability: {
                uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                vulnId: "CVE-2026-99099",
                source: "NVD",
                cvssv3: 5.0,
                severity: "MEDIUM",
                isKev: false,
              },
            },
          },
        });

        // Missing auth -> 401
        const rNoAuth = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: payload,
        });
        if (rNoAuth.status !== 401) {
          throw new Error(\`Expected 401 for missing webhook auth, got \${rNoAuth.status}\`);
        }

        // Wrong X-Triage-Token -> 401
        const rBadTok = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Triage-Token": "wrong-token" },
          body: payload,
        });
        if (rBadTok.status !== 401) {
          throw new Error(\`Expected 401 for bad X-Triage-Token, got \${rBadTok.status}\`);
        }

        // Bad HMAC X-Webhook-Signature -> 401
        const badSig = "sha256=" + crypto.createHmac("sha256", "wrong-secret").update(payload, "utf8").digest("hex");
        const rBadSig = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Webhook-Signature": badSig },
          body: payload,
        });
        if (rBadSig.status !== 401) {
          throw new Error(\`Expected 401 for bad HMAC signature, got \${rBadSig.status}\`);
        }

        // Valid request followed by exact replay -> second must return 409 Conflict.
        const rFirst = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Triage-Token": secret },
          body: payload,
        });
        if (rFirst.status !== 201 && rFirst.status !== 409) {
          throw new Error(\`Expected 201 or 409 on initial replay probe, got \${rFirst.status}: \${await rFirst.text()}\`);
        }

        const rReplay = await fetch("http://triage-bridge:8090/webhook/dtrack", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Triage-Token": secret },
          body: payload,
        });
        if (rReplay.status !== 409) {
          throw new Error(\`Expected 409 Conflict on replayed webhook, got \${rReplay.status}: \${await rReplay.text()}\`);
        }
      `,
    });

    // 2. Verify all edge_* and *_internal networks (except gitlab_internal) have Internal=true.
    const netsOut = runExec('docker', ['network', 'ls', '--format', '{{.Name}}']).stdout;
    const prefix = `${COMPOSE_PROJECT_NAME}_`;
    const internalNets = netsOut
      .split('\n')
      .map((s) => s.trim())
      .filter((name) => {
        if (!name.startsWith(prefix)) {
          return false;
        }
        const short = name.slice(prefix.length);
        if (short === 'gitlab_internal') {
          return false;
        }
        return short.startsWith('edge_') || short.endsWith('_internal');
      });
    expect(internalNets.length).toBeGreaterThan(0);

    for (const netName of internalNets) {
      const flag = runExec('docker', ['network', 'inspect', netName, '--format', '{{.Internal}}']).stdout.trim();
      expect(flag, `Network ${netName} must be internal: true`).toBe('true');
    }

    // 3. Verify Traefik container has no docker.sock mount.
    const traefikId = dockerCompose(['ps', '-q', 'traefik']).stdout.trim();
    expect(traefikId).toBeTruthy();
    const mounts = runExec('docker', ['inspect', traefikId, '--format', '{{json .Mounts}}']).stdout;
    expect(mounts).not.toContain('docker.sock');
  });

  test('verifies per-product INGEST_TOKENS_FILE, 413 oversized payload, OSCRAT-down retry, and KEV ALERT_WEBHOOK_URL', async () => {
    test.setTimeout(300_000);
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping host-local resilience & override checks)');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'crakit-neg-e2e-'));
    const alertDir = path.join(tmpDir, 'alert-sink');
    fs.mkdirSync(alertDir, { recursive: true, mode: 0o777 });

    const tokensFile = path.join(tmpDir, 'ingest-tokens.test');
    const overrideFile = path.join(tmpDir, 'neg-override.yml');
    const sinkName = 'crakit-e2e-alert-sink';

    const existingOverride = path.join(CRAKIT_DIR, 'docker-compose.override.yml');
    const composeBaseArgs = ['-f', path.join(CRAKIT_DIR, 'docker-compose.yml')];
    if (fs.existsSync(existingOverride)) {
      composeBaseArgs.push('-f', existingOverride);
    }

    try {
      // 1. Start local alert webhook receiver on crakit_triage_internal.
      runExec('docker', ['rm', '-f', sinkName], { allowFailure: true });
      runExec('docker', [
        'run', '-d', '--rm',
        '--name', sinkName,
        '--network', composeNetwork('triage_internal'),
        '-v', `${alertDir}:/out`,
        NODE_TOOL_IMAGE,
        'node', '--input-type=module', '-e',
        `
          import fs from "node:fs";
          import http from "node:http";
          const srv = http.createServer((req, res) => {
            if (req.method === "GET" && req.url === "/health") {
              res.writeHead(200);
              res.end("ok");
              return;
            }
            if (req.method === "POST" && req.url === "/alert") {
              const chunks = [];
              req.on("data", (c) => chunks.push(c));
              req.on("end", () => {
                const body = Buffer.concat(chunks);
                fs.writeFileSync("/out/alert.json.tmp", body);
                fs.renameSync("/out/alert.json.tmp", "/out/alert.json");
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end('{"ok":true}');
              });
              return;
            }
            res.writeHead(404);
            res.end("not found");
          });
          srv.listen(8099, "0.0.0.0");
        `,
      ]);

      await pollUntil(
        async () => {
          const res = runExec(
            'docker',
            [
              'exec', sinkName, 'node', '-e',
              'fetch("http://127.0.0.1:8099/health").then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))',
            ],
            { allowFailure: true },
          );
          return res.status === 0;
        },
        { timeoutMs: 25_000, intervalMs: 1_000, label: 'crakit-e2e-alert-sink /health' },
      );

      // 2. Configure per-product INGEST_TOKENS_FILE and ALERT_WEBHOOK_URL on triage-bridge.
      const tokDemoGw = crypto.randomBytes(24).toString('hex');
      const tokOtherGw = crypto.randomBytes(24).toString('hex');
      fs.writeFileSync(tokensFile, `demo-gw=${tokDemoGw}\nother-gw=${tokOtherGw}\n`, { mode: 0o444 });
      fs.chmodSync(tokensFile, 0o444);

      fs.writeFileSync(
        overrideFile,
        [
          'secrets:',
          '  e2e_ingest_tokens:',
          `    file: ${tokensFile}`,
          'services:',
          '  triage-bridge:',
          '    environment:',
          '      - INGEST_TOKENS_FILE=/run/secrets/e2e_ingest_tokens',
          `      - ALERT_WEBHOOK_URL=http://${sinkName}:8099/alert`,
          '    secrets:',
          '      - e2e_ingest_tokens',
          '',
        ].join('\n'),
        { mode: 0o600 },
      );

      dockerCompose([...composeBaseArgs, '-f', overrideFile, 'up', '-d', '--no-deps', 'triage-bridge']);

      await pollUntil(
        async () => {
          const res = dockerCompose(['exec', '-T', 'triage-bridge', '/crakit', 'health', 'http://127.0.0.1:8090/health'], {
            allowFailure: true,
          });
          return res.status === 0;
        },
        { timeoutMs: 30_000, intervalMs: 1_000, label: 'triage-bridge reload health' },
      );

      // 3. Per-product INGEST_TOKENS_FILE scoping -> wrong-product 401, global fallback 401, matching product 201.
      const rWrongProd = await postRelease(tokOtherGw);
      expect(rWrongProd.status).toBe(401);

      const globalTok = readSecretFile(INGEST_TOKEN_FILE, 'INGEST_TOKEN_FILE');
      const rGlobal = await postRelease(globalTok);
      expect(rGlobal.status).toBe(401);

      const rMatch = await postRelease(tokDemoGw);
      expect(rMatch.status).toBe(201);

      // 4. Oversized payload (> 100 MiB MaxIngestBytes) -> 413 directly on triage-bridge and through Traefik.
      dockerRunNode({
        network: composeNetwork('triage_internal'),
        volumes: [`${tokensFile}:/run/secrets/ingest_tokens:ro`],
        script: `
          import fs from "node:fs";
          import http from "node:http";

          const line = fs.readFileSync("/run/secrets/ingest_tokens", "utf8")
            .split("\\n")
            .find((l) => l.startsWith("demo-gw="));
          const token = line ? line.slice("demo-gw=".length).trim() : "";
          if (!token) throw new Error("Missing demo-gw token");

          const total = 101 * 1024 * 1024;
          const res = await new Promise((resolve, reject) => {
            let done = false;
            let gotRes = false;
            const timer = setTimeout(() => {
              if (!done) {
                done = true;
                reject(new Error("Timed out waiting for 413 from triage-bridge"));
              }
            }, 20000);
            const req = http.request({
              hostname: "triage-bridge",
              port: 8090,
              path: "/v1/release",
              method: "POST",
              headers: {
                Authorization: \`Bearer \${token}\`,
                "Content-Type": "multipart/form-data; boundary=e2e-big",
                "Content-Length": String(total),
              },
            }, (r) => {
              gotRes = true;
              const chunks = [];
              r.on("data", (c) => chunks.push(c));
              r.on("end", () => {
                if (!done) {
                  done = true;
                  clearTimeout(timer);
                  resolve({ status: r.statusCode, body: Buffer.concat(chunks).toString("utf8") });
                }
              });
            });
            req.on("error", (err) => {
              if (done || gotRes) return;
              if (err.code === "EPIPE" || err.code === "ECONNRESET") return;
              done = true;
              clearTimeout(timer);
              reject(err);
            });
            req.flushHeaders();
            const chunk = Buffer.alloc(65536, 0x41);
            let sent = 0;
            function pump() {
              while (!done && !gotRes && sent < total) {
                const n = Math.min(chunk.length, total - sent);
                sent += n;
                if (!req.write(n === chunk.length ? chunk : chunk.subarray(0, n))) {
                  req.once("drain", pump);
                  return;
                }
              }
              if (!done && !gotRes && sent >= total) req.end();
            }
            pump();
          });

          const parsed = JSON.parse(res.body);
          if (res.status !== 413 || parsed.error !== "payload_too_large") {
            throw new Error(\`Expected 413 payload_too_large from triage-bridge, got \${res.status}: \${res.body}\`);
          }
        `,
      });

      const traefikOversized = await sendOversizedViaTraefik(tokDemoGw);
      expect(traefikOversized.status).toBe(413);

      // 5. OSCRAT-down resilience: stop oscrat-frontend -> pending_retry -> restart -> automatic oscrat_created.
      dockerCompose(['stop', 'oscrat-frontend']);

      const retryEventId = dockerRunNode({
        network: composeNetwork('triage_internal'),
        volumes: [
          `${path.join(CRAKIT_DIR, 'secrets/triage-webhook.secret')}:/run/secrets/triage-webhook.secret:ro`,
          `${composeVolume('triage_data')}:/data:ro`,
        ],
        script: `
          import fs from "node:fs";
          const secret = fs.readFileSync("/run/secrets/triage-webhook.secret", "utf8").trim();
          const nowIso = new Date().toISOString().replace(/\\.\\d{3}Z$/, "Z");
          const payload = JSON.stringify({
            notification: {
              level: "LEVEL_INFORMATIONAL",
              scope: "SCOPE_PORTFOLIO",
              group: "GROUP_NEW_VULNERABILITY",
              timestamp: nowIso,
              title: "OSCRAT Down Retry Test",
              content: "Retry resilience test for CVE-2026-99010",
              subject: {
                component: {
                  uuid: "66666666-6666-4666-8666-666666666666",
                  name: "busybox",
                  version: "1.36.1",
                  purl: "pkg:generic/busybox@1.36.1",
                },
                project: {
                  uuid: "22222222-2222-4222-8222-222222222222",
                  name: "demo-gw",
                  version: "1.0.0",
                },
                vulnerability: {
                  uuid: "77777777-7777-4777-8777-777777777777",
                  vulnId: "CVE-2026-99010",
                  source: "NVD",
                  cvssv3: 7.5,
                  severity: "HIGH",
                  isKev: false,
                },
              },
            },
          });

          const resp = await fetch("http://triage-bridge:8090/webhook/dtrack", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Triage-Token": secret },
            body: payload,
          });
          const body = await resp.text();
          if (resp.status !== 201) {
            throw new Error(\`OSCRAT-down webhook expected 201, got \${resp.status}: \${body}\`);
          }
          const json = JSON.parse(body);
          if (json.forward_status !== "pending_retry") {
            throw new Error(\`Expected forward_status=pending_retry while OSCRAT stopped, got: \${body}\`);
          }
          const state = JSON.parse(fs.readFileSync("/data/state.json", "utf8"));
          const ev = state.find((e) => e.event_id === json.event_id);
          if (!ev || ev.forward_status !== "pending_retry" || ev.retry_count !== 1 || !ev.next_retry_at) {
            throw new Error(\`Expected persisted pending_retry in state.json, got: \${JSON.stringify(ev)}\`);
          }
          process.stdout.write(json.event_id);
        `,
      }).stdout.trim();
      expect(retryEventId).toBeTruthy();

      dockerCompose(['start', 'oscrat-frontend']);
      await pollUntil(
        async () => {
          const resp = await httpsRequest(serviceUrl('oscrat', '/api/health'));
          return resp.status === 200;
        },
        { timeoutMs: 80_000, intervalMs: 2_000, label: 'oscrat-frontend restart health' },
      );

      // Wait for triage-bridge's background 30s retry loop to deliver CVE-2026-99010.
      dockerRunNode({
        volumes: [`${composeVolume('triage_data')}:/data:ro`],
        env: { RETRY_EVENT_ID: retryEventId },
        timeoutMs: 180_000,
        script: `
          import fs from "node:fs";
          let lastEv = null;
          for (let attempt = 1; attempt <= 30; attempt++) {
            try {
              const state = JSON.parse(fs.readFileSync("/data/state.json", "utf8"));
              lastEv = state.find((e) => e.event_id === process.env.RETRY_EVENT_ID) || null;
              if (lastEv && ["oscrat_created", "oscrat_exists"].includes(lastEv.forward_status) && !lastEv.next_retry_at) {
                process.exit(0);
              }
            } catch {}
            await new Promise((r) => setTimeout(r, 5000));
          }
          throw new Error(\`CVE-2026-99010 did not transition to oscrat_created: \${JSON.stringify(lastEv)}\`);
        `,
      });

      const oscrat = await oscratApiLogin();
      const prodResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
        headers: { Accept: 'application/json' },
      });
      const prod = (prodResp.json()?.data || []).find((p) => p.name === 'Demo Gateway');
      expect(prod?.id).toBeTruthy();
      const verResp = await oscrat.request('GET', `/api/teams/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions`, {
        headers: { Accept: 'application/json' },
      });
      const ver = (verResp.json()?.data || []).find((v) => v.version === '1.0.0');
      expect(ver?.id).toBeTruthy();
      const vulnsResp = await oscrat.request(
        'GET',
        `/api/teams/${OSCRAT_TEAM_SLUG}/products/${prod.id}/versions/${ver.id}/vulnerabilities`,
        { headers: { Accept: 'application/json' } },
      );
      const vulns = vulnsResp.json()?.data || [];
      expect(vulns.some((v) => v.cve === 'CVE-2026-99010' || v.name === 'CVE-2026-99010')).toBe(true);

      // 6. Live ALERT_WEBHOOK_URL firing on KEV incident -> stage=detected, auto_submit=false.
      const eventId = dockerRunNode({
        network: composeNetwork('triage_internal'),
        volumes: [`${path.join(CRAKIT_DIR, 'secrets/triage-webhook.secret')}:/run/secrets/triage-webhook.secret:ro`],
        script: `
          import fs from "node:fs";
          const secret = fs.readFileSync("/run/secrets/triage-webhook.secret", "utf8").trim();
          const nowIso = new Date().toISOString().replace(/\\.\\d{3}Z$/, "Z");
          const payload = JSON.stringify({
            notification: {
              level: "LEVEL_INFORMATIONAL",
              scope: "SCOPE_PORTFOLIO",
              group: "GROUP_NEW_VULNERABILITY",
              timestamp: nowIso,
              title: "KEV Alert Webhook Test",
              content: "Live ALERT_WEBHOOK_URL test for CVE-2026-99020",
              subject: {
                component: {
                  uuid: "88888888-8888-4888-8888-888888888888",
                  name: "zlib",
                  version: "1.2.13",
                  purl: "pkg:generic/zlib@1.2.13",
                },
                project: {
                  uuid: "22222222-2222-4222-8222-222222222222",
                  name: "demo-gw",
                  version: "1.0.0",
                },
                vulnerability: {
                  uuid: "99999999-9999-4999-8999-999999999999",
                  vulnId: "CVE-2026-99020",
                  source: "NVD",
                  cvssv3: 9.8,
                  severity: "CRITICAL",
                  isKev: true,
                },
              },
            },
          });

          const resp = await fetch("http://triage-bridge:8090/webhook/dtrack", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Triage-Token": secret },
            body: payload,
          });
          const body = await resp.text();
          if (resp.status !== 201) {
            throw new Error(\`KEV alert webhook test expected 201, got \${resp.status}: \${body}\`);
          }
          const json = JSON.parse(body);
          if (json.draft_created !== true || !["oscrat_created", "oscrat_exists"].includes(json.forward_status)) {
            throw new Error(\`Unexpected KEV alert response: \${body}\`);
          }
          process.stdout.write(json.event_id);
        `,
      }).stdout.trim();
      expect(eventId).toBeTruthy();

      const alertFile = path.join(alertDir, 'alert.json');
      await pollUntil(async () => fs.existsSync(alertFile), {
        timeoutMs: 15_000,
        intervalMs: 500,
        label: 'ALERT_WEBHOOK_URL alert.json',
      });
      const alert = JSON.parse(fs.readFileSync(alertFile, 'utf8'));
      expect(alert.event_id).toBe(eventId);
      expect(alert.cve).toBe('CVE-2026-99020');
      expect(alert.stage).toBe('detected');
      expect(alert.auto_submit).toBe(false);
      expect(alert?.deadlines?.early_warning_24h).toBeTruthy();
      expect(alert?.deadlines?.notification_72h).toBeTruthy();
      expect(alert?.deadlines?.final_report_14d).toBeTruthy();

      dockerRunNode({
        volumes: [`${composeVolume('triage_data')}:/data:ro`],
        env: { KEV_EVENT_ID: eventId },
        script: `
          import fs from "node:fs";
          const state = JSON.parse(fs.readFileSync("/data/state.json", "utf8"));
          const ev = state.find((e) => e.event_id === process.env.KEV_EVENT_ID);
          if (!ev || !(ev.alerted_stages || []).includes("detected")) {
            throw new Error(\`Expected alerted_stages=['detected'] in state.json, got: \${JSON.stringify(ev)}\`);
          }
        `,
      });
    } finally {
      runExec('docker', ['rm', '-f', sinkName], { allowFailure: true });
      dockerCompose(['start', 'oscrat-frontend'], { allowFailure: true });
      dockerCompose([...composeBaseArgs, 'up', '-d', '--no-deps', 'triage-bridge'], { allowFailure: true });
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
