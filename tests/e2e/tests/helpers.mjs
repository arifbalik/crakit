import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const HARNESS_ROOT = path.resolve(__dirname, '..');

export const CRA_DOMAIN = (process.env.CRA_DOMAIN || 'cra.local').trim();
export const CRA_HOST_IP = (process.env.CRA_HOST_IP || '').trim();
export const CRA_INSECURE_TLS = process.env.CRA_INSECURE_TLS === '1';

export const CRAKIT_DIR = (process.env.CRAKIT_DIR || '').trim()
  ? path.resolve(process.env.CRAKIT_DIR.trim())
  : '';
export const HAS_CRAKIT_DIR = Boolean(CRAKIT_DIR);

export const COMPOSE_PROJECT_NAME = (process.env.COMPOSE_PROJECT_NAME || 'crakit').trim();
export const NODE_TOOL_IMAGE = (process.env.NODE_TOOL_IMAGE || 'node:22-bookworm-slim').trim();
export const CRAKIT_BIN = (process.env.CRAKIT_BIN || 'crakit').trim();

export const CRA_PROFILES = new Set(
  (process.env.CRA_PROFILES || 'sso,observability')
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean),
);

function resolveSecretPath(envVar, defaultRel) {
  const override = (process.env[envVar] || '').trim();
  if (override) {
    return path.resolve(HARNESS_ROOT, override);
  }
  const base = CRAKIT_DIR || path.resolve(HARNESS_ROOT, '../..');
  return path.resolve(base, defaultRel);
}

export const CRA_CA_CERT = (() => {
  const explicit = (process.env.CRA_CA_CERT || '').trim();
  if (explicit) {
    return path.resolve(HARNESS_ROOT, explicit);
  }
  if (CRAKIT_DIR) {
    const candidate = path.join(CRAKIT_DIR, 'secrets', 'tls', 'ca.crt');
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return '';
})();

export const SSO_USER = (process.env.SSO_USER || 'admin').trim();
export const SSO_PASS_FILE = resolveSecretPath('SSO_PASS_FILE', 'secrets/sso-admin.pass');

export const OSCRAT_EMAIL = (process.env.OSCRAT_EMAIL || `admin@${CRA_DOMAIN}`).trim();
export const OSCRAT_PASS_FILE = resolveSecretPath('OSCRAT_PASS_FILE', 'secrets/oscrat-admin.pass');
export const OSCRAT_TEAM_SLUG = (process.env.OSCRAT_TEAM_SLUG || 'cra-lab').trim();

export const DTRACK_ADMIN_PASS_FILE = resolveSecretPath('DTRACK_ADMIN_PASS_FILE', 'secrets/dtrack-admin.pass');
export const DTRACK_API_KEY_FILE = resolveSecretPath('DTRACK_API_KEY_FILE', 'secrets/dtrack-metrics.key');
export const INGEST_TOKEN_FILE = resolveSecretPath('INGEST_TOKEN_FILE', 'secrets/ingest.token');
export const TRIAGE_WEBHOOK_SECRET_FILE = resolveSecretPath('TRIAGE_WEBHOOK_SECRET_FILE', 'secrets/triage-webhook.secret');
export const GRAFANA_ADMIN_PASS_FILE = resolveSecretPath('GRAFANA_ADMIN_PASS_FILE', 'secrets/grafana-admin.pass');
export const HAWKBIT_PROPERTIES_FILE = resolveSecretPath('HAWKBIT_PROPERTIES_FILE', 'secrets/hawkbit.properties');

export function hasProfile(name) {
  return CRA_PROFILES.has(name.toLowerCase());
}

export function serviceUrl(subdomain, pathname = '/') {
  const host = subdomain ? `${subdomain}.${CRA_DOMAIN}` : CRA_DOMAIN;
  return `https://${host}${pathname}`;
}

export function readSecretFile(filePath, envVarName) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Secret file missing (${envVarName}): ${filePath}`);
  }
  const value = fs.readFileSync(filePath, 'utf8').trim();
  if (!value) {
    throw new Error(`Secret file is empty (${envVarName}): ${filePath}`);
  }
  return value;
}

export function readEnvFile(envPath) {
  const result = {};
  if (!fs.existsSync(envPath)) {
    return result;
  }
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const idx = trimmed.indexOf('=');
    if (idx === -1) {
      continue;
    }
    const key = trimmed.slice(0, idx).trim();
    let val = trimmed.slice(idx + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

export function parseHawkbitCredentials(propsPath = HAWKBIT_PROPERTIES_FILE) {
  if (!fs.existsSync(propsPath)) {
    throw new Error(`Missing hawkBit properties file: ${propsPath}`);
  }
  const kv = {};
  for (const line of fs.readFileSync(propsPath, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const idx = trimmed.indexOf('=');
    if (idx === -1) {
      continue;
    }
    kv[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
  }
  const stripNoop = (s) => (s || '').replace(/^\{noop\}/, '');
  let pw = stripNoop(kv['hawkbit.security.user.admin.password']);
  let user = 'admin';
  if (!pw) {
    pw = stripNoop(kv['hawkbit.security.user.cra-admin.password']);
    user = 'cra-admin';
  }
  if (!pw) {
    pw = stripNoop(kv['spring.security.user.password']);
    user = kv['spring.security.user.name'] || 'admin';
  }
  if (!pw) {
    throw new Error(`Missing hawkBit password in ${propsPath}`);
  }
  const basicAuth = 'Basic ' + Buffer.from(`${user}:${pw}`, 'utf8').toString('base64');
  return { user, password: pw, basicAuth };
}

export function authStatePath() {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const dir = path.join(os.tmpdir(), `crakit-e2e-${uid}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return path.join(dir, 'authelia-storage-state.json');
}

export function saveAuthStateFile(statePath, stateObj) {
  fs.mkdirSync(path.dirname(statePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(statePath, JSON.stringify(stateObj, null, 2), { mode: 0o600 });
}

export function loadAutheliaCookieHeader() {
  const file = authStatePath();
  if (!fs.existsSync(file)) {
    return '';
  }
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  const cookies = (parsed.cookies || []).filter((c) => {
    const dom = (c.domain || '').replace(/^\./, '').toLowerCase();
    return dom === CRA_DOMAIN.toLowerCase() || CRA_DOMAIN.toLowerCase().endsWith(`.${dom}`);
  });
  return cookies.map((c) => `${c.name}=${c.value}`).join('; ');
}

let cachedCaPem;
export function getCaPem() {
  if (cachedCaPem !== undefined) {
    return cachedCaPem;
  }
  if (CRA_CA_CERT && fs.existsSync(CRA_CA_CERT)) {
    cachedCaPem = fs.readFileSync(CRA_CA_CERT);
  } else {
    cachedCaPem = null;
  }
  return cachedCaPem;
}

export function customDnsLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  const hostLower = hostname.toLowerCase();
  const domainLower = CRA_DOMAIN.toLowerCase();
  if (CRA_HOST_IP && (hostLower === domainLower || hostLower.endsWith(`.${domainLower}`))) {
    const family = CRA_HOST_IP.includes(':') ? 6 : 4;
    if (options && options.all) {
      callback(null, [{ address: CRA_HOST_IP, family }]);
    } else {
      callback(null, CRA_HOST_IP, family);
    }
    return;
  }
  dns.lookup(hostname, options, callback);
}

export function httpsRequest(urlStr, options = {}) {
  const {
    method = 'GET',
    headers = {},
    body = null,
    json = undefined,
    form = undefined,
    timeoutMs = 30_000,
  } = options;

  const parsed = new URL(urlStr);
  const isHttps = parsed.protocol === 'https:';
  const hdrs = { ...headers };
  let payload = body;

  if (json !== undefined) {
    payload = Buffer.from(JSON.stringify(json), 'utf8');
    if (!hdrs['Content-Type'] && !hdrs['content-type']) {
      hdrs['Content-Type'] = 'application/json';
    }
    if (!hdrs.Accept && !hdrs.accept) {
      hdrs.Accept = 'application/json';
    }
  } else if (form !== undefined) {
    payload = Buffer.from(new URLSearchParams(form).toString(), 'utf8');
    if (!hdrs['Content-Type'] && !hdrs['content-type']) {
      hdrs['Content-Type'] = 'application/x-www-form-urlencoded';
    }
  } else if (typeof payload === 'string') {
    payload = Buffer.from(payload, 'utf8');
  }

  if (payload && !hdrs['Content-Length'] && !hdrs['content-length']) {
    hdrs['Content-Length'] = String(payload.length);
  }

  const reqOptions = {
    hostname: parsed.hostname,
    port: parsed.port || (isHttps ? 443 : 80),
    path: `${parsed.pathname}${parsed.search}`,
    method,
    headers: hdrs,
    lookup: customDnsLookup,
    ...(isHttps
      ? {
          rejectUnauthorized: !CRA_INSECURE_TLS,
          ...(getCaPem() ? { ca: getCaPem() } : {}),
        }
      : {}),
  };

  return new Promise((resolve, reject) => {
    const mod = isHttps ? https : http;
    const req = mod.request(reqOptions, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const text = buf.toString('utf8');
        resolve({
          status: res.statusCode || 0,
          headers: res.headers,
          buffer: buf,
          body: text,
          json() {
            return JSON.parse(text);
          },
        });
      });
    });
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms: ${method} ${urlStr}`));
    });
    req.on('error', reject);
    if (payload) {
      req.write(payload);
    }
    req.end();
  });
}

export function buildMultipartBody(fields = {}, files = []) {
  const boundary = '----crakitE2E' + crypto.randomBytes(12).toString('hex');
  const parts = [];
  for (const [name, value] of Object.entries(fields)) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
        'utf8',
      ),
    );
  }
  for (const file of files) {
    const contentType = file.contentType || 'application/octet-stream';
    const data = Buffer.isBuffer(file.data) ? file.data : Buffer.from(file.data, 'utf8');
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${file.field}"; filename="${file.filename}"\r\nContent-Type: ${contentType}\r\n\r\n`,
        'utf8',
      ),
    );
    parts.push(data);
    parts.push(Buffer.from('\r\n', 'utf8'));
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(parts),
  };
}

export function createCookieJarClient(baseUrl) {
  const cookies = new Map();

  function updateCookies(setCookieHeader) {
    if (!setCookieHeader) {
      return;
    }
    const list = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
    for (const raw of list) {
      const pair = raw.split(';', 1)[0];
      const idx = pair.indexOf('=');
      if (idx === -1) {
        continue;
      }
      const name = pair.slice(0, idx).trim();
      const val = pair.slice(idx + 1).trim();
      if (val === '' || /max-age=0/i.test(raw)) {
        cookies.delete(name);
      } else {
        cookies.set(name, val);
      }
    }
  }

  function cookieHeader() {
    return Array.from(cookies.entries())
      .map(([k, v]) => `${k}=${v}`)
      .join('; ');
  }

  async function request(method, reqPath, options = {}) {
    const url = reqPath.startsWith('http') ? reqPath : `${baseUrl}${reqPath}`;
    const hdrs = { ...(options.headers || {}) };
    const ch = cookieHeader();
    if (ch) {
      hdrs.Cookie = hdrs.Cookie ? `${hdrs.Cookie}; ${ch}` : ch;
    }
    let resp = await httpsRequest(url, { ...options, method, headers: hdrs });
    updateCookies(resp.headers['set-cookie']);

    // Follow up to 5 redirects when followRedirects is requested (default true for jar client).
    const follow = options.followRedirects !== false;
    let redirects = 0;
    let curUrl = url;
    while (follow && [301, 302, 303, 307, 308].includes(resp.status) && resp.headers.location && redirects < 5) {
      redirects += 1;
      const nextUrl = new URL(resp.headers.location, curUrl).toString();
      const nextMethod = resp.status === 303 || (resp.status === 302 && method === 'POST') ? 'GET' : method;
      const nextHdrs = { Accept: hdrs.Accept || 'application/json' };
      const nextCh = cookieHeader();
      if (nextCh) {
        nextHdrs.Cookie = nextCh;
      }
      resp = await httpsRequest(nextUrl, {
        method: nextMethod,
        headers: nextHdrs,
        timeoutMs: options.timeoutMs,
      });
      updateCookies(resp.headers['set-cookie']);
      curUrl = nextUrl;
    }
    return resp;
  }

  return { request, cookies };
}

export function oscratCookieStatePath() {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const dir = path.join(os.tmpdir(), `crakit-e2e-${uid}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return path.join(dir, `oscrat-api-cookies-${CRA_DOMAIN}.json`);
}

export async function oscratApiLogin() {
  const password = readSecretFile(OSCRAT_PASS_FILE, 'OSCRAT_PASS_FILE');
  const client = createCookieJarClient(serviceUrl('oscrat', ''));
  const cookieFile = oscratCookieStatePath();

  // Reuse an existing verified session cookie jar to stay well under OSCRAT's auth rate limit.
  if (fs.existsSync(cookieFile)) {
    try {
      const saved = JSON.parse(fs.readFileSync(cookieFile, 'utf8'));
      for (const [k, v] of Object.entries(saved || {})) {
        client.cookies.set(k, String(v));
      }
      const checkResp = await client.request('GET', '/api/auth/session', {
        headers: { Accept: 'application/json' },
      });
      const sess = checkResp.status === 200 ? checkResp.json() : {};
      if (sess?.user?.email?.toLowerCase() === OSCRAT_EMAIL.toLowerCase()) {
        return client;
      }
    } catch {
      // Fall through to fresh login.
    }
    client.cookies.clear();
  }

  const csrfResp = await client.request('GET', '/api/auth/csrf', {
    headers: { Accept: 'application/json' },
  });
  const csrfToken = csrfResp.status === 200 ? csrfResp.json()?.csrfToken || '' : '';
  if (!csrfToken) {
    throw new Error(`OSCRAT /api/auth/csrf failed: HTTP ${csrfResp.status}: ${csrfResp.body}`);
  }

  const loginResp = await client.request('POST', '/api/auth/callback/credentials', {
    form: {
      csrfToken,
      email: OSCRAT_EMAIL,
      password,
      json: 'true',
    },
    headers: { Accept: 'application/json' },
  });
  if (loginResp.status !== 200 || loginResp.body.includes('error=')) {
    throw new Error(`OSCRAT credentials login failed: HTTP ${loginResp.status}: ${loginResp.body}`);
  }

  const sessResp = await client.request('GET', '/api/auth/session', {
    headers: { Accept: 'application/json' },
  });
  const sess = sessResp.status === 200 ? sessResp.json() : {};
  if (sess?.user?.email?.toLowerCase() !== OSCRAT_EMAIL.toLowerCase()) {
    throw new Error(`OSCRAT session verification failed: HTTP ${sessResp.status}: ${sessResp.body}`);
  }

  const serialized = Object.fromEntries(client.cookies.entries());
  fs.writeFileSync(cookieFile, JSON.stringify(serialized, null, 2), { mode: 0o600 });

  return client;
}

export async function dtApiLogin() {
  const adminPw = readSecretFile(DTRACK_ADMIN_PASS_FILE, 'DTRACK_ADMIN_PASS_FILE');
  const resp = await httpsRequest(serviceUrl('sbom-api', '/api/v1/user/login'), {
    method: 'POST',
    form: { username: 'admin', password: adminPw },
    timeoutMs: 20_000,
  });
  if (resp.status !== 200 || !resp.body.trim()) {
    throw new Error(`Dependency-Track admin login failed: HTTP ${resp.status}: ${resp.body}`);
  }
  const jwt = resp.body.trim();

  return async function dtReq(method, apiPath, payload = undefined) {
    const hdrs = {
      Authorization: `Bearer ${jwt}`,
      Accept: 'application/json',
    };
    const opts = { method, headers: hdrs, timeoutMs: 30_000 };
    if (payload !== undefined) {
      opts.json = payload;
    } else if (method === 'POST') {
      opts.body = Buffer.alloc(0);
    }
    return httpsRequest(serviceUrl('sbom-api', apiPath), opts);
  };
}

export async function pollUntil(fn, { timeoutMs = 60_000, intervalMs = 2_000, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastDetail = '';
  while (Date.now() < deadline) {
    try {
      const result = await fn();
      if (result) {
        return result;
      }
    } catch (err) {
      lastDetail = err?.message || String(err);
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}${lastDetail ? `: ${lastDetail}` : ''}`);
}

export function runExec(cmd, args, options = {}) {
  const {
    cwd = CRAKIT_DIR || HARNESS_ROOT,
    env = process.env,
    input = undefined,
    timeoutMs = 120_000,
    allowFailure = false,
  } = options;
  const res = spawnSync(cmd, args, {
    cwd,
    env,
    input,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 20 * 1024 * 1024,
  });
  if (res.error) {
    throw res.error;
  }
  if (!allowFailure && res.status !== 0) {
    throw new Error(
      `Command failed (exit ${res.status}): ${cmd} ${args.join(' ')}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`,
    );
  }
  return res;
}

export function dockerCompose(args, options = {}) {
  if (!CRAKIT_DIR) {
    throw new Error('CRAKIT_DIR is required to run docker compose commands');
  }
  const profiles = options.profiles || [];
  const fullArgs = ['compose'];
  for (const p of profiles) {
    fullArgs.push('--profile', p);
  }
  fullArgs.push(...args);
  return runExec('docker', fullArgs, { ...options, cwd: CRAKIT_DIR });
}

export function isServiceRunning(serviceName, profiles = []) {
  if (!CRAKIT_DIR) {
    return false;
  }
  const res = dockerCompose(['ps', '--status', 'running', '-q', serviceName], {
    profiles,
    allowFailure: true,
  });
  return res.status === 0 && res.stdout.trim().length > 0;
}

export function composeNetwork(shortName) {
  return `${COMPOSE_PROJECT_NAME}_${shortName}`;
}

export function composeVolume(shortName) {
  return `${COMPOSE_PROJECT_NAME}_${shortName}`;
}

export function dockerRunNode({ network = null, volumes = [], env = {}, script, timeoutMs = 180_000 }) {
  const args = ['run', '--rm', '-i'];
  if (network) {
    args.push('--network', network);
  }
  for (const [k, v] of Object.entries(env)) {
    args.push('-e', `${k}=${v}`);
  }
  for (const vol of volumes) {
    args.push('-v', vol);
  }
  args.push(NODE_TOOL_IMAGE, 'node', '--input-type=module', '-');
  return runExec('docker', args, {
    cwd: CRAKIT_DIR || HARNESS_ROOT,
    input: script,
    timeoutMs,
  });
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function attachErrorWatchers(page, options = {}) {
  const {
    failOnStatuses = [],
    ignoreConsolePatterns = [],
    ignoreRequestFailedPatterns = [],
  } = options;

  const pageErrors = [];
  const consoleErrors = [];
  const badResponses = [];
  const failedRequests = [];

  page.on('pageerror', (err) => {
    pageErrors.push(err?.message || String(err));
  });

  page.on('console', (msg) => {
    if (msg.type() !== 'error') {
      return;
    }
    const text = msg.text();
    if (ignoreConsolePatterns.some((re) => re.test(text))) {
      return;
    }
    consoleErrors.push(text);
  });

  page.on('response', (resp) => {
    const status = resp.status();
    if (status >= 500 || failOnStatuses.includes(status)) {
      badResponses.push(`${status} ${resp.request().method()} ${resp.url()}`);
    }
  });

  page.on('requestfailed', (req) => {
    const reason = req.failure()?.errorText || 'unknown';
    if (reason === 'net::ERR_ABORTED') {
      return;
    }
    const entry = `${req.method()} ${req.url()} (${reason})`;
    if (ignoreRequestFailedPatterns.some((re) => re.test(entry))) {
      return;
    }
    failedRequests.push(entry);
  });

  return {
    reset() {
      pageErrors.length = 0;
      consoleErrors.length = 0;
      badResponses.length = 0;
      failedRequests.length = 0;
    },
    assertClean({ checkConsole = true, checkFailedRequests = true } = {}) {
      const issues = [];
      if (pageErrors.length > 0) {
        issues.push(`Uncaught pageerror(s):\n  - ${pageErrors.join('\n  - ')}`);
      }
      if (badResponses.length > 0) {
        issues.push(`Bad HTTP response(s):\n  - ${badResponses.join('\n  - ')}`);
      }
      if (checkConsole && consoleErrors.length > 0) {
        issues.push(`Console error(s):\n  - ${consoleErrors.join('\n  - ')}`);
      }
      if (checkFailedRequests && failedRequests.length > 0) {
        issues.push(`Failed network request(s):\n  - ${failedRequests.join('\n  - ')}`);
      }
      if (issues.length > 0) {
        throw new Error(issues.join('\n'));
      }
    },
  };
}

export function execSyncCheck(cmd, args) {
  return execFileSync(cmd, args, { encoding: 'utf8', stdio: 'pipe' });
}
