import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const harnessRoot = path.resolve(__dirname, '..');

export const CRA_DOMAIN = (process.env.CRA_DOMAIN || 'cra.local').trim();

export const CRA_PROFILES = new Set(
  (process.env.CRA_PROFILES || 'sso,observability')
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean),
);

export const SSO_USER = (process.env.SSO_USER || 'admin').trim();
export const SSO_PASS_FILE = path.resolve(
  harnessRoot,
  (process.env.SSO_PASS_FILE || '../../secrets/sso-admin.pass').trim(),
);

export const OSCRAT_EMAIL = (process.env.OSCRAT_EMAIL || `admin@${CRA_DOMAIN}`).trim();
export const OSCRAT_PASS_FILE = path.resolve(
  harnessRoot,
  (process.env.OSCRAT_PASS_FILE || '../../secrets/oscrat-admin.pass').trim(),
);
export const OSCRAT_TEAM_SLUG = (process.env.OSCRAT_TEAM_SLUG || 'cra-lab').trim();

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

export function authStatePath() {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const dir = path.join(os.tmpdir(), `crakit-e2e-ui-${uid}`);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return path.join(dir, 'authelia-storage-state.json');
}

export function saveAuthStateFile(statePath, stateObj) {
  fs.mkdirSync(path.dirname(statePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(statePath, JSON.stringify(stateObj, null, 2), { mode: 0o600 });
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
