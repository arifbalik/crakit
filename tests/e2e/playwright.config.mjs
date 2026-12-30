import { defineConfig } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const domain = (process.env.CRA_DOMAIN || 'cra.local').trim();
const hostIp = (process.env.CRA_HOST_IP || '').trim();
const crakitDir = (process.env.CRAKIT_DIR || '').trim() ? path.resolve(process.env.CRAKIT_DIR.trim()) : '';
const explicitCaCert = (process.env.CRA_CA_CERT || '').trim();
const defaultCaCert = crakitDir ? path.join(crakitDir, 'secrets', 'tls', 'ca.crt') : '';
const caCertPath = explicitCaCert || (defaultCaCert && fs.existsSync(defaultCaCert) ? defaultCaCert : '');
const insecureTls = process.env.CRA_INSECURE_TLS === '1';
const chromiumBin = (process.env.CRA_CHROMIUM_BIN || '').trim();

const launchArgs = [];
if (hostIp) {
  launchArgs.push(`--host-resolver-rules=MAP *.${domain} ${hostIp},MAP ${domain} ${hostIp}`);
}

let launchEnv;
if (caCertPath && !insecureTls) {
  const resolvedCert = path.resolve(caCertPath);
  if (!fs.existsSync(resolvedCert)) {
    throw new Error(`CRA_CA_CERT file not found: ${resolvedCert}`);
  }
  const certPem = fs.readFileSync(resolvedCert);
  const certHash = crypto.createHash('sha256').update(certPem).digest('hex').slice(0, 12);
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'user';
  const nssHome = path.join(os.tmpdir(), `crakit-e2e-${uid}`, `nss-${certHash}`);
  const nssDb = path.join(nssHome, '.pki', 'nssdb');
  const marker = path.join(nssDb, '.imported');

  if (!fs.existsSync(marker)) {
    fs.mkdirSync(nssDb, { recursive: true, mode: 0o700 });
    try {
      execFileSync('certutil', ['-d', `sql:${nssDb}`, '-N', '--empty-password'], { stdio: 'pipe' });
      execFileSync(
        'certutil',
        ['-d', `sql:${nssDb}`, '-A', '-t', 'C,,', '-n', 'crakit-ca', '-i', resolvedCert],
        { stdio: 'pipe' },
      );
      fs.writeFileSync(marker, `${certHash}\n`, { mode: 0o600 });
    } catch (err) {
      if (explicitCaCert) {
        throw new Error(
          `Failed to prepare NSS trust store for CRA_CA_CERT (is certutil / libnss3-tools installed?): ${err.message}`,
        );
      }
    }
  }
  if (fs.existsSync(marker)) {
    launchEnv = { ...process.env, HOME: nssHome };
  }
}

const use = {
  browserName: 'chromium',
  headless: true,
  ignoreHTTPSErrors: insecureTls,
  trace: 'retain-on-failure',
  screenshot: 'only-on-failure',
  viewport: { width: 1440, height: 900 },
  actionTimeout: 20_000,
  navigationTimeout: 45_000,
  launchOptions: {
    ...(chromiumBin ? { executablePath: chromiumBin } : {}),
    ...(launchArgs.length > 0 ? { args: launchArgs } : {}),
    ...(launchEnv ? { env: launchEnv } : {}),
  },
};

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 120_000,
  expect: {
    timeout: 20_000,
  },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  outputDir: 'test-results',
  use,
  projects: [
    {
      name: 'authelia-sso',
      testMatch: /01-authelia-sso\.spec\.mjs/,
    },
    {
      name: 'core',
      testMatch: /0[2-8]-.*\.spec\.mjs/,
      dependencies: ['authelia-sso'],
    },
    {
      name: 'profile-ota',
      testMatch: /profile-ota\.spec\.mjs/,
      dependencies: ['authelia-sso'],
    },
    {
      name: 'profile-gitea',
      testMatch: /profile-gitea\.spec\.mjs/,
      dependencies: ['authelia-sso'],
    },
    {
      name: 'profile-gitlab',
      testMatch: /profile-gitlab\.spec\.mjs/,
    },
    {
      name: 'profile-oscrat-worker',
      testMatch: /profile-oscrat-worker\.spec\.mjs/,
    },
    {
      name: 'profile-vpn',
      testMatch: /profile-vpn\.spec\.mjs/,
    },
    {
      name: 'profile-signing',
      testMatch: /profile-signing\.spec\.mjs/,
    },
    {
      name: 'profile-backup',
      testMatch: /profile-backup\.spec\.mjs/,
    },
  ],
});
