import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  CRAKIT_DIR,
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  isServiceRunning,
  NODE_TOOL_IMAGE,
  pollUntil,
  readEnvFile,
  runExec,
  sha256Hex,
} from './helpers.mjs';

function compareFileSha(origPath, restoredPath) {
  expect(fs.existsSync(restoredPath), `Restored file missing: ${restoredPath}`).toBe(true);
  const origBuf = fs.readFileSync(origPath);
  const restBuf = fs.readFileSync(restoredPath);
  expect(restBuf.length, `Restored file is empty: ${restoredPath}`).toBeGreaterThan(0);
  expect(sha256Hex(restBuf), `SHA-256 mismatch for ${origPath} vs ${restoredPath}`).toBe(sha256Hex(origBuf));
}

test.describe('Encrypted backup and Restic restore drill profile', () => {
  test('verifies host/backup.sh off-box guard, encrypted backup, service restart, and full restore drill', async () => {
    test.setTimeout(300_000);
    test.skip(!hasProfile('backup'), 'backup profile not in CRA_PROFILES');
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (backup drill requires host-local Compose stack)');

    // 1. Wait for live Postgres services to be ready.
    for (const [svc, db] of [['dtrack-db', 'dtrack'], ['oscrat-db', 'oscrat']]) {
      await pollUntil(
        async () => {
          const res = dockerCompose(['exec', '-T', svc, 'pg_isready', '-U', db, '-d', db], { allowFailure: true });
          return res.status === 0;
        },
        { timeoutMs: 60_000, intervalMs: 2_000, label: `${svc} pg_isready` },
      );
    }

    // 2. Seed canary data in oscrat-db and data/box-sbom.
    dockerCompose([
      'exec', '-T', 'oscrat-db', 'psql', '-U', 'oscrat', '-d', 'oscrat', '-v', 'ON_ERROR_STOP=1', '-c',
      "CREATE TABLE IF NOT EXISTS backup_drill_canary (id int PRIMARY KEY, marker text NOT NULL); INSERT INTO backup_drill_canary VALUES (1, 'crakit-backup-e2e') ON CONFLICT (id) DO NOTHING;",
    ]);
    const boxSbomDir = path.join(CRAKIT_DIR, 'data', 'box-sbom');
    fs.mkdirSync(boxSbomDir, { recursive: true });
    fs.writeFileSync(
      path.join(boxSbomDir, 'canary.cdx.json'),
      '{"bomFormat":"CycloneDX","specVersion":"1.5","version":1}\n',
    );

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'crakit-backup-e2e-'));
    const resticRepo = path.join(tmpRoot, 'restic-repo');
    const restoreDir = path.join(tmpRoot, 'restic-restore');
    fs.mkdirSync(resticRepo, { recursive: true });
    fs.mkdirSync(restoreDir, { recursive: true });

    const envFilePath = path.join(CRAKIT_DIR, '.env');
    const origEnvContent = fs.readFileSync(envFilePath, 'utf8');
    const resticPassword = crypto.randomBytes(24).toString('hex');

    try {
      // restic runs as UID 0 with cap_drop: [ALL] and cap_add: [DAC_READ_SEARCH] (no DAC_OVERRIDE).
      runExec('docker', [
        'run', '--rm',
        '-v', `${tmpRoot}:/work`,
        NODE_TOOL_IMAGE,
        'sh', '-eu', '-c', 'chown 0:0 /work/restic-repo /work/restic-restore && chmod 0700 /work/restic-repo /work/restic-restore',
      ]);

      // Configure RESTIC_REPOSITORY in .env (host/backup.sh reads .env).
      const updatedEnv = /^RESTIC_REPOSITORY=/m.test(origEnvContent)
        ? origEnvContent.replace(/^RESTIC_REPOSITORY=.*/m, `RESTIC_REPOSITORY=${resticRepo}`)
        : `${origEnvContent.trimEnd()}\nRESTIC_REPOSITORY=${resticRepo}\n`;
      fs.writeFileSync(envFilePath, updatedEnv, { mode: 0o600 });

      const backupEnv = { ...process.env, RESTIC_PASSWORD: resticPassword };

      // 3. Verify off-box safety guard refuses same-disk local repository without --allow-local-dev.
      const guardRes = runExec('./host/backup.sh', [], {
        cwd: CRAKIT_DIR,
        env: backupEnv,
        allowFailure: true,
      });
      expect(guardRes.status, 'host/backup.sh should reject same-disk local repo without --allow-local-dev').not.toBe(0);

      // 4. Initialize temp Restic repository and run host/backup.sh --allow-local-dev.
      dockerCompose(
        [
          'run', '--rm',
          '-e', 'RESTIC_PASSWORD',
          '-e', 'RESTIC_REPOSITORY=/backup-repo',
          '-v', `${resticRepo}:/backup-repo`,
          'restic', 'init',
        ],
        { profiles: ['backup'], env: backupEnv },
      );

      runExec('./host/backup.sh', ['--allow-local-dev'], {
        cwd: CRAKIT_DIR,
        env: backupEnv,
        timeoutMs: 180_000,
      });

      // 5. Verify quiesced stateful services restarted and temp pg_dumps were deleted.
      expect(isServiceRunning('step-ca', ['local-ca'])).toBe(true);
      expect(isServiceRunning('seaweedfs', ['local-ca'])).toBe(true);
      const pgDumpsDir = path.join(CRAKIT_DIR, 'data', 'pg_dumps');
      if (fs.existsSync(pgDumpsDir)) {
        const leftover = fs.readdirSync(pgDumpsDir).filter((f) => f.endsWith('.dump'));
        expect(leftover, `Unencrypted temp pg_dumps were not removed: ${leftover.join(', ')}`).toHaveLength(0);
      }

      // 6. Perform Restic restore drill into temp directory and verify contents + SHA-256.
      const envMap = readEnvFile(envFilePath);
      const resticImage = envMap.RESTIC_IMAGE;
      expect(resticImage, 'RESTIC_IMAGE missing in .env').toBeTruthy();

      runExec(
        'docker',
        [
          'run', '--rm',
          '--network', 'none',
          '--read-only',
          '--tmpfs', '/tmp',
          '--cap-drop', 'ALL',
          '--cap-add', 'CHOWN',
          '--cap-add', 'DAC_OVERRIDE',
          '--cap-add', 'FOWNER',
          '-e', 'RESTIC_PASSWORD',
          '-e', 'RESTIC_REPOSITORY=/backup-repo',
          '-e', 'RESTIC_CACHE_DIR=/tmp/restic-cache',
          '-v', `${resticRepo}:/backup-repo:ro`,
          '-v', `${restoreDir}:/restore`,
          '--entrypoint', 'restic',
          resticImage,
          '--no-lock', 'restore', 'latest', '--target', '/restore',
        ],
        { env: backupEnv, timeoutMs: 120_000 },
      );

      // Make restored tree readable by the current test runner user.
      runExec('docker', [
        'run', '--rm',
        '-v', `${restoreDir}:/restore`,
        NODE_TOOL_IMAGE,
        'chmod', '-R', 'a+rX', '/restore',
      ]);

      compareFileSha(path.join(CRAKIT_DIR, '.env'), path.join(restoreDir, 'src/host-env'));
      compareFileSha(
        path.join(CRAKIT_DIR, 'secrets/triage-webhook.secret'),
        path.join(restoreDir, 'src/host-secrets/triage-webhook.secret'),
      );
      compareFileSha(
        path.join(CRAKIT_DIR, 'secrets/tls/ca.crt'),
        path.join(restoreDir, 'src/host-secrets/tls/ca.crt'),
      );
      compareFileSha(
        path.join(CRAKIT_DIR, 'config/traefik/traefik.yml'),
        path.join(restoreDir, 'src/host-config/traefik/traefik.yml'),
      );
      compareFileSha(
        path.join(CRAKIT_DIR, 'data/box-sbom/canary.cdx.json'),
        path.join(restoreDir, 'src/box-sbom/canary.cdx.json'),
      );

      const restoredDumpsDir = path.join(restoreDir, 'src/pg_dumps');
      const dumpFiles = fs.readdirSync(restoredDumpsDir);
      const dtrackDump = dumpFiles.find((f) => f.startsWith('dtrack-db-') && f.endsWith('.dump'));
      const oscratDump = dumpFiles.find((f) => f.startsWith('oscrat-db-') && f.endsWith('.dump'));
      expect(dtrackDump, `Missing dtrack-db dump in ${dumpFiles}`).toBeTruthy();
      expect(oscratDump, `Missing oscrat-db dump in ${dumpFiles}`).toBeTruthy();
      expect(fs.statSync(path.join(restoredDumpsDir, dtrackDump)).size).toBeGreaterThan(0);
      expect(fs.statSync(path.join(restoredDumpsDir, oscratDump)).size).toBeGreaterThan(0);

      // Verify oscrat-db custom dump is readable by pg_restore and contains backup_drill_canary.
      const oscratDumpBytes = fs.readFileSync(path.join(restoredDumpsDir, oscratDump));
      const pgList = runExec(
        'docker',
        ['compose', 'exec', '-T', 'oscrat-db', 'pg_restore', '--list'],
        { cwd: CRAKIT_DIR, input: oscratDumpBytes },
      ).stdout;
      expect(pgList).toContain('backup_drill_canary');
    } finally {
      fs.writeFileSync(envFilePath, origEnvContent, { mode: 0o600 });
      // Clean up root-owned temp repo/restore dirs via helper container.
      runExec(
        'docker',
        ['run', '--rm', '-v', `${tmpRoot}:/work`, NODE_TOOL_IMAGE, 'sh', '-c', 'rm -rf /work/restic-repo /work/restic-restore'],
        { allowFailure: true },
      );
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
