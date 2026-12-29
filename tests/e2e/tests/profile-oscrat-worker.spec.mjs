import { expect, test } from '@playwright/test';
import {
  buildMultipartBody,
  createCookieJarClient,
  dockerCompose,
  HAS_CRAKIT_DIR,
  hasProfile,
  OSCRAT_EMAIL,
  OSCRAT_PASS_FILE,
  OSCRAT_TEAM_SLUG,
  pollUntil,
  readSecretFile,
  serviceUrl,
} from './helpers.mjs';

test.describe('OSCRAT jobrunner worker profile (syft, grype, oscap-report)', () => {
  test('verifies scanner binaries inside oscrat-jobrunner container', async () => {
    test.skip(!hasProfile('oscrat-worker'), 'oscrat-worker profile not in CRA_PROFILES');
    test.skip(!HAS_CRAKIT_DIR, 'CRAKIT_DIR not set (skipping container binary check)');

    dockerCompose(
      ['exec', '-T', 'oscrat-jobrunner', 'sh', '-eu', '-c', 'syft version && grype version && oscap-report --version'],
      { profiles: ['oscrat-worker'] },
    );
  });

  test('runs end-to-end syft, grype, and oscap-report jobs through oscrat-jobrunner', async () => {
    test.setTimeout(360_000);
    test.skip(!hasProfile('oscrat-worker'), 'oscrat-worker profile not in CRA_PROFILES');

    const password = readSecretFile(OSCRAT_PASS_FILE, 'OSCRAT_PASS_FILE');
    const client = createCookieJarClient(serviceUrl('oscrat', ''));

    // 1. Idempotently bootstrap user, session, team, product, and version.
    const joinResp = await client.request('POST', '/api/auth/join', {
      json: {
        firstName: 'CRA',
        lastName: 'Admin',
        email: OSCRAT_EMAIL,
        password,
      },
    });
    expect(
      joinResp.status === 201 || (joinResp.status === 400 && joinResp.body.toLowerCase().includes('already exists')),
      `OSCRAT join failed: HTTP ${joinResp.status}: ${joinResp.body}`,
    ).toBe(true);

    const csrfResp = await client.request('GET', '/api/auth/csrf', { headers: { Accept: 'application/json' } });
    const csrfToken = csrfResp.json()?.csrfToken || '';
    expect(csrfToken).toBeTruthy();

    const loginResp = await client.request('POST', '/api/auth/callback/credentials', {
      form: {
        csrfToken,
        email: OSCRAT_EMAIL,
        password,
        json: 'true',
      },
      headers: { Accept: 'application/json' },
    });
    expect(loginResp.status === 200 && !loginResp.body.includes('error='), `Login failed: ${loginResp.body}`).toBe(true);

    const teamsResp = await client.request('GET', '/api/teams', { headers: { Accept: 'application/json' } });
    const existingTeams = teamsResp.status === 200 ? teamsResp.json()?.data || [] : [];
    if (!existingTeams.some((t) => t.slug === OSCRAT_TEAM_SLUG)) {
      const createTeamResp = await client.request('POST', '/api/teams', {
        json: {
          name: OSCRAT_TEAM_SLUG,
          type: 'LIMITED_LIABILITY_COMPANY',
          size: 'SMALL_ENTERPRISE',
          orgRole: 'MANUFACTURER',
          postalAddress: '1 CRA Lab Way, Brussels',
          contactEmail: OSCRAT_EMAIL,
        },
      });
      expect([200, 201]).toContain(createTeamResp.status);
    }

    const createProdResp = await client.request('POST', `/api/teams/${OSCRAT_TEAM_SLUG}/products`, {
      json: {
        name: 'Demo Gateway',
        acronym: 'DEMOGW',
        description: 'Worker E2E product',
        type: 'CONNECTED_DEVICE',
        productCategory: 'DEFAULT',
      },
    });
    expect([200, 201]).toContain(createProdResp.status);
    const productId = createProdResp.json()?.data?.id;
    expect(productId).toBeTruthy();

    const createVerResp = await client.request(
      'POST',
      `/api/teams/${OSCRAT_TEAM_SLUG}/products/${productId}/versions`,
      {
        json: {
          version: '1.0.0',
          description: 'Worker E2E version',
          status: 'ACTIVE',
        },
      },
    );
    expect(createVerResp.status).toBe(201);
    const versionId = createVerResp.json()?.data?.id;
    expect(versionId).toBeTruthy();

    const vbase = `/api/teams/${OSCRAT_TEAM_SLUG}/products/${productId}/versions/${versionId}`;

    async function waitReport(listPath, reportId, label) {
      return pollUntil(
        async () => {
          const resp = await client.request('GET', listPath, { headers: { Accept: 'application/json' } });
          if (resp.status !== 200) {
            throw new Error(`Poll ${label} failed: HTTP ${resp.status}: ${resp.body}`);
          }
          const items = resp.json()?.data || [];
          const item = items.find((r) => r.id === reportId);
          if (!item) {
            return null;
          }
          const st = item.status || item?.job?.status;
          if (st === 'COMPLETED') {
            return item;
          }
          if (st === 'FAILED' || st === 'CANCELLED') {
            throw new Error(`${label} report ${reportId} ended with ${st}: ${JSON.stringify(item)}`);
          }
          return null;
        },
        { timeoutMs: 180_000, intervalMs: 3_000, label },
      );
    }

    // 2. FILE_IMPORT_SBOM (exercises syft convert).
    const cdxXml = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata>
    <component type="firmware">
      <name>demo-gw</name>
      <version>1.0.0</version>
    </component>
  </metadata>
  <components>
    <component type="library">
      <name>openssl</name>
      <version>3.0.13</version>
      <purl>pkg:deb/debian/openssl@3.0.13-1</purl>
    </component>
  </components>
</bom>
`;
    const sbomMp = buildMultipartBody({}, [
      { field: 'file', filename: 'demo-gw.cyclonedx.xml', contentType: 'application/xml', data: cdxXml },
    ]);
    const sbomResp = await client.request('POST', `${vbase}/sbom-reports/import`, {
      headers: { Accept: 'application/json', 'Content-Type': sbomMp.contentType },
      body: sbomMp.body,
    });
    expect(sbomResp.status, `SBOM import failed: ${sbomResp.body}`).toBe(201);
    const sbomReportId = sbomResp.json()?.data?.id;
    const sbomDone = await waitReport(`${vbase}/sbom-reports`, sbomReportId, 'syft FILE_IMPORT_SBOM');
    expect(sbomDone?.sbomData?.overview?.totalComponents || 0).toBeGreaterThanOrEqual(1);

    // 3. SBOM_REPORT_SCAN_VULNERABILITIES (exercises grype sbom:).
    const scanResp = await client.request('POST', `${vbase}/vulnerability-scan-reports/scan-sbom`, {
      json: { sbomReportId },
    });
    expect(scanResp.status, `Grype scan enqueue failed: ${scanResp.body}`).toBe(201);
    const vulnReportId = scanResp.json()?.data?.id;
    await waitReport(`${vbase}/vulnerability-scan-reports`, vulnReportId, 'grype SBOM_REPORT_SCAN_VULNERABILITIES');

    // 4. PROCESS_CONFIGURATION_SCAN (exercises oscap-report JSON + HTML).
    const xccdfXml = `<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_crakit_benchmark_e2e" resolved="1" xml:lang="en-US">
  <status date="2026-01-01">accepted</status>
  <title>crakit E2E Configuration Benchmark</title>
  <description>E2E smoke benchmark.</description>
  <version>1.0</version>
  <model system="urn:xccdf:scoring:default"/>
  <Profile id="xccdf_crakit_profile_e2e">
    <title>E2E Profile</title>
    <description>Single rule smoke profile.</description>
    <select idref="xccdf_crakit_rule_ssh" selected="true"/>
  </Profile>
  <Rule id="xccdf_crakit_rule_ssh" selected="true" role="full" severity="medium">
    <title>Verify SSH Hardening</title>
    <description>E2E smoke check rule.</description>
  </Rule>
  <TestResult id="xccdf_crakit_testresult_e2e" start-time="2026-01-01T00:00:00Z" end-time="2026-01-01T00:00:01Z" version="1.0" test-system="cpe:/a:redhat:openscap:1.3.5">
    <benchmark href="#xccdf_crakit_benchmark_e2e" id="xccdf_crakit_benchmark_e2e"/>
    <title>E2E Configuration Scan</title>
    <identity authenticated="false" privileged="false">e2e</identity>
    <target>demo-gw</target>
    <target-facts>
      <fact name="urn:xccdf:fact:scanner:name" type="string">OpenSCAP</fact>
      <fact name="urn:xccdf:fact:scanner:version" type="string">1.3.5</fact>
    </target-facts>
    <rule-result idref="xccdf_crakit_rule_ssh" role="full" time="2026-01-01T00:00:00Z" severity="medium" weight="1.0">
      <result>pass</result>
    </rule-result>
    <score system="urn:xccdf:scoring:default" maximum="100.0">100.0</score>
  </TestResult>
</Benchmark>
`;
    const cfgMp = buildMultipartBody({}, [
      { field: 'file', filename: 'demo-gw-xccdf.xml', contentType: 'application/xml', data: xccdfXml },
    ]);
    const cfgResp = await client.request('POST', `${vbase}/configuration-scan-reports/import`, {
      headers: { Accept: 'application/json', 'Content-Type': cfgMp.contentType },
      body: cfgMp.body,
    });
    expect(cfgResp.status, `Config scan enqueue failed: ${cfgResp.body}`).toBe(201);
    const cfgReportId = cfgResp.json()?.data?.id;
    const cfgDone = await waitReport(
      `${vbase}/configuration-scan-reports`,
      cfgReportId,
      'oscap-report PROCESS_CONFIGURATION_SCAN',
    );
    expect(cfgDone?.scanData?.totalRules || 0).toBeGreaterThanOrEqual(1);
  });
});
