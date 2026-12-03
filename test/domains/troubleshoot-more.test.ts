import { describe, expect, test } from 'bun:test';
import { commands } from '../../src/domains/troubleshoot/index.ts';
import {
  appInstallFindings,
  checkAssignments,
  explainInstallError,
  type InstallState,
} from '../../src/domains/troubleshoot/appInstall.ts';
import { applicableConfigs, configFindings } from '../../src/domains/troubleshoot/enrollment.ts';
import type { ManagedDevice } from '../../src/domains/intune/common.ts';
import { commandById, graphError, type MockRoute, page, runCommand } from '../helpers/graphMock.ts';

const USER_ID = '11111111-1111-1111-1111-111111111111';
const UPN = 'jane@contoso.com';
const GROUP_ID = '22222222-2222-2222-2222-222222222222';
const PARENT_ID = '33333333-3333-3333-3333-333333333333';
const E3 = '05e9a617-0261-4cee-bb44-138d3ef5d965';
const TEAMS1 = '57ff2da0-773e-42df-b2af-ffb7a2317929';
const DAY = 86_400_000;
const isoIn = (days: number) => new Date(Date.now() + days * DAY).toISOString();
const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();

interface Report {
  verdict: string;
  findings: { severity: string; area: string; issue: string; next?: string; detail?: string }[];
  unavailable: { section: string; code: string; message: string }[];
}

async function report(id: string, argv: string[], routes: MockRoute[]): Promise<Report & Record<string, unknown>> {
  const { outcome } = await runCommand(commandById(commands, id), argv, routes);
  if (outcome.kind !== 'result') throw new Error(`expected a result, got ${JSON.stringify(outcome)}`);
  return outcome.result as Report & Record<string, unknown>;
}

const e3 = {
  skuId: E3,
  skuPartNumber: 'ENTERPRISEPACK',
  capabilityStatus: 'Enabled',
  consumedUnits: 10,
  prepaidUnits: { enabled: 10 },
  servicePlans: [{ servicePlanId: TEAMS1, servicePlanName: 'TEAMS1' }],
};

describe('troubleshoot license', () => {
  const user = {
    id: USER_ID,
    displayName: 'Jane Doe',
    userPrincipalName: UPN,
    mail: UPN,
    accountEnabled: true,
    userType: 'Member',
    usageLocation: null,
    assignedLicenses: [],
    licenseAssignmentStates: [
      { skuId: E3, state: 'Error', error: 'CountViolation', assignedByGroup: GROUP_ID, disabledPlans: [] },
    ],
  };
  const routes: MockRoute[] = [
    { path: `/users/${UPN}`, reply: { body: user } },
    { path: '/subscribedSkus', reply: page([e3]) },
    { path: `/users/${USER_ID}/licenseDetails`, reply: page([]) },
    { path: `/groups/${GROUP_ID}`, reply: { body: { id: GROUP_ID, displayName: 'All Staff' } } },
  ];

  test('explains a group licence that ran out of seats and the missing usage location', async () => {
    const result = await report('troubleshoot license', [UPN], routes);
    expect(result.findings).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        issue: 'ENTERPRISEPACK assigned through group All Staff failed: CountViolation',
        next: 'tenantctl entra licenses',
      }),
    );
    expect(result.findings.find((f) => f.issue.includes('CountViolation'))?.detail).toContain('0 free of 10');
    expect(result.findings).toContainEqual(
      expect.objectContaining({ severity: 'high', issue: 'Usage location is not set' }),
    );
    expect(result.verdict).toStartWith(`2 problems for ${UPN}`);
  });

  test('Intune-style pending plans are low; a plan in Error is a problem', async () => {
    const healthy = {
      ...user,
      usageLocation: 'US',
      licenseAssignmentStates: [
        { ...user.licenseAssignmentStates[0], state: 'Active', error: 'None', assignedByGroup: null },
      ],
    };
    const plans = (status: string) => [
      { skuId: E3, servicePlans: [{ servicePlanId: 'p', servicePlanName: 'INTUNE_A', provisioningStatus: status }] },
    ];
    const run = (status: string) =>
      report(
        'troubleshoot license',
        [UPN],
        [
          { path: `/users/${UPN}`, reply: { body: healthy } },
          { path: '/subscribedSkus', reply: page([e3]) },
          { path: `/users/${USER_ID}/licenseDetails`, reply: page(plans(status)) },
        ],
      );
    expect((await run('PendingInput')).verdict).toBe(`No problems found for ${UPN}.`);
    expect((await run('Error')).findings[0]).toMatchObject({
      severity: 'medium',
      issue: '1 service plan in ENTERPRISEPACK failed to provision',
    });
  });
});

describe('troubleshoot teams', () => {
  const user = {
    id: USER_ID,
    displayName: 'Jane Doe',
    userPrincipalName: UPN,
    mail: UPN,
    accountEnabled: true,
    usageLocation: 'US',
    assignedLicenses: [{ skuId: E3, disabledPlans: [TEAMS1] }],
  };
  const routes = (plans: { servicePlanName: string; provisioningStatus: string }[]): MockRoute[] => [
    { path: `/users/${UPN}`, reply: { body: user } },
    {
      path: `/users/${USER_ID}/licenseDetails`,
      reply: page([
        { skuId: E3, skuPartNumber: 'ENTERPRISEPACK', servicePlans: plans.map((p) => ({ servicePlanId: 'x', ...p })) },
      ]),
    },
    { path: '/auditLogs/signIns', reply: page([]) },
    {
      path: `/users/${USER_ID}/presence`,
      reply: { body: { availability: 'PresenceUnknown', activity: 'PresenceUnknown' } },
    },
    { path: `/users/${USER_ID}/joinedTeams`, reply: page([{ id: 't1' }]) },
    {
      path: '/admin/serviceAnnouncement/issues',
      reply: page([
        {
          id: 'TM1',
          title: 'Users cannot join meetings',
          service: 'Microsoft Teams',
          status: 'serviceDegradation',
          classification: 'incident',
          startDateTime: hoursAgo(2),
          lastModifiedDateTime: hoursAgo(1),
          isResolved: false,
          impactDescription: 'Meeting join fails.',
        },
      ]),
    },
    { path: '/communications/callRecords', reply: graphError(403, 'Forbidden', '') },
  ];

  test('a disabled Teams plan, an active Teams incident and unknown presence are reported', async () => {
    const result = await report(
      'troubleshoot teams',
      [UPN],
      routes([{ servicePlanName: 'TEAMS1', provisioningStatus: 'Disabled' }]),
    );
    expect(result.findings[0]).toMatchObject({ severity: 'high', area: 'licenses' });
    expect(result.findings).toContainEqual(
      expect.objectContaining({ severity: 'high', area: 'service health', next: 'tenantctl health issue TM1' }),
    );
    expect(result.findings).toContainEqual(expect.objectContaining({ area: 'presence', issue: 'Presence is unknown' }));
    expect(result.unavailable.map((u) => u.section)).toEqual(['calls']);
    expect(result.teamCount).toBe(1);
  });

  test('no Teams plan in any licence points at the licence report', async () => {
    const result = await report(
      'troubleshoot teams',
      [UPN],
      routes([{ servicePlanName: 'EXCHANGE_S_ENTERPRISE', provisioningStatus: 'Success' }]),
    );
    expect(result.findings).toContainEqual(
      expect.objectContaining({ issue: 'No licence includes Teams', next: `tenantctl troubleshoot license ${UPN}` }),
    );
  });
});

describe('troubleshoot app', () => {
  const SP_ID = '44444444-4444-4444-4444-444444444444';
  const APP_ID = '55555555-5555-5555-5555-555555555555';
  const sp = {
    id: SP_ID,
    appId: APP_ID,
    displayName: 'Payroll Sync',
    accountEnabled: true,
    appRoleAssignmentRequired: true,
    servicePrincipalType: 'Application',
  };
  const routes = (secrets: { displayName: string; endDateTime: string }[]): MockRoute[] => [
    { path: `/servicePrincipals/${SP_ID}`, reply: { body: sp } },
    {
      path: '/applications',
      reply: page([
        { id: 'r1', appId: APP_ID, displayName: 'Payroll Sync', passwordCredentials: secrets, keyCredentials: [] },
      ]),
    },
    { path: `/servicePrincipals/${SP_ID}/appRoleAssignedTo`, reply: page([]) },
    { path: '/oauth2PermissionGrants', reply: page([]) },
    { path: `/servicePrincipals/${SP_ID}/appRoleAssignments`, reply: page([]) },
    {
      path: '/auditLogs/signIns',
      reply: page(
        ['a', 'b', 'c'].map((u, i) => ({
          id: `s${i}`,
          createdDateTime: hoursAgo(i + 1),
          userPrincipalName: `${u}@contoso.com`,
          appDisplayName: 'Payroll Sync',
          status: { errorCode: 50105 },
        })),
      ),
    },
    {
      path: '/identity/conditionalAccess/policies',
      reply: page([
        {
          id: 'p1',
          displayName: 'Block Payroll off-site',
          state: 'enabled',
          conditions: { applications: { includeApplications: [APP_ID] } },
          grantControls: { operator: 'OR', builtInControls: ['block'] },
        },
      ]),
    },
  ];

  test('expired secrets, nobody assigned, widespread sign-in failures and a blocking CA policy', async () => {
    const result = await report('troubleshoot app', [SP_ID], routes([{ displayName: 'old', endDateTime: isoIn(-3) }]));
    const issues = result.findings.map((f) => `${f.severity}:${f.issue}`);
    expect(issues).toContain('high:Every secret of the app has expired');
    expect(issues).toContain('high:Assignment is required but no one is assigned');
    expect(issues.some((i) => i.startsWith('high:3 failed sign-ins by 3 users with 50105'))).toBe(true);
    expect(issues).toContain('medium:Conditional Access "Block Payroll off-site" blocks this app');
    expect(result.findings.find((f) => f.issue.includes('50105'))?.next).toBe(
      `tenantctl entra signins --app ${APP_ID} --error-code 50105 --days 7`,
    );
  });

  test('an expired secret next to a valid one is clutter, a soon-expiring last secret is a warning', async () => {
    const result = await report(
      'troubleshoot app',
      [SP_ID],
      routes([
        { displayName: 'old', endDateTime: isoIn(-3) },
        { displayName: 'current', endDateTime: isoIn(10) },
      ]),
    );
    const credentials = result.findings.filter((f) => f.area === 'credentials');
    expect(credentials.map((f) => f.severity).sort()).toEqual(['info', 'medium']);
    expect(credentials.find((f) => f.severity === 'medium')?.issue).toMatch(/secret expires in (9|10) day/);
  });
});

describe('troubleshoot group', () => {
  const group = {
    id: GROUP_ID,
    displayName: 'Sales Laptops',
    groupTypes: ['DynamicMembership'],
    securityEnabled: true,
    mailEnabled: false,
    membershipRule: 'device.devicePhysicalIds -any _ -eq "[OrderID]:Sales"',
    membershipRuleProcessingState: 'On',
    assignedLicenses: [{ skuId: E3, disabledPlans: [] }],
    resourceProvisioningOptions: [],
  };
  const batch: MockRoute = {
    method: 'POST',
    path: '/$batch',
    reply: (req) => {
      const body = req.body;
      const requests: { id: string; url: string }[] =
        body && typeof body === 'object' && 'requests' in body && Array.isArray(body.requests) ? body.requests : [];
      return {
        body: {
          responses: requests.map((r) => ({
            id: r.id,
            status: 200,
            body: {
              value: r.url.includes('app1')
                ? [
                    {
                      intent: 'required',
                      target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId: PARENT_ID },
                    },
                  ]
                : [{ target: { '@odata.type': '#microsoft.graph.exclusionGroupAssignmentTarget', groupId: GROUP_ID } }],
            },
          })),
        },
      };
    },
  };
  const routes: MockRoute[] = [
    { path: '/groups', reply: page([group]) },
    { path: `/groups/${GROUP_ID}/members`, reply: { body: { '@odata.count': 0, value: [] } } },
    { path: `/groups/${GROUP_ID}/owners`, reply: page([{ id: 'o1' }]) },
    {
      path: `/groups/${GROUP_ID}/transitiveMemberOf/microsoft.graph.group`,
      reply: page([{ id: PARENT_ID, displayName: 'All Laptops' }]),
    },
    {
      path: `/groups/${GROUP_ID}`,
      reply: {
        body: { membershipRuleProcessingStatus: { status: 'Failed', errorMessage: 'Unknown property OrderID' } },
      },
    },
    {
      path: '/identity/conditionalAccess/policies',
      reply: page([
        {
          id: 'p1',
          displayName: 'Require compliant laptop',
          state: 'enabled',
          conditions: { users: { includeGroups: [GROUP_ID] } },
          grantControls: { builtInControls: ['compliantDevice'] },
        },
      ]),
    },
    { path: '/deviceAppManagement/mobileApps', reply: page([{ id: 'app1', displayName: 'Zoom' }]) },
    { path: '/deviceManagement/deviceCompliancePolicies', reply: page([{ id: 'cmp1', displayName: 'Win baseline' }]) },
    { path: '/deviceManagement/deviceConfigurations', reply: page([]) },
    { path: '/deviceManagement/configurationPolicies', reply: page([]) },
    batch,
    {
      path: `/groups/${GROUP_ID}/membersWithLicenseErrors`,
      reply: page([
        {
          id: 'u1',
          userPrincipalName: 'a@contoso.com',
          licenseAssignmentStates: [{ skuId: E3, assignedByGroup: GROUP_ID, error: 'MutuallyExclusiveViolation' }],
        },
        {
          id: 'u2',
          userPrincipalName: 'b@contoso.com',
          licenseAssignmentStates: [{ skuId: E3, assignedByGroup: GROUP_ID, error: 'MutuallyExclusiveViolation' }],
        },
      ]),
    },
    { path: '/subscribedSkus', reply: page([e3]) },
    { path: `/groups/${GROUP_ID}/appRoleAssignments`, reply: page([]) },
  ];

  test('a failing dynamic rule, an empty group that policies target, licence errors and inherited targets', async () => {
    const result = await report('troubleshoot group', ['Sales Laptops'], routes);
    expect(result.findings[0]).toMatchObject({
      severity: 'high',
      issue: 'Dynamic membership rule failed to process (Failed)',
    });
    expect(result.findings).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        issue: '2 members did not get ENTERPRISEPACK: MutuallyExclusiveViolation',
      }),
    );
    const empty = result.findings.find((f) => f.issue.startsWith('Group has no members'));
    expect(empty?.severity).toBe('medium');
    expect(empty?.detail).toContain('Conditional Access "Require compliant laptop"');
    expect(result.intune).toEqual({
      included: [{ name: 'Zoom', kind: 'app', via: 'All Laptops', detail: 'required' }],
      excluded: [{ name: 'Win baseline', kind: 'compliance' }],
    });
    expect(result.nestedIn).toEqual(['All Laptops']);
  });
});

describe('troubleshoot enrollment', () => {
  const AP_ID = '66666666-6666-6666-6666-666666666666';
  const DEVICE_ID = '77777777-7777-7777-7777-777777777777';
  const autopilot = {
    id: AP_ID,
    serialNumber: 'SN123',
    enrollmentState: 'enrolled',
    deploymentProfileAssignmentStatus: 'assignedInSync',
    userPrincipalName: UPN,
    managedDeviceId: DEVICE_ID,
  };
  const routes: MockRoute[] = [
    { path: '/deviceManagement/windowsAutopilotDeviceIdentities', reply: page([autopilot]) },
    {
      path: `/deviceManagement/windowsAutopilotDeviceIdentities/${AP_ID}`,
      reply: { body: { ...autopilot, deploymentProfile: { displayName: 'Corp' } } },
    },
    {
      path: `/deviceManagement/managedDevices/${DEVICE_ID}`,
      reply: {
        body: {
          id: DEVICE_ID,
          deviceName: 'LAPTOP-9',
          serialNumber: 'SN123',
          enrolledDateTime: hoursAgo(6),
          lastSyncDateTime: hoursAgo(6),
        },
      },
    },
    { path: `/users/${UPN}`, reply: { body: { id: USER_ID, displayName: 'Jane', userPrincipalName: UPN, mail: UPN } } },
    { path: '/deviceManagement/managedDevices', reply: page([{ id: DEVICE_ID, userId: USER_ID }]) },
    {
      path: '/deviceManagement/autopilotEvents',
      reply: page([
        {
          id: 'e1',
          eventDateTime: hoursAgo(6),
          deviceSerialNumber: 'SN123',
          deploymentState: 'failure',
          deviceSetupStatus: 'failure',
          enrollmentFailureDetails: 'App install timed out',
        },
      ]),
    },
    { path: '/deviceManagement/deviceEnrollmentConfigurations', reply: page([]) },
    { path: `/users/${USER_ID}/transitiveMemberOf/microsoft.graph.group`, reply: page([]) },
    { path: '/deviceManagement/managedDeviceCleanupRules', reply: page([]) },
  ];

  test('a failed ESP device phase and a device that never checked in after enrolling', async () => {
    const result = await report('troubleshoot enrollment', ['SN123'], routes);
    expect(result.findings).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        issue: 'Latest Autopilot deployment of SN123 failed in deviceSetup',
        next: 'tenantctl intune autopilot events SN123',
      }),
    );
    expect(result.findings.find((f) => f.area === 'deployment')?.detail).toContain('App install timed out');
    expect(result.findings).toContainEqual(
      expect.objectContaining({ severity: 'high', next: 'tenantctl troubleshoot device LAPTOP-9' }),
    );
  });

  test('the lowest-priority restriction for the user’s groups wins and a full device limit blocks enrollment', () => {
    const limit = (id: string, priority: number, value: number, groupId?: string) => ({
      '@odata.type': '#microsoft.graph.deviceEnrollmentLimitConfiguration',
      id,
      displayName: id,
      priority,
      limit: value,
      assignments: groupId ? [{ target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId } }] : [],
    });
    const configs = [limit('default', 0, 15), limit('sales', 1, 2, GROUP_ID), limit('other', 2, 50, PARENT_ID)];
    const applied = applicableConfigs(configs, new Set([GROUP_ID]));
    expect(applied).toEqual([expect.objectContaining({ type: 'deviceLimit', name: 'sales' })]);
    expect(configFindings(applied, 2, UPN)[0]).toMatchObject({
      severity: 'high',
      issue: 'User has reached the device limit (2 of 2)',
      next: `tenantctl intune devices list --user ${UPN}`,
    });
    expect(applicableConfigs(configs, new Set())[0]?.name).toBe('default');
  });
});

describe('troubleshoot app-install', () => {
  const device = {
    id: 'd1',
    deviceName: 'LAPTOP-7',
    userId: USER_ID,
    operatingSystem: 'Windows',
    lastSyncDateTime: hoursAgo(1),
  } as ManagedDevice;
  const app = { kind: 'app' as const, id: 'a1', name: 'Zoom', platform: 'win32LobApp' };
  const target = (type: string, groupId: string, filter?: [string, string]) => ({
    '@odata.type': `#microsoft.graph.${type}`,
    groupId,
    ...(filter
      ? { deviceAndAppManagementAssignmentFilterId: filter[0], deviceAndAppManagementAssignmentFilterType: filter[1] }
      : {}),
  });

  test('an exclusion the device is in wins over its inclusion', () => {
    const checks = checkAssignments(
      [
        { intent: 'required', target: target('groupAssignmentTarget', GROUP_ID) },
        { intent: 'required', target: target('exclusionGroupAssignmentTarget', PARENT_ID) },
      ],
      device,
      new Set([GROUP_ID, PARENT_ID]),
      { [GROUP_ID]: 'All Laptops', [PARENT_ID]: 'Kiosks' },
      {},
      {},
    );
    const findings = appInstallFindings({ app, device, checks, states: [] });
    expect(findings[0]).toMatchObject({ severity: 'high', area: 'assignment' });
    expect(findings[0]?.issue).toContain('excluded group: Kiosks');
  });

  test('an include filter that does not match the device keeps the app off it', () => {
    const checks = checkAssignments(
      [{ intent: 'required', target: target('groupAssignmentTarget', GROUP_ID, ['f1', 'include']) }],
      device,
      new Set([GROUP_ID]),
      { [GROUP_ID]: 'All Laptops' },
      { f1: 'Corporate only' },
      { f1: false },
    );
    expect(checks[0]).toMatchObject({ inScope: true, filterMatches: false, applies: false });
    const findings = appInstallFindings({ app, device, checks, states: [] });
    expect(findings[0]).toMatchObject({
      severity: 'high',
      area: 'assignment filter',
      next: "tenantctl intune filters get 'Corporate only'",
    });
  });

  test('a current failure is explained; one followed by an install is history', () => {
    const checks = checkAssignments(
      [{ intent: 'required', target: target('groupAssignmentTarget', GROUP_ID) }],
      device,
      new Set([GROUP_ID]),
      {},
      {},
      {},
    );
    const failed: InstallState = {
      state: 'Failed',
      detail: 'Detection failed',
      errorCode: '0x87D1041C',
      user: null,
      appVersion: '1',
      lastModifiedDateTime: '2026-11-01T00:00:00',
    };
    const now = appInstallFindings({ app, device, checks, states: [failed] });
    expect(now[0]).toMatchObject({ severity: 'high', issue: 'Install failed on LAPTOP-7 with 0x87D1041C' });
    expect(now[0]?.detail).toContain('detection rule');
    const later = appInstallFindings({
      app,
      device,
      checks,
      states: [failed, { ...failed, state: 'Installed', errorCode: null, lastModifiedDateTime: '2026-11-02T00:00:00' }],
    });
    expect(later[0]).toMatchObject({ severity: 'low' });
    expect(explainInstallError('0x80070005')).toContain('Access denied');
    expect(explainInstallError('0x80070020')).toBe('Windows error 32.');
  });

  test('a macOS app is never installable on a Windows device', () => {
    const findings = appInstallFindings({
      app: { ...app, platform: 'macOSLobApp' },
      device,
      checks: [],
      states: [],
    });
    expect(findings[0]).toMatchObject({ severity: 'high', area: 'platform' });
  });
});
