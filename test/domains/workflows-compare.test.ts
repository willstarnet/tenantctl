import { describe, expect, test } from 'bun:test';
import type { CaPolicy } from '../../src/domains/entra/directory.ts';
import { commands as entraCommands } from '../../src/domains/entra/index.ts';
import { commands } from '../../src/domains/workflows/index.ts';
import { type WhatIfResult, whatIfBody, whatIfOutcome } from '../../src/domains/workflows/whatif.ts';
import { commandById, type MockRequest, type MockRoute, page, runCommand } from '../helpers/graphMock.ts';

const JANE = {
  id: '11111111-1111-1111-1111-111111111111',
  displayName: 'Jane Doe',
  userPrincipalName: 'jane@contoso.com',
  mail: 'jane@contoso.com',
  accountEnabled: true,
  userType: 'Member',
  usageLocation: 'US',
};
const BOB = {
  id: '22222222-2222-2222-2222-222222222222',
  displayName: 'Bob Ray',
  userPrincipalName: 'bob@contoso.com',
  mail: 'bob@contoso.com',
  accountEnabled: true,
  userType: 'Member',
  usageLocation: null,
};

const E3 = { skuId: 'sku-e3', skuPartNumber: 'SPE_E3', consumedUnits: 5, prepaidUnits: { enabled: 10 } };
const VISIO = { skuId: 'sku-visio', skuPartNumber: 'VISIOCLIENT', consumedUnits: 1, prepaidUnits: { enabled: 5 } };
const SKUS = [
  { ...E3, servicePlans: [{ servicePlanId: 'plan-teams', servicePlanName: 'TEAMS1' }] },
  { ...VISIO, servicePlans: [] },
];

const group = (id: string, displayName: string, extra: Record<string, unknown> = {}) => ({
  '@odata.type': '#microsoft.graph.group',
  id,
  displayName,
  groupTypes: [],
  securityEnabled: true,
  mailEnabled: false,
  ...extra,
});
const FINANCE = group('g-finance', 'Finance');
const ALL_STAFF = group('g-all', 'All Staff', { groupTypes: ['DynamicMembership'] });
const CA_EXCLUDE = group('g-ca-exclude', 'CA Excluded');
const LICENSED = group('g-licensed', 'E3 Users', { assignedLicenses: [{ skuId: 'sku-e3', disabledPlans: [] }] });
const NESTED = group('g-nested', 'Finance Nested');
const MAIL_SEC = group('g-mailsec', 'Finance Mail', { mailEnabled: true });

function batchRequests(body: unknown): { id: string; method: string; url: string }[] {
  if (body && typeof body === 'object' && 'requests' in body && Array.isArray(body.requests)) return body.requests;
  return [];
}

function batchRoute(
  answer: (request: { method: string; url: string }) => { status?: number; body?: unknown },
): MockRoute {
  return {
    method: 'POST',
    path: '/$batch',
    reply: (req) => ({
      body: {
        responses: batchRequests(req.body).map((r) => {
          const { status, body } = answer(r);
          return { id: r.id, status: status ?? 200, body };
        }),
      },
    }),
  };
}

function userRoutes(user: typeof JANE | typeof BOB, extra: Record<string, unknown> = {}): MockRoute[] {
  return [
    { path: `/users/${user.userPrincipalName}`, reply: { body: { ...user, ...extra } } },
    { path: `/users/${user.id}`, reply: { body: { ...user, ...extra } } },
  ];
}

describe('compare users', () => {
  const caPolicy: CaPolicy = {
    id: 'ca-block-legacy',
    displayName: 'Block outside HQ',
    state: 'enabled',
    conditions: { users: { includeUsers: ['All'], excludeGroups: [CA_EXCLUDE.id] } },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  };
  const routes: MockRoute[] = [
    ...userRoutes(JANE, {
      assignedLicenses: [
        { skuId: 'sku-e3', disabledPlans: [] },
        { skuId: 'sku-visio', disabledPlans: [] },
      ],
      licenseAssignmentStates: [
        { skuId: 'sku-e3', assignedByGroup: null, disabledPlans: [], state: 'Active', error: 'None' },
        { skuId: 'sku-visio', assignedByGroup: null, disabledPlans: [], state: 'Active', error: 'None' },
      ],
    }),
    ...userRoutes(BOB, {
      assignedLicenses: [{ skuId: 'sku-e3', disabledPlans: ['plan-teams'] }],
      licenseAssignmentStates: [
        { skuId: 'sku-e3', assignedByGroup: null, disabledPlans: ['plan-teams'], state: 'Active', error: 'None' },
      ],
    }),
    { path: `/users/${JANE.id}/transitiveMemberOf`, reply: page([FINANCE, ALL_STAFF, CA_EXCLUDE]) },
    { path: `/users/${BOB.id}/transitiveMemberOf`, reply: page([]) },
    { path: '/roleManagement/directory/roleAssignments', reply: page([]) },
    { path: '/roleManagement/directory/roleEligibilityScheduleInstances', reply: page([]) },
    { path: /\/authentication\/methods$/, reply: page([]) },
    { path: '/deviceManagement/managedDevices', reply: page([]) },
    { path: '/subscribedSkus', reply: page(SKUS) },
    { path: '/identity/conditionalAccess/policies', reply: page([caPolicy]) },
    { path: '/deviceAppManagement/mobileApps', reply: page([{ id: 'app-erp', displayName: 'ERP Client' }]) },
    { path: '/deviceManagement/deviceCompliancePolicies', reply: page([]) },
    { path: '/deviceManagement/deviceConfigurations', reply: page([]) },
    { path: '/deviceManagement/configurationPolicies', reply: page([]) },
    batchRoute(() => ({
      body: {
        value: [
          {
            intent: 'required',
            target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId: FINANCE.id },
          },
        ],
      },
    })),
  ];

  test('lists what each side lacks and explains why it works for A but not B', async () => {
    const { outcome } = await runCommand(
      commandById(commands, 'compare users'),
      [JANE.userPrincipalName, BOB.userPrincipalName],
      routes,
    );
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const r = outcome.result as {
      onlyA: Record<string, Record<string, unknown>[]>;
      onlyB: Record<string, unknown[]>;
      same: Record<string, number>;
      findings: { severity: string; area: string; issue: string; next?: string }[];
    };
    expect(r.onlyA.groups?.map((g) => [g.displayName, g.dynamic])).toEqual([
      ['Finance', false],
      ['All Staff', true],
      ['CA Excluded', false],
    ]);
    expect(r.onlyA.licenses?.map((l) => l.sku)).toEqual(['VISIOCLIENT']);
    expect(r.onlyA.servicePlans).toEqual([{ sku: 'SPE_E3', skuId: 'sku-e3', plans: ['TEAMS1'] }]);
    expect(r.onlyA.intune?.map((i) => i.name)).toEqual(['ERP Client']);
    expect(r.onlyB.conditionalAccess).toMatchObject([
      { name: 'Block outside HQ', other: 'excluded via group "CA Excluded"' },
    ]);
    expect(r.same).toMatchObject({ licenses: 1, groups: 0 });

    const find = (text: string) => r.findings.find((f) => f.issue.includes(text));
    expect(find('Block outside HQ')).toMatchObject({ severity: 'high', area: 'conditional-access' });
    expect(find('lacks license VISIOCLIENT')).toMatchObject({
      severity: 'high',
      next: 'tenantctl entra users clone-access --from jane@contoso.com --to bob@contoso.com --dry-run',
    });
    expect(find('no usage location')).toMatchObject({
      next: 'tenantctl entra users update bob@contoso.com --usage-location US',
    });
    expect(find('TEAMS1')).toMatchObject({ severity: 'medium', area: 'licenses' });
    expect(find('ERP Client')).toMatchObject({
      severity: 'medium',
      next: 'tenantctl entra groups add-member Finance bob@contoso.com --dry-run',
    });
    // The dynamic group is explained, never offered for copying.
    expect(find('2 group(s)')?.issue).toBe('bob@contoso.com is not in 2 group(s) jane@contoso.com is in');
    expect(find('dynamic group')).toMatchObject({ severity: 'low' });
    expect(r.findings[0]?.severity).toBe('high');
  });

  test('a section Graph refuses is reported, the rest still compares', async () => {
    const refused = routes.map((r) =>
      r.path === '/identity/conditionalAccess/policies'
        ? { ...r, reply: { status: 403, body: { error: { code: 'Authorization_RequestDenied', message: 'no' } } } }
        : r,
    );
    const { outcome } = await runCommand(
      commandById(commands, 'compare users'),
      [JANE.userPrincipalName, BOB.userPrincipalName],
      refused,
    );
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const r = outcome.result as { unavailable: { section: string }[]; onlyA: Record<string, unknown> };
    expect(r.unavailable.map((u) => u.section)).toEqual(['conditionalAccess']);
    expect(r.onlyA.licenses).toHaveLength(1);
    expect(r.onlyA.conditionalAccess).toBeUndefined();
  });
});

describe('whatif signin', () => {
  test('request body carries only the supplied conditions', () => {
    expect(
      whatIfBody({
        userId: 'u1',
        appId: 'app1',
        platform: 'iOS',
        country: 'US',
        deviceCompliant: true,
        client: 'browser',
      }),
    ).toEqual({
      signInIdentity: { '@odata.type': '#microsoft.graph.userSignIn', userId: 'u1' },
      signInContext: { '@odata.type': '#microsoft.graph.applicationContext', includeApplications: ['app1'] },
      signInConditions: {
        devicePlatform: 'iOS',
        clientAppType: 'browser',
        country: 'US',
        deviceInfo: { isCompliant: true },
      },
      appliedPoliciesOnly: false,
    });
  });

  const policy = (id: string, builtInControls: string[], extra: Partial<WhatIfResult> = {}): WhatIfResult => ({
    id,
    displayName: id,
    state: 'enabled',
    policyApplies: true,
    analysisReasons: 'notSet',
    grantControls: { operator: 'OR', builtInControls },
    ...extra,
  });

  test.each([
    ['blocked', [policy('block', ['block']), policy('mfa', ['mfa'])], false],
    ['needsMfa', [policy('mfa', ['mfa']), policy('mfa-or-device', ['mfa', 'compliantDevice'])], false],
    ['needsCompliantDevice', [policy('device', ['compliantDevice'])], false],
    ['allowed', [policy('device', ['compliantDevice']), policy('mfa-or-device', ['mfa', 'compliantDevice'])], true],
    [
      'needsMfa',
      [
        policy('both', ['mfa', 'compliantDevice'], {
          grantControls: { operator: 'AND', builtInControls: ['mfa', 'compliantDevice'] },
        }),
      ],
      true,
    ],
    ['needsControls', [policy('mfa', ['mfa']), policy('device', ['compliantDevice'])], false],
    ['allowed', [policy('report-only', ['block'], { state: 'enabledForReportingButNotEnforced' })], false],
    ['allowed', [policy('not-applied', ['block'], { policyApplies: false, analysisReasons: 'users' })], false],
  ] as const)('outcome %s', (expected, results, deviceCompliant) => {
    expect(whatIfOutcome([...results], { deviceCompliant }).outcome).toBe(expected);
  });

  test('an authentication strength counts as MFA and report-only policies are listed apart', () => {
    const result = whatIfOutcome(
      [
        policy('strength', [], {
          grantControls: {
            operator: 'OR',
            builtInControls: [],
            authenticationStrength: { displayName: 'Phishing-resistant MFA' },
          },
        }),
        policy('audit', ['block'], { state: 'enabledForReportingButNotEnforced' }),
      ],
      { deviceCompliant: false },
    );
    expect(result).toMatchObject({
      outcome: 'needsMfa',
      requires: ['MFA'],
      reportOnly: [{ id: 'audit', grant: 'block' }],
    });
  });

  test('evaluates the resource behind a client name and groups policies that did not apply', async () => {
    const routes: MockRoute[] = [
      ...userRoutes(JANE),
      {
        method: 'POST',
        path: '/identity/conditionalAccess/evaluate',
        reply: page([
          policy('Require MFA', ['mfa']),
          policy('Block Android', ['block'], { policyApplies: false, analysisReasons: 'devicePlatform' }),
          policy('Office only', ['mfa'], { policyApplies: false, analysisReasons: 'notEnoughInformation' }),
        ]),
      },
    ];
    const { outcome, calls } = await runCommand(
      commandById(commands, 'whatif signin'),
      [JANE.userPrincipalName, '--app', 'Outlook', '--platform', 'iOS', '--country', 'us'],
      routes,
    );
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const call = calls.find((c) => c.path === '/identity/conditionalAccess/evaluate') as MockRequest;
    expect(call.version).toBe('beta');
    expect(call.body).toMatchObject({
      signInContext: { includeApplications: ['00000002-0000-0ff1-ce00-000000000000'] },
      signInConditions: { devicePlatform: 'iOS', country: 'US' },
    });
    expect(outcome.result).toMatchObject({
      outcome: 'needsMfa',
      enforced: [{ name: 'Require MFA', result: 'needs MFA' }],
      undetermined: [{ name: 'Office only' }],
      notApplied: { devicePlatform: ['Block Android'] },
    });
  });
});

const cloneRoutes = (bobExtra: Record<string, unknown> = { usageLocation: 'US' }): MockRoute[] => [
  ...userRoutes(JANE, {
    assignedLicenses: [
      { skuId: 'sku-e3', disabledPlans: [] },
      { skuId: 'sku-visio', disabledPlans: ['plan-x'] },
    ],
    licenseAssignmentStates: [
      { skuId: 'sku-e3', assignedByGroup: LICENSED.id, disabledPlans: [], state: 'Active', error: 'None' },
      { skuId: 'sku-visio', assignedByGroup: null, disabledPlans: ['plan-x'], state: 'Active', error: 'None' },
    ],
  }),
  ...userRoutes(BOB, { assignedLicenses: [], licenseAssignmentStates: [], ...bobExtra }),
  // Direct memberships only: Finance Nested comes with Finance and is never added on its own.
  { path: `/users/${JANE.id}/memberOf`, reply: page([FINANCE, ALL_STAFF, LICENSED, MAIL_SEC, CA_EXCLUDE]) },
  { path: `/users/${BOB.id}/transitiveMemberOf`, reply: page([CA_EXCLUDE]) },
  { path: '/subscribedSkus', reply: page(SKUS) },
];

describe('entra users clone-access', () => {
  const clone = commandById(entraCommands, 'entra users clone-access');
  const argv = ['--from', JANE.userPrincipalName, '--to', BOB.userPrincipalName];

  test('preview adds only what the target lacks and skips dynamic and Exchange-managed groups', async () => {
    const { outcome } = await runCommand(clone, argv, cloneRoutes(), { dryRun: true });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const preview = (outcome.result as { preview: Record<string, unknown> }).preview;
    expect(preview).toMatchObject({
      action: 'Add 2 group membership(s) and 1 license(s)',
      add: {
        groups: [
          { id: FINANCE.id, displayName: 'Finance' },
          { id: LICENSED.id, displayName: 'E3 Users' },
        ],
        // E3 comes with the "E3 Users" group; only the direct Visio assignment is copied, with its disabled plan.
        licenses: [{ sku: 'VISIOCLIENT', skuId: 'sku-visio', disabledPlans: ['plan-x'] }],
      },
      alreadyHas: { groups: 1, licenses: 0 },
      skipped: {
        groups: [
          { id: ALL_STAFF.id, reason: expect.stringContaining('dynamic') },
          { id: MAIL_SEC.id, reason: expect.stringContaining('Exchange') },
        ],
      },
    });
    expect(JSON.stringify(preview)).not.toContain(NESTED.id);
  });

  test('run posts exactly the planned memberships and license', async () => {
    const routes = [
      ...cloneRoutes(),
      batchRoute(() => ({ status: 204 })),
      { method: 'POST', path: `/users/${BOB.id}/assignLicense`, reply: { body: {} } },
    ];
    const { outcome, calls } = await runCommand(clone, argv, routes, { allowWrites: true });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const batch = batchRequests(calls.find((c) => c.path === '/$batch')?.body);
    expect(batch.map((r) => r.url)).toEqual([
      `/groups/${FINANCE.id}/members/$ref`,
      `/groups/${LICENSED.id}/members/$ref`,
    ]);
    expect(calls.filter((c) => c.path.endsWith('/assignLicense')).map((c) => c.body)).toEqual([
      { addLicenses: [{ skuId: 'sku-visio', disabledPlans: ['plan-x'] }], removeLicenses: [] },
    ]);
    expect(outcome.result).toMatchObject({ summary: { groupsAdded: 2, licensesAssigned: 1, failed: 0 } });
  });

  test('a target without usage location gets no direct license and a warning', async () => {
    const { outcome } = await runCommand(clone, [...argv, '--licenses'], cloneRoutes({ usageLocation: null }), {
      dryRun: true,
    });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const preview = (outcome.result as { preview: Record<string, unknown> }).preview;
    expect(preview).toMatchObject({
      add: { licenses: [] },
      skipped: {
        licenses: expect.arrayContaining([
          { sku: 'VISIOCLIENT', skuId: 'sku-visio', reason: 'bob@contoso.com has no usage location' },
        ]),
      },
      warnings: [expect.stringContaining('--usage-location')],
    });
    expect((preview.add as Record<string, unknown>).groups).toBeUndefined();
  });
});

describe('onboard user', () => {
  const onboard = commandById(commands, 'onboard user');
  const NEW_UPN = 'sam@contoso.com';
  const argv = [
    '--like',
    JANE.userPrincipalName,
    '--name',
    'Sam Lee',
    '--upn',
    NEW_UPN,
    '--manager',
    JANE.userPrincipalName,
  ];

  test('preview shows the account, manager and everything copied from --like', async () => {
    const { outcome } = await runCommand(onboard, argv, cloneRoutes(), { dryRun: true });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    expect((outcome.result as { preview: unknown }).preview).toMatchObject({
      action: 'Create sam@contoso.com like jane@contoso.com, add 3 group membership(s) and 1 license(s)',
      create: { displayName: 'Sam Lee', userPrincipalName: NEW_UPN, usageLocation: 'US', usageLocationFrom: 'like' },
      manager: { userPrincipalName: JANE.userPrincipalName },
      add: {
        groups: [{ displayName: 'Finance' }, { displayName: 'E3 Users' }, { displayName: 'CA Excluded' }],
        licenses: [{ sku: 'VISIOCLIENT' }],
      },
    });
  });

  test('refuses a UPN that already exists and points at clone-access', async () => {
    const routes = [...cloneRoutes(), { path: `/users/${NEW_UPN}`, reply: { body: { id: 'existing' } } }];
    await expect(runCommand(onboard, argv, routes, { dryRun: true })).rejects.toMatchObject({
      code: 'USAGE',
      message: `${NEW_UPN} already exists`,
      hint: expect.stringContaining('tenantctl entra users clone-access --from jane@contoso.com --to sam@contoso.com'),
    });
  });

  test('run creates the user, then adds groups and license to the new id', async () => {
    const created = { id: 'new-id', displayName: 'Sam Lee', userPrincipalName: NEW_UPN, mail: null };
    const routes = [
      ...cloneRoutes(),
      { method: 'POST', path: '/users', reply: { status: 201, body: created } },
      { method: 'PUT', path: '/users/new-id/manager/$ref', reply: { status: 204 } },
      batchRoute(() => ({ status: 204 })),
      { method: 'POST', path: '/users/new-id/assignLicense', reply: { body: {} } },
    ];
    const { outcome, calls } = await runCommand(onboard, argv, routes, { allowWrites: true });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    expect(calls.find((c) => c.method === 'POST' && c.path === '/users')?.body).toMatchObject({
      userPrincipalName: NEW_UPN,
      usageLocation: 'US',
      passwordProfile: { forceChangePasswordNextSignIn: true },
    });
    expect(outcome.result).toMatchObject({
      user: { id: 'new-id' },
      temporaryPassword: expect.any(String),
      manager: { userPrincipalName: JANE.userPrincipalName },
      summary: { groupsAdded: 3, licensesAssigned: 1, failed: 0 },
    });
  });

  test('the password is returned even when copying access fails after the user was created', async () => {
    const created = { id: 'new-id', displayName: 'Sam Lee', userPrincipalName: NEW_UPN, mail: null };
    const routes = [
      ...cloneRoutes(),
      { method: 'POST', path: '/users', reply: { status: 201, body: created } },
      { method: 'PUT', path: '/users/new-id/manager/$ref', reply: { status: 204 } },
      { method: 'POST', path: '/$batch', reply: { status: 500, body: { error: { code: 'x', message: 'Boom' } } } },
      { method: 'POST', path: '/users/new-id/assignLicense', reply: { body: {} } },
    ];
    const { outcome } = await runCommand(onboard, argv, routes, { allowWrites: true });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    expect(outcome.result).toMatchObject({
      user: { id: 'new-id' },
      temporaryPassword: expect.any(String),
      error: expect.stringContaining('Copying groups and licenses failed'),
    });
  });
});
