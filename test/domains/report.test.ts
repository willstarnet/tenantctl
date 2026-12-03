import { describe, expect, test } from 'bun:test';
import type { SubscribedSku } from '../../src/domains/entra/users.ts';
import {
  expandGroups,
  GLOBAL_ADMIN,
  globalAdminCount,
  globalAdminRow,
  holdingRow,
  holdings,
} from '../../src/domains/report/admins.ts';
import { activityOf, mfaStrength, type ReportUser } from '../../src/domains/report/common.ts';
import { commands } from '../../src/domains/report/index.ts';
import { includes, licenseWaste } from '../../src/domains/report/licenses.ts';
import { enforcement, mfaPolicies, mfaRows } from '../../src/domains/report/mfa.ts';
import { groupsWithGuests, guestRows, settingsRows } from '../../src/domains/report/sharing.ts';
import { staleUserRows } from '../../src/domains/report/stale.ts';
import { commandById, graphError, type MockRoute, page, runCommand } from '../helpers/graphMock.ts';

const NOW = Date.parse('2026-12-01T00:00:00Z');
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();

function user(upn: string, extra: Partial<ReportUser> = {}): ReportUser {
  return {
    id: upn,
    displayName: upn.split('@')[0] as string,
    userPrincipalName: upn,
    mail: upn,
    accountEnabled: true,
    userType: 'Member',
    createdDateTime: ago(400),
    ...extra,
  };
}

const signedIn = (days: number) => ({ signInActivity: { lastSignInDateTime: ago(days) } });

function sku(part: string, plans: string[], units = 10, consumed = 10, id = part): SubscribedSku {
  return {
    skuId: id,
    skuPartNumber: part,
    appliesTo: 'User',
    capabilityStatus: 'Enabled',
    consumedUnits: consumed,
    prepaidUnits: { enabled: units },
    servicePlans: plans.map((p) => ({ servicePlanId: p, servicePlanName: p })),
  };
}

describe('sign-in activity and MFA strength', () => {
  test('the newest of interactive and token-refresh sign-ins counts; new accounts are not stale', () => {
    const recentRefresh = user('a@contoso.com', {
      signInActivity: { lastSignInDateTime: ago(200), lastNonInteractiveSignInDateTime: ago(3) },
    });
    expect(activityOf(recentRefresh, 90, NOW)).toMatchObject({ state: 'active', days: 3 });
    expect(activityOf(user('b@contoso.com', signedIn(120)), 90, NOW)).toMatchObject({ state: 'stale', days: 120 });
    expect(activityOf(user('c@contoso.com', { createdDateTime: ago(10) }), 90, NOW)).toEqual({ state: 'new' });
    expect(activityOf(user('d@contoso.com'), 90, NOW)).toEqual({ state: 'never', createdDaysAgo: 400 });
  });

  test('email and TAP are not MFA; phone alone is weak; unknown new methods count as strong', () => {
    expect(mfaStrength(['email', 'temporaryAccessPass'])).toBe('none');
    expect(mfaStrength(['mobilePhone', 'email'])).toBe('phone-only');
    expect(mfaStrength(['mobilePhone', 'microsoftAuthenticatorPush'])).toBe('strong');
    expect(mfaStrength(['someFutureMethod'])).toBe('strong');
    expect(mfaStrength(undefined)).toBe('none');
  });
});

describe('report stale', () => {
  const names = { E3: 'SPE_E3' };

  test('licensed stale users come first with their licences; disabled and new accounts are skipped', () => {
    const rows = staleUserRows(
      {
        users: [
          user('unlicensed@contoso.com', signedIn(300)),
          user('licensed@contoso.com', { ...signedIn(100), assignedLicenses: [{ skuId: 'E3', disabledPlans: [] }] }),
          user('active@contoso.com', signedIn(5)),
          user('disabled@contoso.com', { ...signedIn(300), accountEnabled: false }),
          user('new@contoso.com', { createdDateTime: ago(5) }),
          user('guest@fabrikam.com', { userType: 'Guest', createdDateTime: ago(200) }),
        ],
      },
      90,
      names,
      NOW,
    );
    expect(rows.map((r) => r.user)).toEqual(['licensed@contoso.com', 'unlicensed@contoso.com', 'guest@fabrikam.com']);
    expect(rows[0]).toMatchObject({
      severity: 'medium',
      licenses: 'SPE_E3',
      daysInactive: 100,
      next: 'tenantctl entra users disable licensed@contoso.com',
    });
    expect(rows[1]?.severity).toBe('low');
    // A guest who never signed in never used the account: delete rather than disable.
    expect(rows[2]).toMatchObject({ kind: 'guest', next: 'tenantctl entra users delete guest@fabrikam.com' });
  });

  test('without sign-in activity only guests who never accepted their invitation are listed', () => {
    const rows = staleUserRows(
      {
        users: [
          user('member@contoso.com'),
          user('pending@fabrikam.com', { userType: 'Guest', externalUserState: 'PendingAcceptance' }),
          user('accepted@fabrikam.com', { userType: 'Guest', externalUserState: 'Accepted' }),
        ],
        activityError: { code: 'FORBIDDEN', message: 'no P1' },
      },
      90,
      names,
      NOW,
    );
    expect(rows.map((r) => r.user)).toEqual(['pending@fabrikam.com']);
  });

  test('a tenant without AuditLog access still gets a device report and says what it skipped', async () => {
    const routes: MockRoute[] = [
      {
        path: '/users',
        reply: (r) =>
          r.query.$select?.includes('signInActivity')
            ? graphError(403, 'Authentication_RequestFromNonPremiumTenantOrB2CTenant', 'Requires premium')
            : page([user('jane@contoso.com')]),
      },
      { path: '/subscribedSkus', reply: page([]) },
      {
        path: '/deviceManagement/managedDevices',
        reply: page([{ id: 'd1', deviceName: 'OLD-PC', lastSyncDateTime: '2026-01-01T00:00:00Z' }]),
      },
      { path: '/devices', reply: page([]) },
    ];
    const { outcome } = await runCommand(commandById(commands, 'report stale'), [], routes);
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const result = outcome.result as { items: { kind: string; next: string }[]; unavailable: { section: string }[] };
    expect(result.items).toHaveLength(1);
    expect(result.items[0]).toMatchObject({ kind: 'intune-device', next: 'tenantctl intune devices delete d1' });
    expect(result.unavailable.map((u) => u.section)).toEqual(['signInActivity']);
  });
});

describe('report license-waste', () => {
  const e3 = sku('SPE_E3', ['exo', 'spo'], 10, 8, 'e3');
  const e5 = sku('SPE_E5', ['exo', 'spo', 'defender'], 5, 5, 'e5');

  test('E3 next to E5 is the redundant one; a SKU whose plans another holds is caught without the table', () => {
    expect(includes(e5, e3)).toBe(true);
    expect(includes(e3, e5)).toBe(false);
    const addon = sku('CUSTOM_ADDON', ['defender'], 1, 1, 'addon');
    expect(includes(e5, addon)).toBe(true);
  });

  test('identical services under two SKUs: the sandbox copy is flagged, never both', () => {
    const prod = sku('CONTACT_CENTER', ['cc'], 5, 5, 'b');
    const sandbox = sku('CONTACT_CENTER_PARTNER_SANDBOX', ['cc'], 5, 5, 'a');
    expect(includes(prod, sandbox)).toBe(true);
    expect(includes(sandbox, prod)).toBe(false);
  });

  test('flags disabled holders, overlaps and inactive holders once per SKU, with the right remove command', () => {
    const { rows, perSku } = licenseWaste(
      [e3, e5],
      {
        users: [
          user('left@contoso.com', {
            ...signedIn(200),
            accountEnabled: false,
            assignedLicenses: [{ skuId: 'e3', disabledPlans: [] }],
            licenseAssignmentStates: [
              { skuId: 'e3', assignedByGroup: 'group-1', state: 'Active', error: 'None', disabledPlans: [] },
            ],
          }),
          user('both@contoso.com', {
            ...signedIn(1),
            assignedLicenses: [
              { skuId: 'e3', disabledPlans: [] },
              { skuId: 'e5', disabledPlans: [] },
            ],
          }),
        ],
      },
      90,
      NOW,
    );
    const byUser = (upn: string) => rows.filter((r) => r.user === upn);
    // Disabled and inactive: reported once, as the stronger reason.
    expect(byUser('left@contoso.com')).toEqual([
      expect.objectContaining({
        kind: 'disabled',
        viaGroup: true,
        next: 'tenantctl entra groups remove-member group-1 left@contoso.com',
      }),
    ]);
    expect(byUser('both@contoso.com')).toEqual([
      expect.objectContaining({
        kind: 'overlap',
        sku: 'SPE_E3',
        next: 'tenantctl entra users license remove both@contoso.com --sku SPE_E3',
      }),
    ]);
    expect(perSku.find((s) => s.sku === 'SPE_E3')).toMatchObject({
      unassigned: 2,
      onDisabledUsers: 1,
      redundant: 1,
      wasted: 4,
    });
  });

  test('idle units are flagged only when they matter; free SKUs never count', () => {
    const idle = sku('POWER_BI_PRO', ['pbi'], 20, 10, 'pbi');
    const nearlyFull = sku('VISIOCLIENT', ['visio'], 50, 49, 'visio');
    const free = sku('FLOW_FREE', ['flow'], 10_000, 3, 'flow');
    const { rows, perSku } = licenseWaste([idle, nearlyFull, free], { users: [] }, 90, NOW);
    expect(rows).toEqual([
      expect.objectContaining({ kind: 'unassigned', sku: 'POWER_BI_PRO', severity: 'medium', user: null }),
    ]);
    expect(perSku.map((s) => s.sku)).not.toContain('FLOW_FREE');
  });
});

describe('report mfa-gaps', () => {
  test('admins without MFA come first; guests and disabled users are skipped', () => {
    const rows = mfaRows(
      [
        { id: '1', userPrincipalName: 'user@contoso.com', methodsRegistered: [] },
        { id: '2', userPrincipalName: 'admin@contoso.com', isAdmin: true, methodsRegistered: ['email'] },
        { id: '3', userPrincipalName: 'sms@contoso.com', methodsRegistered: ['mobilePhone'] },
        { id: '4', userPrincipalName: 'ok@contoso.com', methodsRegistered: ['fido2'] },
        { id: '5', userPrincipalName: 'guest@fabrikam.com', userType: 'guest', methodsRegistered: [] },
        { id: '6', userPrincipalName: 'gone@contoso.com', methodsRegistered: [] },
      ],
      new Set(['6']),
    );
    expect(rows.map((r) => [r.user, r.severity, r.kind])).toEqual([
      ['admin@contoso.com', 'high', 'no-mfa'],
      ['user@contoso.com', 'medium', 'no-mfa'],
      ['sms@contoso.com', 'low', 'phone-only'],
    ]);
    expect(rows[0]?.next).toBe('tenantctl entra users tap admin@contoso.com');
  });

  test('says what enforces MFA, and that nothing does when only report-only policies ask for it', () => {
    const policies = mfaPolicies([
      {
        id: 'p1',
        displayName: 'MFA all',
        state: 'enabledForReportingButNotEnforced',
        conditions: { users: { includeUsers: ['All'] }, applications: { includeApplications: ['All'] } },
        grantControls: { builtInControls: ['mfa'] },
      },
      { id: 'p2', displayName: 'Block legacy', state: 'enabled', grantControls: { builtInControls: ['block'] } },
    ]);
    expect(policies).toEqual([{ name: 'MFA all', state: 'report-only', allUsers: true, allApps: true }]);
    expect(enforcement(false, policies).requiredBy).toBe('none');
    expect(enforcement(true, policies).requiredBy).toBe('security defaults');
    expect(enforcement(null, policies).requiredBy).toBe('unknown');
  });

  test('a tenant where nothing requires MFA gets one high finding at the top', async () => {
    const routes: MockRoute[] = [
      {
        path: '/reports/authenticationMethods/userRegistrationDetails',
        reply: page([{ id: '1', userPrincipalName: 'jane@contoso.com', methodsRegistered: ['mobilePhone'] }]),
      },
      { path: '/users', reply: page([]) },
      { path: '/policies/identitySecurityDefaultsEnforcementPolicy', reply: { body: { isEnabled: false } } },
      { path: '/identity/conditionalAccess/policies', reply: page([]) },
    ];
    const { outcome } = await runCommand(commandById(commands, 'report mfa-gaps'), [], routes);
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const result = outcome.result as { items: { severity: string; kind: string }[]; summary: { phoneOnly: number } };
    expect(result.items.map((r) => [r.severity, r.kind])).toEqual([
      ['high', 'tenant'],
      ['low', 'phone-only'],
    ]);
    expect(result.summary.phoneOnly).toBe(1);
  });
});

describe('report admins', () => {
  const defs = { privileged: { [GLOBAL_ADMIN]: 'Global Administrator', sec: 'Security Administrator' } };
  const person = (id: string, extra = {}) => ({ '@odata.type': '#microsoft.graph.user', id, ...extra });

  test('tells permanent, time-bound, PIM-activated and eligible apart; GDAP groups are partner access', () => {
    const active = [
      { principalId: 'u1', roleDefinitionId: GLOBAL_ADMIN, principal: person('u1') },
      { principalId: 'u2', roleDefinitionId: 'sec', principal: person('u2') },
      { principalId: 'u3', roleDefinitionId: 'sec', principal: person('u3') },
      { principalId: 'u4', roleDefinitionId: 'not-privileged', principal: person('u4') },
      {
        principalId: 'g1',
        roleDefinitionId: 'sec',
        principalOrganizationId: 'partner-tenant',
        principal: { '@odata.type': '#microsoft.graph.group', id: 'g1' },
      },
    ];
    const schedules = [
      { principalId: 'u1', roleDefinitionId: GLOBAL_ADMIN, assignmentType: 'Assigned' },
      { principalId: 'u2', roleDefinitionId: 'sec', assignmentType: 'Activated' },
      { principalId: 'u3', roleDefinitionId: 'sec', assignmentType: 'Assigned', endDateTime: '2027-01-01T00:00:00Z' },
    ];
    const eligible = [{ principalId: 'u5', roleDefinitionId: GLOBAL_ADMIN, principal: person('u5') }];
    const list = holdings(defs, active, schedules, eligible, 'home-tenant');
    expect(list.map((h) => [h.principal.id, h.assignment, h.partner ?? false])).toEqual([
      ['u1', 'permanent', false],
      ['u2', 'activated', false],
      ['u3', 'time-bound', false],
      ['g1', 'permanent', true],
      ['u5', 'eligible', false],
    ]);
    // Eligible holders can become Global Admin at any time, so they count.
    expect(globalAdminCount(list)).toBe(2);
    // Partner groups are not expanded: their members live in the partner tenant.
    expect(expandGroups(list, new Map()).find((h) => h.principal.id === 'g1')?.partner).toBe(true);
  });

  test('roles held through a group are reported per member', () => {
    const group = holdings(
      defs,
      [
        {
          principalId: 'g',
          roleDefinitionId: 'sec',
          principal: { '@odata.type': '#microsoft.graph.group', id: 'g', displayName: 'SG-Admins' },
        },
      ],
      null,
      null,
    );
    const expanded = expandGroups(group, new Map([['g', [person('m1'), person('m2')]]]));
    expect(expanded.map((h) => [h.principal.id, h.via, h.assignment])).toEqual([
      ['m1', 'SG-Admins', 'active'],
      ['m2', 'SG-Admins', 'active'],
    ]);
  });

  test('guests and admins without MFA rank high; apps with roles are flagged; PIM nudges permanent admins', () => {
    const base = { role: 'Security Administrator', roleId: 'sec', assignment: 'permanent' as const };
    const guest = holdingRow(
      { ...base, type: 'user', principal: person('g', { userPrincipalName: 'x@fabrikam.com', userType: 'Guest' }) },
      'strong',
      true,
    );
    expect(guest).toMatchObject({
      severity: 'high',
      issue: 'Guest account; Permanent assignment: make it eligible in PIM',
    });
    const noMfa = holdingRow(
      { ...base, type: 'user', principal: person('a', { userPrincipalName: 'admin@contoso.com' }) },
      'none',
      false,
    );
    expect(noMfa).toMatchObject({
      severity: 'high',
      issue: 'No MFA method registered',
      next: 'tenantctl entra users tap admin@contoso.com',
    });
    const app = holdingRow(
      {
        ...base,
        type: 'servicePrincipal',
        principal: { '@odata.type': '#microsoft.graph.servicePrincipal', id: 'sp', appId: 'app-1' },
      },
      null,
      true,
    );
    expect(app).toMatchObject({ severity: 'medium', next: 'tenantctl entra apps get app-1' });
  });

  test('Global Administrator count outside 2-5 is flagged', () => {
    expect(globalAdminRow(1)?.issue).toContain('Only 1 Global Administrator');
    expect(globalAdminRow(3)).toBeNull();
    expect(globalAdminRow(7)?.issue).toContain('7 Global Administrators');
  });
});

describe('report external-sharing', () => {
  test('Anyone links allowed is flagged with the command that turns them off', () => {
    const rows = settingsRows({
      sharingCapability: 'externalUserAndGuestSharing',
      sharingMeans: null,
      anonymousLinksAllowed: true,
      sharingDomainRestrictionMode: 'none',
      sharingAllowedDomains: [],
      sharingBlockedDomains: [],
      isResharingByExternalUsersEnabled: false,
      guestMustUseInvitedAccount: true,
    });
    expect(rows).toEqual([
      expect.objectContaining({
        severity: 'medium',
        next: 'tenantctl sharepoint settings set --sharing externalUserSharingOnly',
      }),
    ]);
  });

  test('only Microsoft 365 group sites count as shared, busiest first', () => {
    const m365 = (id: string, team = false) => ({
      id,
      displayName: id,
      groupTypes: ['Unified'],
      resourceProvisioningOptions: team ? ['Team'] : [],
    });
    const groups = groupsWithGuests([
      { guest: 'a@x.com', groups: [m365('Sales', true), { id: 'sec', displayName: 'Security group', groupTypes: [] }] },
      { guest: 'b@y.com', groups: [m365('Sales', true), m365('Board')] },
    ]);
    expect(groups.map((g) => [g.name, g.team, g.guests])).toEqual([
      ['Sales', true, ['a@x.com', 'b@y.com']],
      ['Board', false, ['b@y.com']],
    ]);
  });

  test('every guest is listed with last sign-in; unused ones carry the cleanup command', () => {
    const guest = (upn: string, extra: Partial<ReportUser>) => user(upn, { userType: 'Guest', ...extra });
    const rows = guestRows(
      { users: [guest('recent@x.com', signedIn(2)), guest('never@x.com', {}), guest('old@x.com', signedIn(120))] },
      90,
      NOW,
    );
    expect(rows.map((r) => [r.subject, r.severity, r.next])).toEqual([
      ['recent@x.com', 'info', 'tenantctl entra users get recent@x.com'],
      ['never@x.com', 'low', 'tenantctl entra users delete never@x.com'],
      ['old@x.com', 'low', 'tenantctl entra users disable old@x.com'],
    ]);
  });
});
