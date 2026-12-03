import { describe, expect, test } from 'bun:test';
import { CliError } from '../../src/core/errors.ts';
import type { Outcome } from '../../src/core/execute.ts';
import type { ExoStep } from '../../src/core/exo.ts';
import { commands } from '../../src/domains/workflows/index.ts';
import type { RawSignIn } from '../../src/domains/troubleshoot/signins.ts';
import {
  commandById,
  fakeExo,
  graphError,
  type MockReply,
  type MockRequest,
  type MockRoute,
  page,
  runCommand,
} from '../helpers/graphMock.ts';

const USER_ID = '11111111-1111-1111-1111-111111111111';
const MANAGER_ID = '22222222-2222-2222-2222-222222222222';
const APP_SP = '33333333-3333-3333-3333-333333333333';
const GRAPH_SP = '44444444-4444-4444-4444-444444444444';
const DEVICE_ID = '55555555-5555-5555-5555-555555555555';
const E3 = '05e9a617-0261-4cee-bb44-138d3ef5d965';
const UPN = 'jane@contoso.com';
const MANAGER = 'bob@contoso.com';
const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
const cmd = (id: string) => commandById(commands, id);

interface Finding {
  severity: string;
  area: string;
  issue: string;
  detail?: string;
  next?: string;
}

async function result<T>(promise: Promise<{ outcome: Outcome }>): Promise<T> {
  const { outcome } = await promise;
  if (outcome.kind !== 'result') throw new Error(`expected a result, got ${outcome.kind}`);
  return outcome.result as T;
}

function signin(hours: number, code: number, extra: Partial<RawSignIn> = {}): RawSignIn {
  return {
    id: `s-${hours}-${code}-${extra.ipAddress ?? ''}`,
    createdDateTime: hoursAgo(hours),
    userPrincipalName: UPN,
    appDisplayName: 'Microsoft Outlook',
    clientAppUsed: 'Mobile Apps and Desktop clients',
    ipAddress: '198.51.100.1',
    location: { city: 'Denver', countryOrRegion: 'US' },
    status: { errorCode: code },
    ...extra,
  };
}

/** A week of ordinary sign-ins from the office, all older than the 48-hour "recent" window. */
const usualSignins = Array.from({ length: 6 }, (_, i) => signin(72 + i * 24, 0));

/** The Graph and Defender sources `investigate user` reads, with the parts a test varies. */
function investigateRoutes(parts: {
  risky?: MockReply;
  detections?: unknown[];
  signins: RawSignIn[];
  targetAudits?: unknown[];
  grants?: unknown[];
  rules?: unknown[];
  hunting?: unknown[];
}): MockRoute[] {
  return [
    { path: `/users/${UPN}`, reply: { body: { id: USER_ID, displayName: 'Jane Doe', userPrincipalName: UPN } } },
    {
      path: `/identityProtection/riskyUsers/${USER_ID}`,
      reply: parts.risky ?? graphError(404, 'Request_ResourceNotFound', 'not risky'),
    },
    { path: '/identityProtection/riskDetections', reply: page(parts.detections ?? []) },
    { path: '/auditLogs/signIns', reply: page(parts.signins) },
    {
      path: '/auditLogs/directoryAudits',
      reply: (request) => page(request.query.$filter?.startsWith('targetResources') ? (parts.targetAudits ?? []) : []),
    },
    { path: '/oauth2PermissionGrants', reply: page(parts.grants ?? []) },
    {
      method: 'POST',
      path: '/directoryObjects/getByIds',
      reply: page([
        { id: APP_SP, appId: 'app-1', displayName: 'Mail Helper', publisherName: 'Unknown', verifiedPublisher: {} },
        { id: GRAPH_SP, appId: 'graph', displayName: 'Microsoft Graph' },
      ]),
    },
    { path: '/domains', reply: page([{ id: 'contoso.com', isVerified: true }]) },
    { path: `/users/${USER_ID}/mailFolders/inbox/messageRules`, reply: page(parts.rules ?? []) },
    { method: 'POST', path: '/security/runHuntingQuery', reply: { body: { results: parts.hunting ?? [] } } },
    { path: /^\/security\/alerts_v2\//, reply: { body: { status: 'new', incidentId: '7' } } },
  ];
}

const forwardingExo = (address: string | null) =>
  fakeExo((step) =>
    step.cmdlet === 'Get-Mailbox'
      ? [{ ForwardingSmtpAddress: address ? `smtp:${address}` : null, DeliverToMailboxAndForward: false }]
      : [],
  );

describe('investigate user', () => {
  test('a taken-over account: guessed password, new country, hidden rules, forwarding, new MFA, consent, alert', async () => {
    const guesses = Array.from({ length: 6 }, (_, i) =>
      signin(3 + i * 0.05, 50126, { ipAddress: `203.0.113.${i}`, location: { countryOrRegion: 'NG' } }),
    );
    const takeover = signin(2.9, 0, {
      ipAddress: '203.0.113.50',
      location: { city: 'Lagos', countryOrRegion: 'NG' },
      appDisplayName: 'Office 365 Exchange Online',
    });
    const report = await result<{ verdict: string; findings: Finding[] }>(
      runCommand(
        cmd('investigate user'),
        [UPN],
        investigateRoutes({
          risky: { body: { riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none' } },
          detections: [
            {
              id: 'd1',
              riskEventType: 'unfamiliarFeatures',
              riskLevel: 'high',
              riskState: 'atRisk',
              ipAddress: '203.0.113.50',
            },
          ],
          signins: [...usualSignins, ...guesses, takeover],
          targetAudits: [
            {
              id: 'a1',
              activityDateTime: hoursAgo(2),
              activityDisplayName: 'User registered security info',
              category: 'UserManagement',
              result: 'success',
              initiatedBy: { user: { userPrincipalName: UPN, ipAddress: '203.0.113.50' } },
              targetResources: [{ id: USER_ID, type: 'User' }],
            },
          ],
          grants: [{ id: 'g1', clientId: APP_SP, resourceId: GRAPH_SP, scope: 'Mail.Read offline_access' }],
          rules: [
            {
              id: 'r1',
              displayName: '..',
              isEnabled: true,
              actions: { delete: true, markAsRead: true },
            },
          ],
          hunting: [
            { AlertId: 'da1', Title: 'Suspicious inbox manipulation rule', Severity: 'High', Timestamp: hoursAgo(1) },
          ],
        }),
        { exo: forwardingExo('drop@evil.example') },
      ),
    );
    const contain = `tenantctl contain user ${UPN}`;
    const high = report.findings.filter((f) => f.severity === 'high');
    expect(high.map((f) => f.area).sort()).toEqual(['alerts', 'apps', 'mailbox', 'mailbox', 'risk', 'risk', 'sign-in']);
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        area: 'sign-in',
        issue: '6 wrong passwords, then a successful sign-in from 203.0.113.50 (Lagos, NG)',
        next: contain,
      }),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({ severity: 'medium', issue: 'Signed in from NG, not seen earlier in the window' }),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        severity: 'high',
        area: 'mailbox',
        issue: 'Inbox rule ".." hides mail from the user',
        next: contain,
      }),
    );
    expect(report.findings).toContainEqual(
      expect.objectContaining({
        issue: 'Mailbox forwards all mail to drop@evil.example (outside the organization)',
        next: contain,
      }),
    );
    expect(report.findings).toContainEqual(expect.objectContaining({ severity: 'medium', area: 'mfa' }));
    expect(report.findings).toContainEqual(
      expect.objectContaining({ severity: 'high', issue: 'Gave unverified app "Mail Helper" Mail.Read' }),
    );
    expect(report.verdict).toStartWith(
      `${report.findings.filter((f) => f.severity !== 'low' && f.severity !== 'info').length} problems for ${UPN}`,
    );
  });

  test('a normal account has no problems', async () => {
    const report = await result<{ verdict: string; findings: Finding[]; unavailable: unknown[] }>(
      runCommand(
        cmd('investigate user'),
        [UPN],
        investigateRoutes({
          signins: [...usualSignins, signin(1, 50126), signin(0.9, 0)],
          grants: [{ id: 'g1', clientId: APP_SP, resourceId: GRAPH_SP, scope: 'User.Read openid' }],
          rules: [{ id: 'r1', displayName: 'Newsletters', isEnabled: true, actions: { moveToFolder: 'Newsletters' } }],
        }),
        { exo: forwardingExo(null) },
      ),
    );
    expect(report.findings.filter((f) => f.severity === 'high' || f.severity === 'medium')).toEqual([]);
    expect(report.unavailable).toEqual([]);
    expect(report.verdict).toBe(`No problems found for ${UPN}.`);
  });
});

/** A Graph mock that records writes and fails the ones `fail` picks. */
function writable(routes: MockRoute[], fail: (request: MockRequest) => boolean = () => false): MockRoute[] {
  const answer = (request: MockRequest): MockReply =>
    fail(request) ? graphError(403, 'Authorization_RequestDenied', 'Insufficient privileges') : { status: 204 };
  return [
    ...routes,
    { method: 'PATCH', path: /.*/, reply: answer },
    { method: 'POST', path: /.*/, reply: answer },
    { method: 'DELETE', path: /.*/, reply: answer },
  ];
}

const writes = (calls: MockRequest[]) => calls.filter((c) => c.method !== 'GET');
const runOnce = { allowWrites: true, profile: { confirmMode: 'tty' as const } };

describe('contain user', () => {
  const routesFor = (accountEnabled: boolean): MockRoute[] => [
    {
      path: `/users/${UPN}`,
      reply: { body: { id: USER_ID, displayName: 'Jane Doe', userPrincipalName: UPN, accountEnabled } },
    },
    { path: '/domains', reply: page([{ id: 'contoso.com', isVerified: true }]) },
    {
      path: `/users/${USER_ID}/mailFolders/inbox/messageRules`,
      reply: page([
        {
          id: 'bad',
          displayName: 'x',
          isEnabled: true,
          actions: { forwardTo: [{ emailAddress: { address: 'drop@evil.example' } }] },
        },
        { id: 'ok', displayName: 'Newsletters', isEnabled: true, actions: { moveToFolder: 'Newsletters' } },
      ]),
    },
  ];

  test('the preview lists only steps that change something', async () => {
    const preview = await result<{ preview: { targetId: string; steps: { step: string; detail: string }[] } }>(
      runCommand(cmd('contain user'), [UPN], routesFor(false), { dryRun: true, exo: forwardingExo(null) }),
    );
    expect(preview.preview.targetId).toBe(USER_ID);
    expect(preview.preview.steps.map((s) => s.step)).toEqual([
      'reset-password',
      'revoke-sessions',
      'disable-inbox-rules',
    ]);
    expect(preview.preview.steps[2]?.detail).toContain('"x"');
    expect(preview.preview.steps[2]?.detail).not.toContain('Newsletters');

    const optedOut = await result<{ preview: { steps: { step: string }[] } }>(
      runCommand(cmd('contain user'), [UPN, '--skip-password'], routesFor(true), {
        dryRun: true,
        exo: forwardingExo('drop@evil.example'),
      }),
    );
    expect(optedOut.preview.steps.map((s) => s.step)).toEqual([
      'disable-account',
      'revoke-sessions',
      'clear-forwarding',
      'disable-inbox-rules',
    ]);
  });

  test('a failing step is reported and the rest still run', async () => {
    const exo = forwardingExo('drop@evil.example');
    const { outcome, calls } = await runCommand(
      cmd('contain user'),
      [UPN],
      writable(
        routesFor(true),
        (r) => r.method === 'PATCH' && (r.body as { accountEnabled?: boolean }).accountEnabled === false,
      ),
      { ...runOnce, exo },
    );
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const run = outcome.result as {
      verdict: string;
      steps: { step: string; ok: boolean; error?: string }[];
      temporaryPassword?: string;
    };
    expect(run.steps.map((s) => [s.step, s.ok])).toEqual([
      ['disable-account', false],
      ['reset-password', true],
      ['revoke-sessions', true],
      ['clear-forwarding', true],
      ['disable-inbox-rules', true],
    ]);
    expect(run.steps[0]?.error).toContain('Insufficient privileges');
    expect(run.verdict).toBe(`Contained ${UPN} partly: 4 of 5 steps done; failed: disable-account.`);
    const reset = writes(calls).find((c) => (c.body as { passwordProfile?: unknown }).passwordProfile);
    expect((reset?.body as { passwordProfile: { password: string } }).passwordProfile.password).toBe(
      run.temporaryPassword as string,
    );
    expect(
      writes(calls)
        .filter((c) => c.path.includes('messageRules'))
        .map((c) => c.path),
    ).toEqual([`/users/${USER_ID}/mailFolders/inbox/messageRules/bad`]);
    expect(exo.steps.find((s) => s.cmdlet === 'Set-Mailbox')?.params).toMatchObject({ ForwardingSmtpAddress: null });
  });

  test('denied approval changes nothing', async () => {
    const exo = forwardingExo('drop@evil.example');
    const run = runCommand(cmd('contain user'), [UPN], writable(routesFor(true)), { ...runOnce, exo, approve: false });
    const error = await run.then(
      () => null,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(CliError);
    expect((error as CliError).code).toBe('DENIED');
    expect(exo.steps.every((s: ExoStep) => s.cmdlet.startsWith('Get-'))).toBe(true);
  });

  test('a step whose state cannot be read again at run time is reported failed, not done', async () => {
    let reads = 0;
    const routes = routesFor(true).map((route) =>
      String(route.path).endsWith('messageRules')
        ? { ...route, reply: () => (reads++ === 0 ? (route.reply as MockReply) : graphError(403, 'x', 'Denied')) }
        : route,
    );
    const { outcome, calls } = await runCommand(cmd('contain user'), [UPN, '--skip-password'], writable(routes), {
      ...runOnce,
      exo: forwardingExo(null),
    });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const run = outcome.result as { steps: { step: string; ok: boolean; error?: string }[]; warnings?: string[] };
    expect(run.steps.find((s) => s.step === 'disable-inbox-rules')).toMatchObject({
      ok: false,
      error: expect.stringContaining('Could not re-check'),
    });
    expect(writes(calls).some((c) => c.path.includes('messageRules'))).toBe(false);
    expect(run.warnings?.join(' ')).toContain('Could not read inbox rules');
  });
});

describe('offboard user', () => {
  interface Leaver {
    accountEnabled: boolean;
    mailboxType: string;
    hidden: boolean;
    managerHasAccess: boolean;
  }
  const leaver = (state: Leaver) => {
    const exo = fakeExo((step) => {
      if (step.cmdlet === 'Get-Mailbox') {
        return [
          {
            PrimarySmtpAddress: UPN,
            RecipientTypeDetails: state.mailboxType,
            ArchiveStatus: 'None',
            LitigationHoldEnabled: false,
            InPlaceHolds: [],
            HiddenFromAddressListsEnabled: state.hidden,
          },
        ];
      }
      if (step.cmdlet === 'Get-MailboxStatistics') return [{ TotalItemSize: '2 GB (2,147,483,648 bytes)' }];
      if (step.cmdlet === 'Get-MailboxPermission') {
        return state.managerHasAccess ? [{ User: MANAGER, AccessRights: ['FullAccess'], IsInherited: false }] : [];
      }
      if (step.cmdlet === 'Set-Mailbox' && step.params?.Type === 'Shared') throw new Error('Conversion blocked');
      return [];
    });
    const routes: MockRoute[] = [
      {
        path: `/users/${UPN}`,
        reply: {
          body: {
            id: USER_ID,
            displayName: 'Jane Doe',
            userPrincipalName: UPN,
            mail: UPN,
            accountEnabled: state.accountEnabled,
            assignedLicenses: [{ skuId: E3 }],
            licenseAssignmentStates: [{ skuId: E3, assignedByGroup: null }],
          },
        },
      },
      {
        path: `/users/${USER_ID}/manager`,
        reply: { body: { id: MANAGER_ID, displayName: 'Bob', userPrincipalName: MANAGER, mail: MANAGER } },
      },
      {
        path: `/users/${USER_ID}/memberOf/microsoft.graph.group`,
        reply: page([
          { id: 'g-dyn', displayName: 'All staff', groupTypes: ['DynamicMembership'], securityEnabled: true },
          { id: 'g-sec', displayName: 'Finance', groupTypes: [], securityEnabled: true, mailEnabled: false },
          { id: 'g-dl', displayName: 'Finance DL', mail: 'finance@contoso.com', groupTypes: [], mailEnabled: true },
        ]),
      },
      {
        path: '/deviceManagement/managedDevices',
        reply: page([{ id: DEVICE_ID, deviceName: 'JANE-LAPTOP', userId: USER_ID, managedDeviceOwnerType: 'company' }]),
      },
      {
        path: `/users/${USER_ID}/drive`,
        reply: { body: { id: 'drive-1', webUrl: 'https://contoso-my.sharepoint.com/personal/jane' } },
      },
      {
        path: '/subscribedSkus',
        reply: page([{ skuId: E3, skuPartNumber: 'ENTERPRISEPACK', consumedUnits: 1, servicePlans: [] }]),
      },
    ];
    return { exo, routes };
  };

  test('--dry-run shows the full plan, mailbox before licences', async () => {
    const { exo, routes } = leaver({
      accountEnabled: true,
      mailboxType: 'UserMailbox',
      hidden: false,
      managerHasAccess: false,
    });
    const preview = await result<{
      preview: { targetId: string; manager: string; steps: { step: string }[]; warnings: string[] };
    }>(runCommand(cmd('offboard user'), [UPN], routes, { dryRun: true, exo }));
    expect(preview.preview.targetId).toBe(USER_ID);
    expect(preview.preview.manager).toBe(MANAGER);
    expect(preview.preview.steps.map((s) => s.step)).toEqual([
      'disable-account',
      'revoke-sessions',
      'convert-mailbox',
      'grant-mailbox-access',
      'hide-from-address-list',
      'remove-distribution-lists',
      'grant-onedrive-access',
      'remove-groups',
      'remove-licences',
      'retire-devices',
    ]);
    expect(preview.preview.warnings.join(' ')).toContain('All staff');
  });

  test('steps that are already done are left out', async () => {
    const { exo, routes } = leaver({
      accountEnabled: false,
      mailboxType: 'SharedMailbox',
      hidden: true,
      managerHasAccess: true,
    });
    const preview = await result<{ preview: { steps: { step: string }[] } }>(
      runCommand(cmd('offboard user'), [UPN], routes, { dryRun: true, exo }),
    );
    expect(preview.preview.steps.map((s) => s.step)).toEqual([
      'revoke-sessions',
      'remove-distribution-lists',
      'grant-onedrive-access',
      'remove-groups',
      'remove-licences',
      'retire-devices',
    ]);
  });

  test('a failed mailbox conversion keeps the licence and the rest of the checklist still runs', async () => {
    const { exo, routes } = leaver({
      accountEnabled: true,
      mailboxType: 'UserMailbox',
      hidden: false,
      managerHasAccess: false,
    });
    const batchRoute: MockRoute = {
      method: 'POST',
      path: '/$batch',
      reply: (request) => {
        const items = (request.body as { requests: { id: string }[] }).requests;
        return { body: { responses: items.map((r) => ({ id: r.id, status: 204 })) } };
      },
    };
    const { outcome, calls } = await runCommand(cmd('offboard user'), [UPN], writable([batchRoute, ...routes]), {
      ...runOnce,
      exo,
    });
    if (outcome.kind !== 'result') throw new Error('expected a result');
    const run = outcome.result as { verdict: string; steps: { step: string; ok: boolean; error?: string }[] };
    const byStep = Object.fromEntries(run.steps.map((s) => [s.step, s]));
    expect(byStep['convert-mailbox']).toMatchObject({ ok: false });
    expect(byStep['remove-licences']).toMatchObject({ ok: false });
    expect(byStep['remove-licences']?.error).toStartWith('Not run because convert-mailbox failed');
    for (const step of ['disable-account', 'grant-mailbox-access', 'remove-groups', 'retire-devices']) {
      expect(byStep[step]).toMatchObject({ ok: true });
    }
    expect(writes(calls).some((c) => c.path.endsWith('/assignLicense'))).toBe(false);
    const batched = calls
      .filter((c) => c.path === '/$batch')
      .flatMap((c) => (c.body as { requests: { url: string }[] }).requests);
    expect(batched.map((r) => r.url)).toEqual([
      `/groups/g-sec/members/${USER_ID}/$ref`,
      `/deviceManagement/managedDevices/${DEVICE_ID}/retire`,
    ]);
    expect(
      exo.steps.filter((s) => s.cmdlet === 'Remove-DistributionGroupMember').map((s) => s.params?.Identity),
    ).toEqual(['finance@contoso.com']);
    expect(run.verdict).toStartWith(`Offboarded ${UPN} partly:`);
  });

  test('groups that assign licences stay when the mailbox is unreadable or must keep its licences', async () => {
    const licensedByGroup = (routes: MockRoute[]) =>
      routes.map((route) =>
        route.path === `/users/${UPN}`
          ? {
              ...route,
              reply: {
                body: {
                  ...((route.reply as MockReply).body as object),
                  assignedLicenses: [{ skuId: E3 }],
                  licenseAssignmentStates: [{ skuId: E3, assignedByGroup: 'g-sec' }],
                },
              },
            }
          : route,
      );
    const state = { accountEnabled: true, mailboxType: 'UserMailbox', hidden: false, managerHasAccess: true };
    const { routes } = leaver(state);

    const unreadable = fakeExo(() => {
      throw new Error('Connecting to Exchange Online failed');
    });
    const blind = await result<{ preview: { steps: { step: string; detail: string }[]; warnings: string[] } }>(
      runCommand(cmd('offboard user'), [UPN], licensedByGroup(routes), { dryRun: true, exo: unreadable }),
    );
    expect(blind.preview.steps.map((s) => s.step)).not.toContain('remove-groups');
    expect(blind.preview.warnings.join(' ')).toContain('Finance');

    const archived = fakeExo((step) =>
      step.cmdlet === 'Get-Mailbox'
        ? [{ PrimarySmtpAddress: UPN, RecipientTypeDetails: 'UserMailbox', ArchiveStatus: 'Active', InPlaceHolds: [] }]
        : [],
    );
    const kept = await result<{ preview: { steps: { step: string; detail: string }[] } }>(
      runCommand(cmd('offboard user'), [UPN], licensedByGroup(routes), { dryRun: true, exo: archived }),
    );
    expect(kept.preview.steps.map((s) => s.step)).not.toContain('remove-groups');
    expect(kept.preview.steps.map((s) => s.step)).not.toContain('remove-licences');
  });
});
