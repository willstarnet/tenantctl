import { CliError } from '../../core/errors.ts';
import { exoErrorCode, type ExoStep } from '../../core/exo.ts';
import { seg } from '../../core/graph.ts';
import { type ResolvedUser, resolveUser } from '../../core/resolve.ts';
import { requireApprovedTarget } from '../../core/safety.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { isSettledError, settle, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { loadSkus } from '../entra/users.ts';
import {
  CONVERT_SELECT,
  commands as exchangeCommands,
  flattenMailboxPermissions,
  type MailboxConvertState,
  mailboxConvertState,
  type MailboxForwarding,
  type MailboxPermissionEntry,
  permissionStep,
  sharedMailboxNeedsLicense,
} from '../exchange/index.ts';
import { shapeMailboxForwarding } from '../exchange/rules.ts';
import { DEVICE_SELECT, DEVICES_PATH, listDevices, type ManagedDevice, primaryUserClause } from '../intune/common.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import { commands as sharepointCommands, inviteToDrive } from '../sharepoint/index.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import { type PlanStep, planAction, planVerdict, runPlan, shownSteps } from './plan.ts';

const SOURCES = [...entraCommands, ...exchangeCommands, ...sharepointCommands, ...intuneCommands];
const USER_SELECT =
  'id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled,assignedLicenses,licenseAssignmentStates';
const PERSON_SELECT = 'id,displayName,userPrincipalName,mail';
const MAX_DEVICES = 50;

interface Leaver extends ResolvedUser {
  accountEnabled?: boolean;
  onPremisesSyncEnabled?: boolean | null;
  assignedLicenses?: { skuId: string }[];
  licenseAssignmentStates?: { skuId: string; assignedByGroup: string | null }[];
}

interface MemberGroup {
  id: string;
  displayName: string;
  mail?: string | null;
  groupTypes?: string[];
  mailEnabled?: boolean;
  securityEnabled?: boolean;
  onPremisesSyncEnabled?: boolean | null;
}

interface MailboxFacts {
  state: MailboxConvertState;
  hidden: boolean;
  forwarding: MailboxForwarding;
  fullAccess: MailboxPermissionEntry[];
}

interface OffboardArgs {
  user: string;
  manager?: string;
  forwardTo?: string;
}

/** The leaver's mailbox, size and FullAccess holders; null when they have none. */
async function readMailbox(ctx: Context, upn: string): Promise<MailboxFacts | null> {
  const [box, stats, permissions] = await ctx.exo.run([
    {
      cmdlet: 'Get-Mailbox',
      params: { Identity: upn },
      select: [
        ...CONVERT_SELECT,
        'HiddenFromAddressListsEnabled',
        'ForwardingSmtpAddress',
        'ForwardingAddress',
        'DeliverToMailboxAndForward',
      ],
    },
    { cmdlet: 'Get-MailboxStatistics', params: { Identity: upn }, select: ['TotalItemSize'], continueOnError: true },
    {
      cmdlet: 'Get-MailboxPermission',
      params: { Identity: upn },
      select: ['User', 'AccessRights', 'IsInherited', 'Deny'],
      continueOnError: true,
    },
  ]);
  if (!box?.ok) {
    const code = exoErrorCode(box?.error ?? '');
    if (code === 'NOT_FOUND') return null;
    throw new CliError(code, `Get-Mailbox: ${box?.error ?? 'failed'}`);
  }
  const row = box.data[0];
  if (!row) return null;
  return {
    state: mailboxConvertState(row, stats?.ok ? stats.data[0] : undefined, upn),
    hidden: row.HiddenFromAddressListsEnabled === true,
    forwarding: shapeMailboxForwarding(row),
    fullAccess: flattenMailboxPermissions(permissions?.ok ? permissions.data : [], [], undefined),
  };
}

const isDynamic = (g: MemberGroup) => (g.groupTypes ?? []).includes('DynamicMembership');
/** Distribution lists and mail-enabled security groups are Exchange's; Graph cannot change their members. */
const isExchangeGroup = (g: MemberGroup) => Boolean(g.mailEnabled) && !(g.groupTypes ?? []).includes('Unified');
const names = (groups: MemberGroup[]) => groups.map((g) => g.displayName).join(', ');

/** The batch outcome as one step: fine, or an error naming each item that failed. */
function batchFailures<T>(items: T[], results: { error?: CliError }[], label: (item: T) => string): void {
  const failed = items.flatMap((item, i) => {
    const error = results[i]?.error;
    return error ? [`${label(item)}: ${error.message}`] : [];
  });
  if (failed.length) throw new Error(`${failed.length} of ${items.length} failed: ${failed.join('; ')}`);
}

/**
 * Direct groups whose membership carries a licence: the group that assigns it, or a group nested inside it (the
 * licence then names the parent). A group whose ancestry cannot be read counts as carrying one, so a licence is never
 * dropped by accident.
 */
async function licenceCarryingGroups(
  ctx: Context,
  groups: MemberGroup[],
  licensing: ReadonlySet<string>,
): Promise<Set<string>> {
  const carrying = new Set(groups.filter((g) => licensing.has(g.id)).map((g) => g.id));
  if ([...licensing].every((id) => carrying.has(id))) return carrying;
  const candidates = groups.filter((g) => !carrying.has(g.id));
  const results = await ctx.graph.batch<{ value?: { id: string }[]; '@odata.nextLink'?: string }>(
    candidates.map((g) => ({
      path: `/groups/${seg(g.id)}/transitiveMemberOf/microsoft.graph.group`,
      query: { $select: 'id' },
    })),
  );
  candidates.forEach((g, i) => {
    const result = results[i];
    const parents = result?.body?.value;
    if (result?.error || !parents || result.body?.['@odata.nextLink'] || parents.some((p) => licensing.has(p.id))) {
      carrying.add(g.id);
    }
  });
  return carrying;
}

/**
 * The leaver checklist built from current state. Order matters: the mailbox becomes shared (and the manager gets
 * it) before any licence goes, because a user mailbox without a licence is deleted after 30 days.
 */
async function planOffboarding(ctx: Context, args: OffboardArgs) {
  const user = (await resolveUser(ctx, args.user, USER_SELECT)) as Leaver;
  const upn = user.userPrincipalName;
  const userPath = `/users/${seg(user.id)}`;
  const [manager, forwardTo] = await Promise.all([
    args.manager
      ? resolveUser(ctx, args.manager)
      : ctx.graph.tryGet<ResolvedUser>(`${userPath}/manager`, { query: { $select: PERSON_SELECT } }).catch(() => null),
    args.forwardTo ? resolveUser(ctx, args.forwardTo) : Promise.resolve(null),
  ]);
  const state = await settle({
    mailbox: readMailbox(ctx, upn),
    groups: ctx.graph
      .list<MemberGroup>(`${userPath}/memberOf/microsoft.graph.group`, {
        query: { $select: 'id,displayName,mail,groupTypes,mailEnabled,securityEnabled,onPremisesSyncEnabled' },
        limit: Number.POSITIVE_INFINITY,
      })
      .then<MemberGroup[]>((r) => r.items),
    devices: listDevices(ctx, [primaryUserClause(user)], MAX_DEVICES, DEVICE_SELECT),
    drive: ctx.graph.tryGet<{ id: string; webUrl?: string | null }>(`${userPath}/drive`, {
      query: { $select: 'id,webUrl' },
    }),
    skus: loadSkus(ctx),
  });

  const steps: PlanStep[] = [];
  const warnings: string[] = [];
  /** Steps this build could not evaluate, so a run never reports them done (see `runPlan`). */
  const unchecked = new Map<string, string>();
  const q = shellQuote(upn);
  const handover = manager && manager.id !== user.id ? manager : null;
  if (!handover) warnings.push('No manager to hand the mailbox and OneDrive to: pass --manager <user> to include it.');

  if (user.accountEnabled !== false) {
    steps.push({
      step: 'disable-account',
      detail: `Block sign-in for ${upn}`,
      run: () => ctx.graph.patch(userPath, { accountEnabled: false }),
    });
  }
  steps.push({
    step: 'revoke-sessions',
    detail: 'Sign out of every app and device',
    run: () => ctx.graph.post(`${userPath}/revokeSignInSessions`),
  });

  // Mailbox: shared before any licence goes (see `convertFirst`).
  const mailbox = isSettledError(state.mailbox) ? null : state.mailbox;
  let licenceSafe = !isSettledError(state.mailbox);
  if (isSettledError(state.mailbox)) {
    const reason = `mailbox unreadable (${state.mailbox.error.message})`;
    for (const step of ['convert-mailbox', 'grant-mailbox-access', 'forward-mail', 'hide-from-address-list']) {
      unchecked.set(step, reason);
    }
    unchecked.set('remove-licences', reason);
    warnings.push(
      `Could not read the mailbox (${state.mailbox.error.message}): mailbox steps, licence removal and groups that ` +
        'assign licences are left out so the mailbox is not lost. Fix the Exchange connection and run again.',
    );
  } else if (!mailbox && forwardTo) {
    warnings.push(`${upn} has no mailbox: --forward-to is ignored.`);
  }
  let converts = false;
  if (mailbox) {
    const box = mailbox.state.mailbox;
    if (mailbox.state.type === 'UserMailbox') {
      converts = true;
      steps.push({
        step: 'convert-mailbox',
        // No size here: the detail binds approval and tokens, and the size moves with every new message.
        detail: `Convert ${box} to a shared mailbox`,
        exo: [{ cmdlet: 'Set-Mailbox', params: { Identity: box, Type: 'Shared' } }],
      });
    }
    if (sharedMailboxNeedsLicense(mailbox.state)) {
      licenceSafe = false;
      unchecked.set('remove-licences', 'the mailbox now keeps its licences (over 50 GB, archive or hold)');
      warnings.push(
        'The mailbox is over 50 GB, has an archive or is on hold, so it keeps its licences after conversion. ' +
          `Remove the others by hand: tenantctl entra users license remove ${q} --sku <sku>`,
      );
    }
    const managerNames = handover ? [handover.userPrincipalName, handover.displayName].map((n) => n.toLowerCase()) : [];
    if (
      handover &&
      !mailbox.fullAccess.some((p) => p.access === 'FullAccess' && managerNames.includes(p.user.toLowerCase()))
    ) {
      steps.push({
        step: 'grant-mailbox-access',
        detail: `Give ${handover.userPrincipalName} full access to the mailbox (added to their Outlook)`,
        exo: [permissionStep(box, handover.userPrincipalName, 'full', true)],
      });
    }
    const target = forwardTo ? (forwardTo.mail ?? forwardTo.userPrincipalName) : null;
    if (target && mailbox.forwarding.forwardingSmtpAddress?.toLowerCase() !== target.toLowerCase()) {
      steps.push({
        step: 'forward-mail',
        detail: `Forward new mail to ${target}, keeping a copy in the mailbox`,
        exo: [
          {
            cmdlet: 'Set-Mailbox',
            params: { Identity: box, ForwardingSmtpAddress: target, DeliverToMailboxAndForward: true },
          },
        ],
      });
    }
    if (!mailbox.hidden) {
      steps.push({
        step: 'hide-from-address-list',
        detail: 'Hide from the address list so colleagues stop picking the address',
        exo: [{ cmdlet: 'Set-Mailbox', params: { Identity: box, HiddenFromAddressListsEnabled: true } }],
      });
    }
  }

  // Groups: dynamic and AD-synced memberships cannot be removed here.
  const groups = isSettledError(state.groups) ? [] : state.groups;
  if (isSettledError(state.groups)) {
    const reason = `group memberships unreadable (${state.groups.error.message})`;
    unchecked.set('remove-groups', reason);
    unchecked.set('remove-distribution-lists', reason);
    warnings.push(
      `Could not read group memberships (${state.groups.error.message}); remove them by hand: ` +
        `tenantctl entra users groups ${q}`,
    );
  }
  const dynamic = groups.filter(isDynamic);
  const synced = groups.filter((g) => !isDynamic(g) && g.onPremisesSyncEnabled);
  const removable = groups.filter((g) => !isDynamic(g) && !g.onPremisesSyncEnabled);
  const exchangeGroups = removable.filter(isExchangeGroup);
  const graphGroups = removable.filter((g) => !isExchangeGroup(g));
  if (dynamic.length) warnings.push(`Stays in dynamic groups until their rule stops matching: ${names(dynamic)}.`);
  if (synced.length) warnings.push(`Remove in on-premises AD (synced groups): ${names(synced)}.`);
  if (exchangeGroups.length) {
    steps.push({
      step: 'remove-distribution-lists',
      detail: `Remove from ${exchangeGroups.length} distribution list(s): ${names(exchangeGroups)}`,
      exo: exchangeGroups.map((g): ExoStep => ({
        cmdlet: 'Remove-DistributionGroupMember',
        params: { Identity: g.mail ?? g.id, Member: upn, BypassSecurityGroupManagerCheck: true, Confirm: false },
      })),
    });
  }

  if (handover) {
    if (isSettledError(state.drive)) {
      unchecked.set('grant-onedrive-access', `OneDrive unreadable (${state.drive.error.message})`);
      warnings.push(
        `Could not read the OneDrive (${state.drive.error.message}); hand it over with ` +
          `tenantctl sharepoint onedrive grant ${q} ${shellQuote(handover.userPrincipalName)}`,
      );
    } else if (state.drive) {
      const drive = state.drive;
      steps.push({
        step: 'grant-onedrive-access',
        detail: `Give ${handover.userPrincipalName} edit access to every file in the OneDrive${drive.webUrl ? ` (${drive.webUrl})` : ''}`,
        run: () => inviteToDrive(ctx, drive.id, handover, { role: 'write', notify: false }),
      });
      if (ctx.profile.authMode !== 'app') {
        warnings.push(
          'Signed in as a person: the OneDrive handover works only if you can already open this OneDrive; an ' +
            'app-only profile always can.',
        );
      }
    }
  }

  // Group-assigned licences go with the membership: those groups follow the same rule as direct licences (after
  // the conversion, and not at all when the mailbox must keep its licences or could not be read).
  const states = user.licenseAssignmentStates ?? [];
  const licensing = new Set(states.flatMap((s) => (s.assignedByGroup ? [s.assignedByGroup] : [])));
  const carrying = licensing.size ? await licenceCarryingGroups(ctx, graphGroups, licensing) : new Set<string>();
  const keptForLicence = licenceSafe ? [] : graphGroups.filter((g) => carrying.has(g.id));
  const leaving = graphGroups.filter((g) => !keptForLicence.includes(g));
  if (keptForLicence.length) {
    warnings.push(
      `Left in groups that give it licences, so the mailbox keeps them: ${names(keptForLicence)}. Remove them by ` +
        'hand once the mailbox no longer needs a licence.',
    );
  }
  const removedGroupIds = new Set(leaving.map((g) => g.id));
  const convertFirst = converts
    ? { step: 'convert-mailbox', reason: 'a user mailbox that loses its licence is deleted after 30 days.' }
    : undefined;
  if (leaving.length) {
    steps.push({
      step: 'remove-groups',
      detail: `Remove from ${leaving.length} group(s): ${names(leaving)}`,
      run: async () => {
        const results = await ctx.graph.batch(
          leaving.map((g) => ({ method: 'DELETE', path: `/groups/${seg(g.id)}/members/${seg(user.id)}/$ref` })),
        );
        batchFailures(leaving, results, (g) => g.displayName);
      },
      ...(convertFirst && leaving.some((g) => carrying.has(g.id)) ? { needs: convertFirst } : {}),
    });
  }

  const skuNames = new Map((isSettledError(state.skus) ? [] : state.skus).map((s) => [s.skuId, s.skuPartNumber]));
  const direct = [
    ...new Set(
      states.length
        ? states.filter((s) => !s.assignedByGroup).map((s) => s.skuId)
        : (user.assignedLicenses ?? []).map((l) => l.skuId),
    ),
  ];
  const keptByGroup = states.filter((s) => s.assignedByGroup && !removedGroupIds.has(s.assignedByGroup));
  if (keptByGroup.length) {
    warnings.push(
      `Licences assigned through groups it stays in: ${keptByGroup.map((s) => skuNames.get(s.skuId) ?? s.skuId).join(', ')}.`,
    );
  }
  if (direct.length && licenceSafe) {
    steps.push({
      step: 'remove-licences',
      detail: `Remove directly assigned licences: ${direct.map((id) => skuNames.get(id) ?? id).join(', ')}`,
      run: () => ctx.graph.post(`${userPath}/assignLicense`, { addLicenses: [], removeLicenses: direct }),
      ...(convertFirst ? { needs: convertFirst } : {}),
    });
  }

  if (isSettledError(state.devices)) {
    unchecked.set('retire-devices', `Intune devices unreadable (${state.devices.error.message})`);
    warnings.push(
      `Could not list Intune devices (${state.devices.error.message}); retire them by hand: ` +
        `tenantctl intune devices list --user ${q}`,
    );
  } else if (state.devices.items.length) {
    const devices = state.devices.items;
    const label = (d: ManagedDevice) =>
      `${d.deviceName ?? d.id} (${d.managedDeviceOwnerType === 'company' ? 'company' : d.managedDeviceOwnerType === 'personal' ? 'personal' : 'unknown owner'})`;
    steps.push({
      step: 'retire-devices',
      detail: `Retire ${devices.length} device(s), removing company apps, data and profiles: ${devices.map(label).join(', ')}`,
      run: async () => {
        const results = await ctx.graph.batch(
          devices.map((d) => ({ method: 'POST', path: `${DEVICES_PATH}/${seg(d.id)}/retire` })),
        );
        batchFailures(devices, results, (d) => d.deviceName ?? d.id);
      },
    });
    if (state.devices.truncated) warnings.push(`More than ${MAX_DEVICES} devices: retire the rest by hand.`);
  }

  if (user.onPremisesSyncEnabled) {
    warnings.push(
      'Synced from on-premises Active Directory: disable the account and hide it from the address list in AD, ' +
        'or those steps fail and the next sync undoes them.',
    );
  }
  return {
    user,
    manager: handover,
    mailboxSizeGb: mailbox?.state.sizeGb ?? null,
    steps,
    warnings,
    unchecked,
  };
}

const PERSON_ARG_HINT = 'UPN, email, display name or object id.';

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'offboard',
    name: 'user',
    summary:
      'Leaver checklist in one approved plan: disable, hand over mailbox and OneDrive, remove groups, licences, devices',
    description:
      'Use when someone leaves. The plan, built from current state, includes only steps that change something: ' +
      'block sign-in, revoke sessions, convert the mailbox to shared, give the manager (--manager, default their ' +
      'Entra manager) full access to the mailbox and edit access to the OneDrive, forward new mail to --forward-to, ' +
      'hide the mailbox from the address list, remove the user from distribution lists and groups (not dynamic or ' +
      'AD-synced ones), remove directly assigned licences, and retire their Intune devices (company apps and data ' +
      'removed, personal data kept). Licences go last and only once the mailbox is shared: a user mailbox without a ' +
      'licence is deleted after 30 days, so if the conversion fails (or the mailbox cannot be read) the licence ' +
      'steps do not run. One approval covers the whole plan; later steps still run when one fails and `steps` ' +
      'reports each outcome. `--dry-run` shows the full plan; `warnings` lists what needs doing by hand.',
    examples: [
      'tenantctl offboard user jane@contoso.com --dry-run',
      'tenantctl offboard user jane@contoso.com --manager bob@contoso.com --forward-to bob@contoso.com',
    ],
    args: [
      {
        name: 'user',
        type: 'string',
        required: true,
        positional: true,
        description: `Who is leaving: ${PERSON_ARG_HINT}`,
      },
      {
        name: 'manager',
        type: 'string',
        description: `Who receives the mailbox and OneDrive (default: their manager in Entra): ${PERSON_ARG_HINT}`,
      },
      { name: 'forwardTo', type: 'string', description: `Forward new mail to this person: ${PERSON_ARG_HINT}` },
    ],
    risk: 'destructive',
    permissions: permissionsOf(
      SOURCES,
      [
        'entra users disable',
        'entra users revoke-sessions',
        'entra users groups',
        'entra users license remove',
        'entra groups remove-member',
        'exchange mailbox convert',
        'exchange permissions add',
        'exchange forwarding set',
        'exchange dl remove-member',
        'sharepoint onedrive grant',
        'intune devices list',
        'intune devices retire',
      ],
      [
        'User Administrator',
        'Exchange Administrator',
        'License Administrator',
        'Groups Administrator',
        'Intune Administrator',
      ],
    ),
    async preview(ctx, args) {
      const plan = await planOffboarding(ctx, args);
      return {
        targetId: plan.user.id,
        user: { id: plan.user.id, displayName: plan.user.displayName, userPrincipalName: plan.user.userPrincipalName },
        manager: plan.manager?.userPrincipalName ?? null,
        mailboxSizeGb: plan.mailboxSizeGb,
        action: planAction('Offboard', plan.user.userPrincipalName, plan.steps),
        steps: shownSteps(plan.steps),
        warnings: plan.warnings,
      };
    },
    async run(ctx, args, approved) {
      const plan = await planOffboarding(ctx, args);
      requireApprovedTarget(approved, plan.user.id, 'user');
      const results = await runPlan(ctx, plan.steps, approved, plan.unchecked);
      const upn = plan.user.userPrincipalName;
      return {
        user: { id: plan.user.id, displayName: plan.user.displayName, userPrincipalName: upn },
        verdict: planVerdict('Offboarded', upn, results),
        steps: results,
        warnings: plan.warnings,
      };
    },
  }),
];
