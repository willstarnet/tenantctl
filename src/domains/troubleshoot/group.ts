import { seg } from '../../core/graph.ts';
import { resolveGroup } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, isSettledError, type SettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { CA_STATE, type CaPolicy, type GraphGroup, groupKind } from '../entra/directory.ts';
import { LICENSE_ERRORS, loadSkus, type SubscribedSku } from '../entra/users.ts';
import {
  type AssignmentScan,
  DEFAULT_MAX_ITEMS,
  memberCount,
  parentGroups,
  scanAssignments,
  targetKind,
} from '../intune/assignments.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import { commands as teamsCommands } from '../teams/index.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';

const SOURCES = [...entraCommands, ...intuneCommands, ...teamsCommands];
const ALL = Number.POSITIVE_INFINITY;
const NIL_GUID = '00000000-0000-0000-0000-000000000000';

const GROUP_SELECT =
  'id,displayName,mail,description,groupTypes,securityEnabled,mailEnabled,membershipRule,' +
  'membershipRuleProcessingState,resourceProvisioningOptions,onPremisesSyncEnabled,isAssignableToRole,assignedLicenses';

interface ProcessingStatus {
  status?: string | null;
  errorMessage?: string | null;
  lastMembershipUpdated?: string | null;
}

interface LicenseErrorMember {
  id: string;
  userPrincipalName?: string | null;
  licenseAssignmentStates?: { skuId: string; assignedByGroup: string | null; error: string | null }[];
}

interface GroupAppRole {
  appRoleId: string;
  resourceId: string;
  resourceDisplayName?: string | null;
}

interface AppAssignment {
  app: string;
  role: string;
}

/** One thing that targets the group; `via` names the parent group when it targets the group through nesting. */
export interface GroupTarget {
  name: string;
  kind: string;
  via?: string;
  detail?: string;
}

export interface GroupUsage {
  caIncluded: GroupTarget[];
  caExcluded: GroupTarget[];
  intuneIncluded: GroupTarget[];
  intuneExcluded: GroupTarget[];
}

/**
 * Conditional Access policies and Intune assignments that name the group or a group it is nested in. Both
 * services resolve nested membership, so a policy on a parent group reaches this group's members too.
 */
export function groupUsage(
  groupId: string,
  parents: Record<string, string>,
  policies: CaPolicy[] | null,
  scan: AssignmentScan | null,
): GroupUsage {
  const via = (id: string) => (id === groupId ? {} : id in parents ? { via: parents[id] as string } : null);
  const usage: GroupUsage = { caIncluded: [], caExcluded: [], intuneIncluded: [], intuneExcluded: [] };
  for (const policy of policies ?? []) {
    const users = policy.conditions?.users ?? {};
    const state = CA_STATE[policy.state] ?? policy.state;
    const grant = policy.grantControls?.builtInControls?.join(` ${policy.grantControls.operator ?? 'OR'} `);
    const hit = (ids: string[] | undefined) => ids?.map(via).find((v) => v !== null);
    const included = hit(users.includeGroups);
    const excluded = hit(users.excludeGroups);
    const base = {
      name: policy.displayName,
      kind: 'conditionalAccess',
      detail: [state, grant].filter(Boolean).join(', '),
    };
    if (included) usage.caIncluded.push(compact({ ...base, ...included }) as GroupTarget);
    if (excluded) usage.caExcluded.push(compact({ ...base, ...excluded }) as GroupTarget);
  }
  for (const { item, assignments } of scan?.results ?? []) {
    for (const assignment of assignments) {
      const target = assignment.target ?? {};
      const groupRef = typeof target.groupId === 'string' ? via(target.groupId) : null;
      if (!groupRef) continue;
      const excludes = targetKind(target) === 'exclude' || assignment.intent === 'remove';
      const entry = compact({
        name: item.name,
        kind: item.kind,
        ...groupRef,
        detail: excludes ? undefined : (assignment.intent ?? undefined),
      }) as GroupTarget;
      (excludes ? usage.intuneExcluded : usage.intuneIncluded).push(entry);
    }
  }
  return usage;
}

/** Members whose licence from this group failed, grouped by SKU and error so one finding covers each cause. */
export function licenseErrorFindings(
  groupId: string,
  members: LicenseErrorMember[],
  skus: SubscribedSku[] | null,
): Finding[] {
  const byCause = new Map<string, { sku: string; error: string; users: string[] }>();
  for (const member of members) {
    for (const state of member.licenseAssignmentStates ?? []) {
      if (state.assignedByGroup !== groupId || !state.error || state.error === 'None') continue;
      const key = `${state.skuId}|${state.error}`;
      const sku = skus?.find((s) => s.skuId === state.skuId);
      const entry = byCause.get(key) ?? { sku: sku?.skuPartNumber ?? state.skuId, error: state.error, users: [] };
      entry.users.push(member.userPrincipalName ?? member.id);
      byCause.set(key, entry);
    }
  }
  return [...byCause.values()].map((cause) => ({
    severity: 'high',
    area: 'licenses',
    issue: `${cause.users.length} member${cause.users.length === 1 ? '' : 's'} did not get ${cause.sku}: ${cause.error}`,
    detail: `${LICENSE_ERRORS[cause.error] ?? LICENSE_ERRORS.Others} Affected: ${cause.users.slice(0, 5).join(', ')}${cause.users.length > 5 ? ', ...' : ''}.`,
    next: `tenantctl troubleshoot license ${shellQuote(cause.users[0] as string)}`,
  }));
}

export function groupFindings(input: {
  group: GraphGroup & { isAssignableToRole?: boolean | null };
  members: number | null;
  owners: number | null;
  processing: ProcessingStatus | null;
  usage: GroupUsage;
  appRoles: AppAssignment[];
  teamArchived: boolean | null;
}): Finding[] {
  const { group, members, usage } = input;
  const ref = shellQuote(group.displayName);
  const findings: Finding[] = [];
  const dynamic = group.groupTypes?.includes('DynamicMembership') ?? false;
  if (dynamic && group.membershipRuleProcessingState === 'Paused') {
    findings.push({
      severity: 'high',
      area: 'membership',
      issue: 'Dynamic membership is paused',
      detail: 'Membership is frozen: people who now match the rule are not added and leavers are not removed.',
      next: `tenantctl entra groups get ${ref}`,
    });
  }
  const status = input.processing?.status;
  if (dynamic && status && !['Succeeded', 'Running', 'NotStarted'].includes(status)) {
    findings.push({
      severity: 'high',
      area: 'membership',
      issue: `Dynamic membership rule failed to process (${status})`,
      detail: `${input.processing?.errorMessage ?? 'No error message.'} Rule: ${group.membershipRule ?? '(none)'}`,
      next: `tenantctl entra groups get ${ref}`,
    });
  } else if (dynamic && status === 'Running') {
    findings.push({
      severity: 'info',
      area: 'membership',
      issue: 'Dynamic membership is being recalculated',
      detail: 'Large tenants can take hours after a rule change; membership is incomplete until it finishes.',
    });
  }
  const direct = (targets: GroupTarget[]) => targets.filter((t) => !t.via);
  const targeting = [
    ...direct(usage.caIncluded).map((t) => `Conditional Access "${t.name}"`),
    ...direct(usage.intuneIncluded).map((t) => `Intune ${t.kind} "${t.name}"`),
    ...(group.assignedLicenses?.length ? [`${group.assignedLicenses.length} licence(s)`] : []),
    ...(input.appRoles.length ? [`${input.appRoles.length} app assignment(s)`] : []),
  ];
  if (members === 0 && targeting.length) {
    findings.push({
      severity: 'medium',
      area: 'membership',
      issue: `Group has no members but ${targeting.length} thing${targeting.length === 1 ? '' : 's'} target it`,
      detail: `${targeting.slice(0, 6).join('; ')}${targeting.length > 6 ? '; ...' : ''}. Nothing applies to anyone until members are added${dynamic ? ' (check the dynamic rule)' : ''}.`,
      next: `tenantctl entra groups members ${ref}`,
    });
  }
  if (input.owners === 0 && groupKind(group) === 'm365') {
    findings.push({
      severity: 'low',
      area: 'ownership',
      issue: 'Microsoft 365 group has no owners',
      detail: 'Nobody can manage its membership, team or settings except admins.',
      next: `tenantctl entra groups get ${ref}`,
    });
  }
  if (usage.caExcluded.length) {
    findings.push({
      severity: 'info',
      area: 'conditional access',
      issue: `Members are excluded from ${usage.caExcluded.length} Conditional Access polic${usage.caExcluded.length === 1 ? 'y' : 'ies'}`,
      detail: `${usage.caExcluded.map((t) => `${t.name}${t.via ? ` (via ${t.via})` : ''}`).join('; ')}. Anyone added to this group skips those controls.`,
      next: 'tenantctl entra ca list',
    });
  }
  if (usage.intuneExcluded.length) {
    findings.push({
      severity: 'info',
      area: 'intune',
      issue: `Excluded from ${usage.intuneExcluded.length} Intune assignment${usage.intuneExcluded.length === 1 ? '' : 's'}`,
      detail: usage.intuneExcluded.map((t) => `${t.kind} "${t.name}"${t.via ? ` (via ${t.via})` : ''}`).join('; '),
      next: `tenantctl intune assignments ${ref}`,
    });
  }
  if (group.onPremisesSyncEnabled) {
    findings.push({
      severity: 'info',
      area: 'membership',
      issue: 'Synced from on-premises Active Directory',
      detail: 'Change its membership in AD; edits in the cloud are rejected or reverted by the next sync.',
    });
  }
  if (input.teamArchived) {
    findings.push({
      severity: 'info',
      area: 'teams',
      issue: 'The team behind this group is archived',
      detail: 'Members can read but not post. Unarchive it in the Teams admin center.',
      next: `tenantctl teams get ${ref}`,
    });
  }
  return findings;
}

async function ownerCount(ctx: Context, groupId: string): Promise<number> {
  const { items } = await ctx.graph.list<{ id: string }>(`/groups/${seg(groupId)}/owners`, {
    query: { $select: 'id' },
    limit: ALL,
  });
  return items.length;
}

async function membersWithLicenseErrors(ctx: Context, groupId: string): Promise<LicenseErrorMember[]> {
  const { items } = await ctx.graph.list<LicenseErrorMember>(`/groups/${seg(groupId)}/membersWithLicenseErrors`, {
    query: { $select: 'id,userPrincipalName,licenseAssignmentStates' },
    limit: 200,
  });
  return items;
}

/** Enterprise apps the group is assigned to, with role names read from each app's roles (one read per app). */
async function appAssignments(ctx: Context, groupId: string): Promise<AppAssignment[]> {
  const { items } = await ctx.graph.list<GroupAppRole>(`/groups/${seg(groupId)}/appRoleAssignments`, { limit: ALL });
  const resources = [...new Set(items.filter((a) => a.appRoleId !== NIL_GUID).map((a) => a.resourceId))];
  const roles = await Promise.all(
    resources.map((id) =>
      ctx.graph
        .get<{ appRoles?: { id: string; displayName?: string | null; value?: string | null }[] }>(
          `/servicePrincipals/${seg(id)}`,
          { query: { $select: 'id,appRoles' } },
        )
        .then(
          (sp) => sp.appRoles ?? [],
          () => [],
        ),
    ),
  );
  const names = new Map(roles.flat().map((r) => [r.id, r.displayName || r.value || r.id]));
  return items.map((a) => ({
    app: a.resourceDisplayName ?? a.resourceId,
    role: a.appRoleId === NIL_GUID ? 'default access' : (names.get(a.appRoleId) ?? a.appRoleId),
  }));
}

async function caPolicies(ctx: Context): Promise<CaPolicy[]> {
  const { items } = await ctx.graph.list<CaPolicy>('/identity/conditionalAccess/policies', { limit: ALL });
  return items;
}

/** The beta-only processing status carries the error a failing dynamic rule hit; v1.0 only says On/Paused. */
async function processingStatus(ctx: Context, groupId: string): Promise<ProcessingStatus | null> {
  const result = await ctx.graph.get<{ membershipRuleProcessingStatus?: ProcessingStatus | null }>(
    `/groups/${seg(groupId)}`,
    { version: 'beta', query: { $select: 'id,membershipRuleProcessingStatus' } },
  );
  return result.membershipRuleProcessingStatus ?? null;
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'group',
    summary: 'What a group is, what targets it, and what is wrong with it: dynamic rule, licences, empty targets',
    description:
      'Use before changing a group or when "people in group X don\'t get Y". Shows type, dynamic rule and its ' +
      'processing state, member/owner counts, the groups it is nested in, and everything assigned to it: ' +
      'Conditional Access include/exclude, Intune apps and policies (scanned like `intune assignments`; ' +
      '--max-items caps the scan), group-based licences with members whose licence failed, enterprise app ' +
      'assignments and the team behind it. `via` marks targets that reach this group through a parent group. ' +
      'Findings flag a paused or failing dynamic rule, licence errors, and empty groups that policies target.',
    examples: ['tenantctl troubleshoot group "Sales Laptops"', 'tenantctl troubleshoot group finance@contoso.com'],
    args: [
      { name: 'group', type: 'string', required: true, positional: true, description: 'Group name, mail or id.' },
      {
        name: 'maxItems',
        type: 'number',
        default: DEFAULT_MAX_ITEMS,
        description: 'Maximum Intune apps + policies to scan.',
      },
    ],
    risk: 'read',
    permissions: permissionsOf(
      SOURCES,
      ['entra groups get', 'entra ca list', 'entra users licenses', 'intune assignments', 'teams get'],
      ['Global Reader', 'Intune Administrator'],
    ),
    async run(ctx, args) {
      const group = (await resolveGroup(ctx, args.group, GROUP_SELECT)) as unknown as GraphGroup & {
        isAssignableToRole?: boolean | null;
      };
      const dynamic = group.groupTypes?.includes('DynamicMembership') ?? false;
      const isTeam = group.resourceProvisioningOptions?.includes('Team') ?? false;
      const sections = await ctx.sections({
        members: memberCount(ctx, group.id),
        owners: ownerCount(ctx, group.id),
        parents: parentGroups(ctx, group.id),
        processing: dynamic ? processingStatus(ctx, group.id) : Promise.resolve(null),
        conditionalAccess: caPolicies(ctx),
        intune: scanAssignments(ctx, args.maxItems),
        licenseErrors: membersWithLicenseErrors(ctx, group.id),
        skus: group.assignedLicenses?.length ? loadSkus(ctx) : Promise.resolve([]),
        appRoles: appAssignments(ctx, group.id),
        team: isTeam
          ? ctx.graph.get<{ isArchived?: boolean | null }>(`/teams/${seg(group.id)}`, {
              query: { $select: 'id,isArchived' },
            })
          : Promise.resolve(null),
      });
      // A failed or timed-out section reads as null here; it is listed under `unavailable`.
      const ok = <T>(section: T | SettledError): T | null => (isSettledError(section) ? null : section);
      const parents = ok(sections.parents) ?? {};
      const skus = ok(sections.skus);
      const appRoles = ok(sections.appRoles) ?? [];
      const scan = ok(sections.intune);
      const usage = groupUsage(group.id, parents, ok(sections.conditionalAccess), scan);
      const team = ok(sections.team);
      const findings = sortFindings([
        ...groupFindings({
          group,
          members: ok(sections.members),
          owners: ok(sections.owners),
          processing: ok(sections.processing),
          usage,
          appRoles,
          teamArchived: team?.isArchived ?? null,
        }),
        ...licenseErrorFindings(group.id, ok(sections.licenseErrors) ?? [], skus),
      ]);
      if (scan?.truncated) {
        findings.push({
          severity: 'info',
          area: 'intune',
          issue: `Only the first ${args.maxItems} Intune apps and policies were checked`,
          next: `tenantctl troubleshoot group ${shellQuote(group.id)} --max-items ${args.maxItems * 4}`,
        });
      }
      const missing = unavailable(sections);
      for (const section of scan?.unavailable ?? []) {
        missing.push({ section: `intune ${section.section}`, ...section.error });
      }
      return {
        group: compact({
          id: group.id,
          displayName: group.displayName,
          type: groupKind(group),
          membership: dynamic ? 'dynamic' : 'assigned',
          membershipRule: dynamic ? (group.membershipRule ?? null) : undefined,
          membershipRuleProcessingState: dynamic ? (group.membershipRuleProcessingState ?? null) : undefined,
          memberCount: ok(sections.members),
          ownerCount: ok(sections.owners),
          isTeam,
          syncedFromOnPrem: group.onPremisesSyncEnabled === true,
          isAssignableToRole: group.isAssignableToRole ?? undefined,
        }),
        verdict: verdict(group.displayName, findings, missing),
        findings,
        unavailable: missing,
        nestedIn: Object.values(parents),
        conditionalAccess: { included: usage.caIncluded, excluded: usage.caExcluded },
        intune: { included: usage.intuneIncluded, excluded: usage.intuneExcluded },
        licenses: (group.assignedLicenses ?? []).map((l) =>
          compact({
            sku: skus?.find((s) => s.skuId === l.skuId)?.skuPartNumber ?? l.skuId,
            disabledPlans: l.disabledPlans?.length || undefined,
          }),
        ),
        appAssignments: appRoles,
        team: isTeam
          ? isSettledError(sections.team)
            ? sections.team
            : { isArchived: team?.isArchived ?? null }
          : null,
      };
    },
  }),
];
