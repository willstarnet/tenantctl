import { CliError } from '../../core/errors.ts';
import { odata } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, isSettledError, type SettledError, shellQuote } from '../../core/util.ts';
import { type CaPolicy, CA_STATE, groupKind, shapeCaPolicy } from '../entra/directory.ts';
import { commands as entraCommands } from '../entra/index.ts';
import {
  type GraphUser,
  getAuthMethodsSummary,
  isDirectoryRole,
  isDynamic,
  isGroup,
  listMemberships,
  loadSkus,
  type MembershipObject,
  type SubscribedSku,
  uncopyableReason,
} from '../entra/users.ts';
import { type AssignmentScan, DEFAULT_MAX_ITEMS, scanAssignments, targetKind } from '../intune/assignments.ts';
import { DEVICE_SELECT, listDevices, primaryUserClause } from '../intune/common.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import {
  type Finding,
  permissionsOf,
  type Severity,
  sortFindings,
  unavailable,
  verdict,
} from '../troubleshoot/findings.ts';

/**
 * `compare users`: what differs between two people, framed as "why does it work for A but not for B". Every
 * section is read once per user (or once for both: SKUs, Conditional Access policies, the Intune assignment scan)
 * and degrades on its own, so a missing permission removes one comparison, not the report.
 */

const ALL = Number.POSITIVE_INFINITY;
const USER_SELECT =
  'id,displayName,userPrincipalName,mail,accountEnabled,userType,usageLocation,department,jobTitle,' +
  'onPremisesSyncEnabled,assignedLicenses,licenseAssignmentStates';

interface RoleRow {
  roleDefinitionId: string;
  directoryScopeId?: string | null;
  roleDefinition?: { displayName?: string; templateId?: string | null } | null;
}

/** An admin role a user holds, keyed by template id (what Conditional Access `includeRoles` lists). */
interface HeldRole {
  templateId: string;
  role: string;
  kind: 'active' | 'eligible';
  scope?: string;
}

async function roleRows(ctx: Context, path: string, userId: string): Promise<RoleRow[]> {
  const { items } = await ctx.graph.list<RoleRow>(path, {
    query: { $filter: `principalId eq ${odata(userId)}`, $expand: 'roleDefinition' },
    limit: ALL,
    pageSize: false,
  });
  return items;
}

function heldRoles(
  memberships: MembershipObject[] | null,
  active: RoleRow[] | null,
  eligible: RoleRow[] | null,
): Map<string, HeldRole> {
  const roles = new Map<string, HeldRole>();
  const add = (kind: HeldRole['kind'], row: RoleRow) => {
    const templateId = row.roleDefinition?.templateId ?? row.roleDefinitionId;
    if (roles.get(templateId)?.kind === 'active') return;
    const scope = row.directoryScopeId && row.directoryScopeId !== '/' ? row.directoryScopeId : undefined;
    roles.set(
      templateId,
      compact({ templateId, role: row.roleDefinition?.displayName ?? templateId, kind, scope }) as HeldRole,
    );
  };
  for (const row of active ?? []) add('active', row);
  // Roles held through a role-assignable group appear only as directoryRole memberships.
  for (const r of memberships ?? []) {
    if (isDirectoryRole(r) && r.roleTemplateId && roles.get(r.roleTemplateId)?.kind !== 'active') {
      roles.set(r.roleTemplateId, {
        templateId: r.roleTemplateId,
        role: r.displayName ?? r.roleTemplateId,
        kind: 'active',
      });
    }
  }
  for (const row of eligible ?? []) add('eligible', row);
  return roles;
}

interface HeldLicense {
  skuId: string;
  sku: string;
  assignedVia: string;
  /** A group that assigns it, when one does. */
  groupId?: string;
  disabledPlans: Set<string>;
}

function heldLicenses(
  user: GraphUser,
  skus: SubscribedSku[],
  groupNames: Map<string, string>,
): Map<string, HeldLicense> {
  const out = new Map<string, HeldLicense>();
  const states = user.licenseAssignmentStates ?? [];
  for (const license of user.assignedLicenses ?? []) {
    const mine = states.filter((s) => s.skuId === license.skuId);
    const via = mine.map((s) =>
      s.assignedByGroup ? `group "${groupNames.get(s.assignedByGroup) ?? s.assignedByGroup}"` : 'direct',
    );
    out.set(license.skuId, {
      skuId: license.skuId,
      sku: skus.find((s) => s.skuId === license.skuId)?.skuPartNumber ?? license.skuId,
      assignedVia: via.length ? [...new Set(via)].join(', ') : 'direct',
      groupId: via.includes('direct') ? undefined : (mine.find((s) => s.assignedByGroup)?.assignedByGroup ?? undefined),
      disabledPlans: new Set(license.disabledPlans),
    });
  }
  return out;
}

/** Everything known about one side; null where the section could not be read. */
interface Side {
  user: GraphUser;
  groups: Map<string, MembershipObject> | null;
  roles: Map<string, HeldRole> | null;
  licenses: Map<string, HeldLicense> | null;
  hasStrongMfa: boolean | null;
  devices: { total: number; compliant: number } | null;
}

/** Whether a Conditional Access policy targets a user, and through what. */
export interface Reach {
  applies: boolean;
  via?: string;
  excludedVia?: string;
}

type Who = Pick<Side, 'user' | 'groups' | 'roles'>;

function firstMatch(ids: string[] | undefined, names: Map<string, string>, label: string): string | undefined {
  const id = ids?.find((i) => names.has(i));
  return id ? `${label} "${names.get(id)}"` : undefined;
}

/**
 * Policy scope for one user. Only active roles count: an eligible PIM role is outside a policy's role scope until
 * it is activated.
 */
export function caReach(policy: CaPolicy, who: Who): Reach {
  const u = policy.conditions?.users ?? {};
  const guest = who.user.userType === 'Guest';
  const groups = new Map([...(who.groups ?? new Map()).values()].map((g) => [g.id, g.displayName ?? g.id]));
  const roles = new Map(
    [...(who.roles ?? new Map()).values()].filter((r) => r.kind === 'active').map((r) => [r.templateId, r.role]),
  );
  const via =
    (u.includeUsers?.includes(who.user.id) && 'directly') ||
    (u.includeUsers?.includes('All') && 'all users') ||
    (guest && (u.includeUsers?.includes('GuestsOrExternalUsers') || u.includeGuestsOrExternalUsers) && 'guests') ||
    firstMatch(u.includeGroups, groups, 'group') ||
    firstMatch(u.includeRoles, roles, 'role');
  const excludedVia =
    (u.excludeUsers?.includes(who.user.id) && 'directly') ||
    (guest && (u.excludeUsers?.includes('GuestsOrExternalUsers') || u.excludeGuestsOrExternalUsers) && 'guests') ||
    firstMatch(u.excludeGroups, groups, 'group') ||
    firstMatch(u.excludeRoles, roles, 'role');
  return compact({
    applies: Boolean(via) && !excludedVia,
    via: via || undefined,
    excludedVia: excludedVia || undefined,
  }) as Reach;
}

interface IntuneHit {
  kind: string;
  id: string;
  name: string;
  intent?: string;
  via: string;
  /** The group that carries it, when it reaches the user through one. */
  groupId?: string;
}

/** Apps and policies that reach the user through a group they are in (all-users targets are the same for both). */
function intuneReach(scan: AssignmentScan, groups: Map<string, MembershipObject>): Map<string, IntuneHit> {
  const out = new Map<string, IntuneHit>();
  for (const { item, assignments } of scan.results) {
    let hit: IntuneHit | undefined;
    let excluded = false;
    for (const assignment of assignments) {
      const target = assignment.target ?? {};
      const groupId = typeof target.groupId === 'string' ? target.groupId : null;
      if (!groupId || !groups.has(groupId)) continue;
      const kind = targetKind(target);
      if (kind === 'exclude' || assignment.intent === 'remove') excluded = true;
      else if (kind === 'group' && !hit) {
        hit = compact({
          kind: item.kind,
          id: item.id,
          name: item.name,
          intent: assignment.intent ?? undefined,
          via: `group "${groups.get(groupId)?.displayName ?? groupId}"`,
          groupId,
        }) as IntuneHit;
      }
    }
    if (hit && !excluded) out.set(`${item.kind}:${item.id}`, hit);
  }
  return out;
}

function minus<K, V>(a: Map<K, V> | null, b: Map<K, V> | null): V[] | undefined {
  if (!a || !b) return undefined;
  return [...a].filter(([key]) => !b.has(key)).map(([, value]) => value);
}

function shared<K, V>(a: Map<K, V> | null, b: Map<K, V> | null): number | undefined {
  if (!a || !b) return undefined;
  return [...a.keys()].filter((key) => b.has(key)).length;
}

/** Service plans `have` gets in a SKU both hold, which are switched off for `lack`. */
function planGaps(have: Side, lack: Side, skus: SubscribedSku[]) {
  if (!have.licenses || !lack.licenses) return undefined;
  const gaps: { sku: string; skuId: string; plans: string[] }[] = [];
  for (const [skuId, license] of have.licenses) {
    const other = lack.licenses.get(skuId);
    if (!other) continue;
    const off = [...other.disabledPlans].filter((p) => !license.disabledPlans.has(p));
    if (!off.length) continue;
    const plans = skus.find((s) => s.skuId === skuId)?.servicePlans ?? [];
    gaps.push({
      sku: license.sku,
      skuId,
      plans: off.map((id) => plans.find((p) => p.servicePlanId === id)?.servicePlanName ?? id),
    });
  }
  return gaps;
}

interface CaDiff {
  id: string;
  name: string;
  state: string;
  grant: string | null;
  via?: string;
  /** Why it does not reach the other user. */
  other: string;
}

function caOnly(policies: CaPolicy[] | null, have: Side, lack: Side): CaDiff[] | undefined {
  if (!policies || !have.groups || !lack.groups) return undefined;
  const out: CaDiff[] = [];
  for (const policy of policies) {
    if (policy.state === 'disabled') continue;
    const mine = caReach(policy, have);
    const theirs = caReach(policy, lack);
    if (!mine.applies || theirs.applies) continue;
    out.push(
      compact({
        id: policy.id,
        name: policy.displayName,
        state: CA_STATE[policy.state] ?? policy.state,
        grant: shapeCaPolicy(policy).grant ?? null,
        via: mine.via,
        other: theirs.excludedVia ? `excluded via ${theirs.excludedVia}` : 'not in scope',
      }) as CaDiff,
    );
  }
  return out;
}

function sameCa(policies: CaPolicy[] | null, a: Side, b: Side): number | undefined {
  if (!policies || !a.groups || !b.groups) return undefined;
  return policies.filter((p) => p.state !== 'disabled' && caReach(p, a).applies && caReach(p, b).applies).length;
}

function groupSummary(g: MembershipObject) {
  const type = groupKind({
    groupTypes: g.groupTypes,
    mailEnabled: g.mailEnabled ?? false,
    securityEnabled: g.securityEnabled ?? false,
  });
  return { id: g.id, displayName: g.displayName ?? g.id, type, dynamic: isDynamic(g) };
}

interface Gaps {
  groups?: MembershipObject[];
  licenses?: HeldLicense[];
  servicePlans?: { sku: string; skuId: string; plans: string[] }[];
  roles?: HeldRole[];
  conditionalAccess?: CaDiff[];
  intune?: IntuneHit[];
}

function shapeGaps(gaps: Gaps) {
  return compact({
    groups: gaps.groups?.map(groupSummary),
    licenses: gaps.licenses?.map((l) => ({ sku: l.sku, skuId: l.skuId, assignedVia: l.assignedVia })),
    servicePlans: gaps.servicePlans,
    roles: gaps.roles,
    conditionalAccess: gaps.conditionalAccess,
    intune: gaps.intune?.map(({ groupId: _, ...hit }) => hit),
  });
}

/** Cap severity for the reverse direction: the report explains B's problem, with A as the working reference. */
function soften(findings: Finding[]): Finding[] {
  const lower: Record<Severity, Severity> = { high: 'low', medium: 'low', low: 'info', info: 'info' };
  return findings.map((f) => ({ ...f, severity: lower[f.severity] }));
}

/**
 * Differences that leave `lack` without something `have` has. Phrased about `lack`; `next` acts on `lack`.
 */
export function gapFindings(have: Side, lack: Side, gaps: Gaps): Finding[] {
  const h = have.user.userPrincipalName;
  const l = lack.user.userPrincipalName;
  const qh = shellQuote(h);
  const ql = shellQuote(l);
  const clone = `tenantctl entra users clone-access --from ${qh} --to ${ql} --dry-run`;
  const findings: Finding[] = [];
  const groupNext = (groupId: string | undefined, label: string) => {
    const group = groupId ? have.groups?.get(groupId) : undefined;
    if (group && !uncopyableReason(group)) {
      return `tenantctl entra groups add-member ${shellQuote(group.displayName ?? group.id)} ${ql} --dry-run`;
    }
    return group ? `tenantctl entra groups get ${shellQuote(group.id)}` : label;
  };

  if (lack.user.accountEnabled === false && have.user.accountEnabled !== false) {
    findings.push({
      severity: 'high',
      area: 'account',
      issue: `${l} is disabled`,
      detail: 'Every sign-in fails until the account is enabled.',
      next: `tenantctl entra users enable ${ql}`,
    });
  }
  if (!lack.user.usageLocation && have.user.usageLocation) {
    findings.push({
      severity: 'medium',
      area: 'licenses',
      issue: `${l} has no usage location (${h}: ${have.user.usageLocation})`,
      detail: 'Licenses, direct or through a group, cannot be assigned without one.',
      next: `tenantctl entra users update ${ql} --usage-location ${shellQuote(have.user.usageLocation)}`,
    });
  }
  for (const license of gaps.licenses ?? []) {
    findings.push({
      severity: 'high',
      area: 'licenses',
      issue: `${l} lacks license ${license.sku}`,
      detail: `${h} has it (${license.assignedVia}). Without it the apps and services in that SKU are unavailable.`,
      next: license.groupId ? groupNext(license.groupId, `tenantctl entra users licenses ${qh}`) : clone,
    });
  }
  for (const gap of gaps.servicePlans ?? []) {
    findings.push({
      severity: 'medium',
      area: 'licenses',
      issue: `${gap.plans.join(', ')} switched off for ${l} in ${gap.sku}`,
      detail: `${h} has these service plans enabled in the same SKU.`,
      next: `tenantctl entra users licenses ${ql}`,
    });
  }
  for (const policy of gaps.conditionalAccess ?? []) {
    const blocks = policy.grant === 'block';
    findings.push({
      severity: blocks ? 'high' : 'medium',
      area: 'conditional-access',
      issue: `Conditional Access "${policy.name}" ${blocks ? 'blocks' : 'applies to'} ${l} but not ${h}`,
      detail:
        `Reaches ${l} via ${policy.via}; ${h} is ${policy.other}.` +
        `${policy.grant && !blocks ? ` Requires ${policy.grant}.` : ''}${policy.state === 'report-only' ? ' Report-only: logged, not enforced.' : ''}`,
      next: `tenantctl entra ca get ${shellQuote(policy.id)}`,
    });
  }
  const weak: IntuneHit[] = [];
  for (const hit of gaps.intune ?? []) {
    if (!((hit.kind === 'app' && hit.intent === 'required') || hit.kind === 'compliance')) {
      weak.push(hit);
      continue;
    }
    findings.push({
      severity: 'medium',
      area: 'intune',
      issue: `${hit.kind === 'app' ? 'App' : 'Compliance policy'} "${hit.name}"${hit.intent ? ` (${hit.intent})` : ''} reaches ${h} but not ${l}`,
      detail: `Assigned to ${hit.via}, which ${l} is not in.`,
      next: groupNext(hit.groupId, `tenantctl intune assignments ${shellQuote(hit.groupId ?? hit.name)}`),
    });
  }
  if (weak.length) {
    const vias = [...new Set(weak.map((w) => w.via))];
    findings.push({
      severity: 'low',
      area: 'intune',
      issue: `${weak.length} Intune app(s)/profile(s) reach ${h} but not ${l}`,
      detail: `${weak
        .slice(0, 5)
        .map((w) => `"${w.name}"`)
        .join(
          ', ',
        )}${weak.length > 5 ? ', ...' : ''}; through ${vias.slice(0, 3).join(', ')}${vias.length > 3 ? ', ...' : ''}.`,
      next: groupNext(weak[0]?.groupId, clone),
    });
  }
  const copyable = (gaps.groups ?? []).filter((g) => !uncopyableReason(g));
  if (copyable.length) {
    const names = copyable.slice(0, 5).map((g) => `"${g.displayName ?? g.id}"`);
    findings.push({
      severity: 'medium',
      area: 'groups',
      issue: `${l} is not in ${copyable.length} group(s) ${h} is in`,
      detail: `${names.join(', ')}${copyable.length > 5 ? ` and ${copyable.length - 5} more` : ''}. Groups gate app, site and Teams access.`,
      next: clone,
    });
  }
  const dynamic = (gaps.groups ?? []).filter(isDynamic);
  if (dynamic.length) {
    findings.push({
      severity: 'low',
      area: 'groups',
      issue: `${l} does not match the rule of ${dynamic.length} dynamic group(s) ${h} is in`,
      detail: `${dynamic.map((g) => `"${g.displayName ?? g.id}"`).join(', ')}: membership follows user attributes such as department.`,
      next: `tenantctl entra groups get ${shellQuote(dynamic[0]?.id ?? '')}`,
    });
  }
  const roles = gaps.roles ?? [];
  if (roles.length) {
    findings.push({
      severity: 'low',
      area: 'roles',
      issue: `${h} holds ${roles.length} admin role(s) ${l} does not`,
      detail: `${roles
        .slice(0, 6)
        .map((r) => `${r.role}${r.kind === 'eligible' ? ' (eligible)' : ''}`)
        .join(', ')}${roles.length > 6 ? ', ...' : ''}. Admin roles open admin portals and admin-only features.`,
      next: `tenantctl entra roles user ${ql}`,
    });
  }
  if (lack.hasStrongMfa === false && have.hasStrongMfa) {
    findings.push({
      severity: 'medium',
      area: 'mfa',
      issue: `${l} has no MFA method registered`,
      detail: 'Sign-ins that require MFA prompt for registration or fail.',
      next: `tenantctl entra users tap ${ql}`,
    });
  }
  if (lack.devices && have.devices && lack.devices.compliant === 0 && have.devices.compliant > 0) {
    findings.push({
      severity: 'low',
      area: 'devices',
      issue: `${l} has no compliant Intune device (${h} has ${have.devices.compliant})`,
      detail: 'Policies that require a compliant device block them.',
      next: `tenantctl intune devices list --user ${ql}`,
    });
  }
  if ((lack.user.userType ?? 'Member') !== (have.user.userType ?? 'Member')) {
    findings.push({
      severity: 'low',
      area: 'account',
      issue: `${l} is a ${lack.user.userType ?? 'Member'}, ${h} is a ${have.user.userType ?? 'Member'}`,
      detail: 'Guests get different defaults, Conditional Access scopes and app access.',
    });
  }
  return findings;
}

function summary(side: Side) {
  const u = side.user;
  return compact({
    id: u.id,
    displayName: u.displayName,
    userPrincipalName: u.userPrincipalName,
    accountEnabled: u.accountEnabled,
    userType: u.userType ?? null,
    usageLocation: u.usageLocation ?? null,
    department: u.department ?? undefined,
    jobTitle: u.jobTitle ?? undefined,
    isSynced: u.onPremisesSyncEnabled === true,
    hasStrongMfa: side.hasStrongMfa ?? undefined,
    managedDevices: side.devices ?? undefined,
    counts: compact({
      groups: side.groups?.size,
      licenses: side.licenses?.size,
      roles: side.roles?.size,
    }),
  });
}

const value = <T>(section: T): Exclude<T, SettledError> | null =>
  isSettledError(section) ? null : (section as Exclude<T, SettledError>);

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'compare',
    name: 'users',
    summary: 'What differs between two users: groups, licenses, roles, Conditional Access, Intune, account state',
    description:
      'Use for "it works for Jane but not for Bob": put the user it works for first. onlyA / onlyB list what one ' +
      'has and the other lacks: groups (transitive; dynamic marked), licenses and service plans switched off in a ' +
      'shared SKU, admin roles (active and PIM-eligible), Conditional Access policies that reach one and not the ' +
      'other (with how: directly, all users, group, role, and why not: excluded via a group or out of scope), and ' +
      'Intune apps/policies reaching one through a group. same counts what both share. findings rank the ' +
      'differences that usually explain the problem for B, each with the command to act on it (often ' +
      '`entra users clone-access ... --dry-run`); differences the other way round are kept at low/info. The ' +
      'Intune scan reads up to --max-items apps and policies; sections Graph refused or --budget cut off are in ' +
      '`unavailable`.',
    examples: [
      'tenantctl compare users jane@contoso.com bob@contoso.com',
      'tenantctl compare users "Jane Doe" "Bob Ray" --budget 20',
    ],
    args: [
      {
        name: 'a',
        type: 'string',
        required: true,
        positional: true,
        description: 'User it works for (UPN, name or id).',
      },
      { name: 'b', type: 'string', required: true, positional: true, description: 'User it does not work for.' },
      {
        name: 'maxItems',
        type: 'number',
        default: DEFAULT_MAX_ITEMS,
        description: 'Maximum Intune apps + policies to scan for assignments.',
      },
    ],
    risk: 'read',
    permissions: permissionsOf(
      [...entraCommands, ...intuneCommands],
      [
        'entra users get',
        'entra users groups',
        'entra users licenses',
        'entra users auth-methods',
        'entra roles user',
        'entra ca get',
        'intune assignments',
        'intune devices list',
      ],
      ['Global Reader'],
    ),
    async run(ctx, args) {
      const [userA, userB] = (await Promise.all([
        resolveUser(ctx, args.a, USER_SELECT),
        resolveUser(ctx, args.b, USER_SELECT),
      ])) as [GraphUser, GraphUser];
      if (userA.id === userB.id) throw new CliError('USAGE', 'Both arguments name the same user');
      const per = (user: GraphUser) => ({
        groups: listMemberships(ctx, user.id, true),
        activeRoles: roleRows(ctx, '/roleManagement/directory/roleAssignments', user.id),
        eligibleRoles: roleRows(ctx, '/roleManagement/directory/roleEligibilityScheduleInstances', user.id),
        mfa: getAuthMethodsSummary(ctx, user.id),
        devices: listDevices(ctx, [primaryUserClause(user)], 100, DEVICE_SELECT),
      });
      const a = per(userA);
      const b = per(userB);
      // Built outside the sections literal: its Promise<unknown> constraint would otherwise widen `.then` to unknown.
      const policyList = ctx.graph
        .list<CaPolicy>('/identity/conditionalAccess/policies', { limit: ALL })
        .then((r) => r.items);
      const sections = await ctx.sections({
        groupsA: a.groups,
        groupsB: b.groups,
        activeRolesA: a.activeRoles,
        activeRolesB: b.activeRoles,
        eligibleRolesA: a.eligibleRoles,
        eligibleRolesB: b.eligibleRoles,
        mfaA: a.mfa,
        mfaB: b.mfa,
        devicesA: a.devices,
        devicesB: b.devices,
        skus: loadSkus(ctx),
        conditionalAccess: policyList,
        intune: scanAssignments(ctx, args.maxItems),
      });
      const skus = value(sections.skus) ?? [];
      const side = (user: GraphUser, key: 'A' | 'B'): Side => {
        const memberships = value(sections[`groups${key}`]);
        const groups = memberships ? new Map(memberships.filter(isGroup).map((g) => [g.id, g])) : null;
        const groupNames = new Map([...(groups?.values() ?? [])].map((g) => [g.id, g.displayName ?? g.id]));
        const mfa = value(sections[`mfa${key}`]);
        const devices = value(sections[`devices${key}`]);
        const active = value(sections[`activeRoles${key}`]);
        return {
          user,
          groups,
          // Eligible roles need Entra ID P2; without it the active roles are still compared.
          roles: memberships || active ? heldRoles(memberships, active, value(sections[`eligibleRoles${key}`])) : null,
          licenses: isSettledError(sections.skus) ? null : heldLicenses(user, skus, groupNames),
          hasStrongMfa:
            mfa && 'hasStrongMethod' in mfa && typeof mfa.hasStrongMethod === 'boolean' ? mfa.hasStrongMethod : null,
          devices: devices
            ? {
                total: devices.items.length,
                compliant: devices.items.filter((d) => d.complianceState === 'compliant').length,
              }
            : null,
        };
      };
      const sideA = side(userA, 'A');
      const sideB = side(userB, 'B');
      const policies = value(sections.conditionalAccess);
      const scan = value(sections.intune);
      const intuneA = scan && sideA.groups ? intuneReach(scan, sideA.groups) : null;
      const intuneB = scan && sideB.groups ? intuneReach(scan, sideB.groups) : null;
      const gaps = (have: Side, lack: Side, haveIntune: typeof intuneA, lackIntune: typeof intuneA): Gaps => ({
        groups: minus(have.groups, lack.groups),
        licenses: minus(have.licenses, lack.licenses),
        servicePlans: planGaps(have, lack, skus),
        roles: minus(have.roles, lack.roles),
        conditionalAccess: caOnly(policies, have, lack),
        intune: minus(haveIntune, lackIntune),
      });
      const onlyA = gaps(sideA, sideB, intuneA, intuneB);
      const onlyB = gaps(sideB, sideA, intuneB, intuneA);
      // conditionalAccess in onlyX lists policies reaching X only; the finding is about the user it reaches.
      const findings = sortFindings([
        ...gapFindings(sideA, sideB, { ...onlyA, conditionalAccess: onlyB.conditionalAccess }),
        ...soften(gapFindings(sideB, sideA, { ...onlyB, conditionalAccess: onlyA.conditionalAccess })),
      ]);
      const missing = unavailable(sections);
      return {
        a: summary(sideA),
        b: summary(sideB),
        verdict: verdict(`${userB.userPrincipalName} compared with ${userA.userPrincipalName}`, findings, missing),
        findings,
        unavailable: missing,
        onlyA: shapeGaps(onlyA),
        onlyB: shapeGaps(onlyB),
        same: compact({
          groups: shared(sideA.groups, sideB.groups),
          licenses: shared(sideA.licenses, sideB.licenses),
          roles: shared(sideA.roles, sideB.roles),
          conditionalAccess: sameCa(policies, sideA, sideB),
          intune: shared(intuneA, intuneB),
        }),
        ...(scan?.truncated ? { intuneTruncated: true } : {}),
      };
    },
  }),
];
