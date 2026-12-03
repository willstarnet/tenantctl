import { seg } from '../../core/graph.ts';
import { LIST_ARGS } from '../../core/listing.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { attempt, isSettledError, shellQuote } from '../../core/util.ts';
import { roleNames } from '../entra/directory.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { permissionsOf, type Severity } from '../troubleshoot/findings.ts';
import {
  ALL,
  type Gap,
  gapsOf,
  type MfaStrength,
  mfaStrength,
  REGISTRATION_HINT,
  REGISTRATION_PATH,
  type RegistrationDetail,
  type ReportRow,
  reportList,
} from './common.ts';

export const GLOBAL_ADMIN = '62e90394-69f5-4237-9190-012177145e10';
/** Microsoft recommends at least two Global Administrators (one can be locked out) and fewer than five. */
const GA_MIN = 2;
const GA_MAX = 5;

/**
 * Used only when the beta role definitions (which carry Microsoft's own `isPrivileged` flag) cannot be read:
 * the roles that can change security settings, credentials or other admins.
 */
const PRIVILEGED_NAMES: Record<string, true> = {
  'Global Administrator': true,
  'Privileged Role Administrator': true,
  'Privileged Authentication Administrator': true,
  'Security Administrator': true,
  'User Administrator': true,
  'Exchange Administrator': true,
  'SharePoint Administrator': true,
  'Intune Administrator': true,
  'Application Administrator': true,
  'Cloud Application Administrator': true,
  'Conditional Access Administrator': true,
  'Authentication Administrator': true,
  'Helpdesk Administrator': true,
  'Password Administrator': true,
  'Hybrid Identity Administrator': true,
  'Cloud Device Administrator': true,
  'Domain Name Administrator': true,
  'Directory Writers': true,
  'External Identity Provider Administrator': true,
  'Partner Tier1 Support': true,
  'Partner Tier2 Support': true,
};

interface Principal {
  '@odata.type'?: string;
  id: string;
  displayName?: string | null;
  userPrincipalName?: string | null;
  appId?: string | null;
  accountEnabled?: boolean | null;
  userType?: string | null;
}

interface RoleInstance {
  principalId: string;
  roleDefinitionId: string;
  directoryScopeId?: string | null;
  principal?: Principal | null;
  /** Tenant the principal lives in: a partner's tenant for GDAP access. */
  principalOrganizationId?: string | null;
  assignmentType?: string | null;
  endDateTime?: string | null;
}

export type Assignment = 'permanent' | 'time-bound' | 'activated' | 'active' | 'eligible';

export interface Holding {
  role: string;
  roleId: string;
  principal: Principal;
  type: 'user' | 'group' | 'servicePrincipal' | 'other';
  assignment: Assignment;
  /** Group the role is held through, when the principal is a member of a role-assignable group. */
  via?: string;
  /** Held by a partner tenant's group through GDAP: the partner, not this tenant, decides who is in it. */
  partner?: boolean;
}

export interface RoleDefs {
  /** Role id/template id -> name, privileged roles only. */
  privileged: Record<string, string>;
}

function typeOf(p: Principal | null | undefined): Holding['type'] {
  const type = p?.['@odata.type']?.replace('#microsoft.graph.', '');
  return type === 'user' || type === 'group' || type === 'servicePrincipal' ? type : 'other';
}

async function privilegedRoles(ctx: Context): Promise<RoleDefs> {
  const privileged: Record<string, string> = {};
  try {
    const { items } = await ctx.graph.list<{
      id: string;
      templateId?: string | null;
      displayName: string;
      isPrivileged?: boolean | null;
    }>('/roleManagement/directory/roleDefinitions', {
      query: { $select: 'id,templateId,displayName,isPrivileged' },
      version: 'beta',
      limit: ALL,
      pageSize: false,
    });
    for (const d of items) {
      if (!d.isPrivileged) continue;
      privileged[d.id] = d.displayName;
      if (d.templateId) privileged[d.templateId] = d.displayName;
    }
  } catch {
    for (const [id, name] of Object.entries(await roleNames(ctx))) if (PRIVILEGED_NAMES[name]) privileged[id] = name;
  }
  return { privileged };
}

const key = (i: { principalId: string; roleDefinitionId: string; directoryScopeId?: string | null }) =>
  `${i.principalId}|${i.roleDefinitionId}|${i.directoryScopeId ?? '/'}`;

/**
 * Active assignments say who holds a role now; schedule instances say how: a permanent assignment, a
 * time-bound one, or a PIM activation. Without the schedules (no permission) every active row is just `active`.
 */
export function holdings(
  defs: RoleDefs,
  active: RoleInstance[],
  schedules: RoleInstance[] | null,
  eligible: RoleInstance[] | null,
  homeOrg: string | null = null,
): Holding[] {
  const how = new Map((schedules ?? []).map((s) => [key(s), s]));
  const out: Holding[] = [];
  for (const a of active) {
    const role = defs.privileged[a.roleDefinitionId];
    if (!role || !a.principal) continue;
    const s = how.get(key(a));
    const assignment: Assignment = !schedules
      ? 'active'
      : s?.assignmentType === 'Activated'
        ? 'activated'
        : s?.endDateTime
          ? 'time-bound'
          : 'permanent';
    const partner = Boolean(homeOrg && a.principalOrganizationId && a.principalOrganizationId !== homeOrg);
    out.push({
      role,
      roleId: a.roleDefinitionId,
      principal: a.principal,
      type: typeOf(a.principal),
      assignment,
      ...(partner ? { partner } : {}),
    });
  }
  for (const e of eligible ?? []) {
    const role = defs.privileged[e.roleDefinitionId];
    if (!role || !e.principal) continue;
    out.push({
      role,
      roleId: e.roleDefinitionId,
      principal: e.principal,
      type: typeOf(e.principal),
      assignment: 'eligible',
    });
  }
  return out;
}

/** Replace each group holding with one holding per member, so MFA and account checks reach the actual people. */
export function expandGroups(list: Holding[], members: Map<string, Principal[] | null>): Holding[] {
  return list.flatMap((h) => {
    if (h.type !== 'group' || h.partner) return [h];
    const people = members.get(h.principal.id);
    if (!people) return [h];
    const via = h.principal.displayName ?? h.principal.id;
    return people.map((p) => ({ ...h, principal: p, type: typeOf(p), via }));
  });
}

interface Problem {
  severity: Severity;
  issue: string;
  next: string;
}

export function holdingRow(h: Holding, mfa: MfaStrength | null, pim: boolean): ReportRow {
  const p = h.principal;
  const name = p.userPrincipalName ?? p.displayName ?? p.id;
  const rolesCmd = `tenantctl entra roles user ${shellQuote(name)}`;
  const problems: Problem[] = [];
  if (h.type === 'user') {
    if (p.userType === 'Guest') problems.push({ severity: 'high', issue: 'Guest account', next: rolesCmd });
    if (p.accountEnabled === false) problems.push({ severity: 'medium', issue: 'Disabled account', next: rolesCmd });
    if (mfa === 'none' && p.accountEnabled !== false) {
      problems.push({
        severity: 'high',
        issue: 'No MFA method registered',
        next: `tenantctl entra users tap ${shellQuote(name)}`,
      });
    }
    if (mfa === 'phone-only') {
      problems.push({
        severity: 'medium',
        issue: 'Only SMS/voice MFA',
        next: `tenantctl entra users auth-methods ${shellQuote(name)}`,
      });
    }
    if (h.assignment === 'permanent' && pim && !h.via) {
      problems.push({ severity: 'low', issue: 'Permanent assignment: make it eligible in PIM', next: rolesCmd });
    }
  } else if (h.type === 'servicePrincipal') {
    problems.push({
      severity: 'medium',
      issue: 'App holds a privileged role: anyone with its credentials has it too',
      next: `tenantctl entra apps get ${p.appId ?? p.id}`,
    });
  } else if (h.partner) {
    problems.push({
      severity: h.roleId === GLOBAL_ADMIN ? 'low' : 'info',
      issue: 'Partner access (GDAP): the partner tenant decides who is in this group',
      next: `tenantctl entra roles list --role ${shellQuote(h.role)}`,
    });
  } else if (h.type === 'group') {
    problems.push({ severity: 'low', issue: 'Could not list the group members', next: rolesCmd });
  }
  const rank: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };
  problems.sort((a, b) => rank[a.severity] - rank[b.severity]);
  const top = problems[0];
  return {
    severity: top?.severity ?? 'info',
    issue: top ? problems.map((x) => x.issue).join('; ') : 'No issue found',
    role: h.role,
    principal: name,
    principalType: h.partner ? 'partner' : h.type,
    assignment: h.assignment,
    via: h.via ?? null,
    mfa,
    accountEnabled: p.accountEnabled ?? null,
    next: top?.next ?? rolesCmd,
  };
}

/** People who can act as Global Administrator: directly, through a group, or by activating an eligible role. */
export function globalAdminCount(list: Holding[]): number {
  return new Set(list.filter((h) => h.roleId === GLOBAL_ADMIN && h.type === 'user').map((h) => h.principal.id)).size;
}

export function globalAdminRow(count: number): ReportRow | null {
  if (count >= GA_MIN && count <= GA_MAX) return null;
  return {
    severity: 'medium',
    issue:
      count < GA_MIN
        ? `Only ${count} Global Administrator${count === 1 ? '' : 's'}: keep at least ${GA_MIN} so one lockout cannot shut you out`
        : `${count} Global Administrators: Microsoft recommends fewer than ${GA_MAX}; use narrower roles`,
    role: 'Global Administrator',
    principal: null,
    principalType: null,
    assignment: null,
    via: null,
    mfa: null,
    accountEnabled: null,
    next: 'tenantctl entra roles list --role "Global Administrator"',
  };
}

const USER_FIELDS = 'id,displayName,userPrincipalName,accountEnabled,userType';

async function groupMembers(ctx: Context, groupIds: string[]): Promise<Map<string, Principal[] | null>> {
  const results = await ctx.graph.batch<{ value?: Principal[] }>(
    groupIds.map((id) => ({
      path: `/groups/${seg(id)}/transitiveMembers/microsoft.graph.user`,
      query: { $select: USER_FIELDS, $top: 999 },
    })),
  );
  return new Map(
    groupIds.map((id, i) => {
      const r = results[i];
      const members = r && !r.error ? (r.body.value ?? []) : null;
      return [id, members?.map((m) => ({ ...m, '@odata.type': '#microsoft.graph.user' })) ?? null];
    }),
  );
}

/** `$expand=principal` returns only default user properties, so account state and guest status are fetched. */
async function userDetails(ctx: Context, ids: string[]): Promise<Map<string, Principal>> {
  const results = await ctx.graph.batch<Principal>(
    ids.map((id) => ({ path: `/users/${seg(id)}`, query: { $select: USER_FIELDS } })),
  );
  const out = new Map<string, Principal>();
  results.forEach((r, i) => {
    if (r && !r.error) out.set(ids[i] as string, r.body);
  });
  return out;
}

async function registrations(ctx: Context, ids: string[]): Promise<Map<string, MfaStrength>> {
  const results = await ctx.graph.batch<RegistrationDetail>(
    ids.map((id) => ({ path: `${REGISTRATION_PATH}/${seg(id)}` })),
  );
  const failed = results.find((r) => r?.error);
  if (failed?.error && results.every((r) => r?.error)) throw failed.error;
  const out = new Map<string, MfaStrength>();
  results.forEach((r, i) => {
    if (r && !r.error) out.set(ids[i] as string, mfaStrength(r.body.methodsRegistered));
  });
  return out;
}

/** This tenant's id, to tell GDAP partner groups (which live in the partner's tenant) from local ones. */
async function homeOrganization(ctx: Context): Promise<string | null> {
  const { items } = await ctx.graph.list<{ id: string }>('/organization', {
    query: { $select: 'id' },
    limit: 1,
    pageSize: false,
  });
  return items[0]?.id ?? null;
}

const instances = (ctx: Context, path: string, expand: boolean) =>
  ctx.graph
    .list<RoleInstance>(path, { query: { $expand: expand ? 'principal' : undefined }, limit: ALL, pageSize: false })
    .then((r) => r.items);

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'report',
    name: 'admins',
    summary: 'Privileged role holders: permanent vs eligible, without MFA, guests, disabled accounts, apps',
    description:
      'Admin review in one list. Every privileged role holding (Microsoft\'s "privileged" flag) from active ' +
      'assignments and PIM eligibility, with roles held through role-assignable groups expanded to their ' +
      'members (`via`). `assignment` is permanent, time-bound, activated (PIM) or eligible. Flags guests and ' +
      'disabled accounts holding roles, admins without MFA (or SMS/voice only), permanent assignments when PIM is ' +
      'available, service principals with privileged roles, and a Global Administrator count under 2 or over 5. ' +
      'Break-glass accounts show as permanent by design. Eligibility needs Entra ID P2 (listed under ' +
      '`unavailable` otherwise); MFA status needs AuditLog.Read.All and P1/P2.',
    examples: ['tenantctl report admins', 'tenantctl report admins --all --csv'],
    args: [...LIST_ARGS],
    risk: 'read',
    // RoleManagement.Read.Directory also covers the assignment schedules, so no extra consent is needed.
    permissions: permissionsOf(
      entraCommands,
      ['entra roles list', 'entra roles user', 'entra users auth-methods', 'entra groups members'],
      ['Global Reader', 'Privileged Role Administrator'],
    ),
    async run(ctx, args) {
      const sections = await ctx.sections({
        roles: privilegedRoles(ctx),
        active: instances(ctx, '/roleManagement/directory/roleAssignments', true),
        schedules: instances(ctx, '/roleManagement/directory/roleAssignmentScheduleInstances', false),
        eligible: instances(ctx, '/roleManagement/directory/roleEligibilityScheduleInstances', true),
        org: homeOrganization(ctx),
      });
      const gaps: Gap[] = gapsOf(sections, { eligible: 'PIM eligibility needs Entra ID P2.' });
      if (isSettledError(sections.roles) || isSettledError(sections.active)) return reportList([], args, {}, gaps);
      const pim = !isSettledError(sections.eligible);
      const direct = holdings(
        sections.roles,
        sections.active,
        isSettledError(sections.schedules) ? null : sections.schedules,
        pim ? (sections.eligible as RoleInstance[]) : null,
        isSettledError(sections.org) ? null : sections.org,
      );
      const directUserIds = [...new Set(direct.filter((h) => h.type === 'user').map((h) => h.principal.id))];
      const detailLoad = attempt(userDetails(ctx, directUserIds));
      const groupIds = [...new Set(direct.filter((h) => h.type === 'group' && !h.partner).map((h) => h.principal.id))];
      const members = groupIds.length ? await groupMembers(ctx, groupIds) : new Map<string, Principal[] | null>();
      const expanded = expandGroups(direct, members);
      const userIds = [...new Set(expanded.filter((h) => h.type === 'user').map((h) => h.principal.id))];
      const [details, mfa] = await Promise.all([detailLoad, attempt(registrations(ctx, userIds))]);
      if (isSettledError(mfa)) {
        gaps.push({ section: 'mfa', error: { ...mfa.error, message: `${mfa.error.message} ${REGISTRATION_HINT}` } });
      }
      const merged = expanded.map((h) => {
        const known = !isSettledError(details) && h.type === 'user' ? details.get(h.principal.id) : undefined;
        return known ? { ...h, principal: { ...h.principal, ...known } } : h;
      });
      const rows = merged.map((h) =>
        holdingRow(h, isSettledError(mfa) ? null : (mfa.get(h.principal.id) ?? null), pim),
      );
      const globalAdmins = globalAdminCount(merged);
      const ga = globalAdminRow(globalAdmins);
      const distinct = (list: Holding[]) => new Set(list.map((h) => h.principal.id)).size;
      const users = merged.filter((h) => h.type === 'user');
      return reportList(
        ga ? [ga, ...rows] : rows,
        args,
        {
          holders: distinct(merged),
          assignments: rows.length,
          globalAdmins,
          permanent: rows.filter((r) => r.assignment === 'permanent').length,
          eligible: rows.filter((r) => r.assignment === 'eligible').length,
          withoutMfa: distinct(users.filter((h) => !isSettledError(mfa) && mfa.get(h.principal.id) === 'none')),
          guests: distinct(users.filter((h) => h.principal.userType === 'Guest')),
          disabled: distinct(users.filter((h) => h.principal.accountEnabled === false)),
          servicePrincipals: distinct(merged.filter((h) => h.type === 'servicePrincipal')),
          partnerGroups: distinct(merged.filter((h) => h.partner)),
          pim,
        },
        gaps,
      );
    },
  }),
];
