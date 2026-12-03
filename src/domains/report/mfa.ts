import { LIST_ARGS } from '../../core/listing.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { isSettledError, shellQuote } from '../../core/util.ts';
import { CA_STATE, type CaPolicy } from '../entra/directory.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import {
  ALL,
  type Gap,
  gapsOf,
  mfaStrength,
  REGISTRATION_HINT,
  REGISTRATION_PATH,
  type RegistrationDetail,
  type ReportRow,
  reportList,
} from './common.ts';

export interface MfaPolicy {
  name: string;
  state: string;
  allUsers: boolean;
  allApps: boolean;
}

export interface MfaEnforcement {
  /** null when the security defaults policy could not be read. */
  securityDefaults: boolean | null;
  policies: MfaPolicy[];
  /** What makes users do MFA: security defaults, an enforced Conditional Access policy, or nothing found. */
  requiredBy: 'security defaults' | 'conditional access' | 'none' | 'unknown';
}

/** Conditional Access policies whose grant controls ask for MFA (directly or through an authentication strength). */
export function mfaPolicies(policies: CaPolicy[]): MfaPolicy[] {
  return policies
    .filter(
      (p) => p.grantControls?.builtInControls?.includes('mfa') || Boolean(p.grantControls?.authenticationStrength),
    )
    .map((p) => ({
      name: p.displayName,
      state: CA_STATE[p.state] ?? p.state,
      allUsers: p.conditions?.users?.includeUsers?.includes('All') ?? false,
      allApps: p.conditions?.applications?.includeApplications?.includes('All') ?? false,
    }));
}

export function enforcement(securityDefaults: boolean | null, policies: MfaPolicy[] | null): MfaEnforcement {
  const enforced = (policies ?? []).filter((p) => p.state === 'enabled');
  const requiredBy = securityDefaults
    ? 'security defaults'
    : enforced.length
      ? 'conditional access'
      : securityDefaults === null || policies === null
        ? 'unknown'
        : 'none';
  return { securityDefaults, policies: policies ?? [], requiredBy };
}

function enforcementRows(e: MfaEnforcement): ReportRow[] {
  const base = { kind: 'tenant', user: null, admin: null, methods: null };
  if (e.requiredBy === 'none') {
    const reportOnly = e.policies.some((p) => p.state === 'report-only');
    return [
      {
        severity: 'high',
        issue: `Nothing requires MFA: security defaults are off and no enabled Conditional Access policy asks for it${reportOnly ? ' (some are report-only)' : ''}`,
        ...base,
        next: 'tenantctl entra ca list',
      },
    ];
  }
  if (e.requiredBy === 'conditional access' && !e.policies.some((p) => p.state === 'enabled' && p.allUsers)) {
    return [
      {
        severity: 'medium',
        issue: 'No enabled Conditional Access policy requires MFA for all users; only some users are covered',
        ...base,
        next: 'tenantctl entra ca list',
      },
    ];
  }
  return [];
}

/**
 * Users who can sign in with a password alone, or only with SMS/voice. Admins come first: a phished admin
 * password is a tenant takeover. Guests are left out (their MFA happens in their home tenant) and so are
 * disabled accounts.
 */
export function mfaRows(details: RegistrationDetail[], disabled: ReadonlySet<string>): ReportRow[] {
  const rows: ReportRow[] = [];
  for (const d of details) {
    if (disabled.has(d.id) || d.userType?.toLowerCase() === 'guest') continue;
    const strength = mfaStrength(d.methodsRegistered);
    if (strength === 'strong') continue;
    const upn = d.userPrincipalName ?? d.id;
    const admin = d.isAdmin === true;
    const who = admin ? 'Admin' : 'User';
    rows.push(
      strength === 'none'
        ? {
            severity: admin ? 'high' : 'medium',
            issue: `${who} has no MFA method registered`,
            kind: 'no-mfa',
            user: upn,
            admin,
            methods: (d.methodsRegistered ?? []).join(', ') || null,
            next: `tenantctl entra users tap ${shellQuote(upn)}`,
          }
        : {
            severity: admin ? 'medium' : 'low',
            issue: `${who} only has SMS/voice, which can be phished or SIM-swapped`,
            kind: 'phone-only',
            user: upn,
            admin,
            methods: (d.methodsRegistered ?? []).join(', '),
            next: `tenantctl entra users auth-methods ${shellQuote(upn)}`,
          },
    );
  }
  return rows.sort((a, b) => Number(b.admin) - Number(a.admin));
}

async function disabledUserIds(ctx: Context): Promise<Set<string>> {
  const { items } = await ctx.graph.list<{ id: string }>('/users', {
    query: { $filter: 'accountEnabled eq false', $select: 'id' },
    limit: ALL,
    pageSize: 999,
  });
  return new Set(items.map((u) => u.id));
}

async function registrationDetails(ctx: Context): Promise<RegistrationDetail[]> {
  return (await ctx.graph.list<RegistrationDetail>(REGISTRATION_PATH, { limit: ALL, pageSize: 999 })).items;
}

async function securityDefaultsOn(ctx: Context): Promise<boolean> {
  const policy = await ctx.graph.get<{ isEnabled?: boolean }>('/policies/identitySecurityDefaultsEnforcementPolicy');
  return policy.isEnabled === true;
}

async function caMfaPolicies(ctx: Context): Promise<MfaPolicy[]> {
  const { items } = await ctx.graph.list<CaPolicy>('/identity/conditionalAccess/policies', {
    limit: ALL,
    pageSize: false,
  });
  return mfaPolicies(items);
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'report',
    name: 'mfa-gaps',
    summary: 'Users without a strong MFA method (admins first), users on SMS/voice only, and whether MFA is enforced',
    description:
      'Answers "who can still sign in with just a password". From the MFA registration report: users with no ' +
      'MFA method (high for admins), and users whose only method is SMS/voice. `summary.enforcement` says whether ' +
      'security defaults or an enabled Conditional Access policy requires MFA (requiredBy: none is the worst ' +
      'case: registered methods are never asked for). Guests and disabled accounts are skipped. `next` issues a ' +
      'Temporary Access Pass so the user can register a method, or lists their methods. The registration report ' +
      'needs AuditLog.Read.All and Entra ID P1/P2 and is refreshed by Microsoft every few hours.',
    examples: ['tenantctl report mfa-gaps', 'tenantctl report mfa-gaps --all --csv'],
    args: [...LIST_ARGS],
    risk: 'read',
    permissions: permissionsOf(
      entraCommands,
      ['entra users list', 'entra users auth-methods', 'entra ca list', 'entra policies'],
      ['Global Reader', 'Reports Reader', 'Security Reader'],
    ),
    async run(ctx, args) {
      const sections = await ctx.sections({
        registration: registrationDetails(ctx),
        disabled: disabledUserIds(ctx),
        securityDefaults: securityDefaultsOn(ctx),
        conditionalAccess: caMfaPolicies(ctx),
      });
      const gaps: Gap[] = gapsOf(sections, { registration: REGISTRATION_HINT });
      const e = enforcement(
        isSettledError(sections.securityDefaults) ? null : sections.securityDefaults,
        isSettledError(sections.conditionalAccess) ? null : sections.conditionalAccess,
      );
      const users = isSettledError(sections.registration)
        ? []
        : mfaRows(sections.registration, isSettledError(sections.disabled) ? new Set() : sections.disabled);
      const checked = isSettledError(sections.registration) ? null : sections.registration;
      return reportList(
        [...enforcementRows(e), ...users],
        args,
        {
          enforcement: e,
          usersChecked: checked?.length ?? null,
          withoutMfa: users.filter((r) => r.kind === 'no-mfa').length,
          adminsWithoutMfa: users.filter((r) => r.kind === 'no-mfa' && r.admin).length,
          phoneOnly: users.filter((r) => r.kind === 'phone-only').length,
        },
        gaps,
      );
    },
  }),
];
