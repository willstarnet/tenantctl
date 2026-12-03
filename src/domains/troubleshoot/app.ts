import { odata, seg } from '../../core/graph.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, daysAgo, isSettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import {
  CA_STATE,
  type CaPolicy,
  type GraphApplication,
  resolveServicePrincipal,
  type ServicePrincipal,
  shapeServicePrincipal,
  SP_SELECT,
} from '../entra/directory.ts';
import { type DelegatedGrant, loadApplicationPermissions, loadDelegatedGrants } from '../entra/governance.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';
import { analyzeSignins, type RawSignIn } from './signins.ts';

const DAY_MS = 86_400_000;
const EXPIRY_WARNING_DAYS = 30;
const MAX_FAILURES = 500;
const ALL = Number.POSITIVE_INFINITY;

type AppServicePrincipal = ServicePrincipal & {
  preferredSingleSignOnMode?: string | null;
  /** On SAML apps the signing certificate lives here with usage `Sign` (v1.0 lacks the end-date shortcut). */
  keyCredentials?: { displayName?: string | null; usage?: string | null; endDateTime?: string | null }[];
};

interface AssignedPrincipal {
  principalId: string;
  principalType?: string | null;
  principalDisplayName?: string | null;
}

export interface Credential {
  type: 'secret' | 'certificate' | 'saml signing certificate';
  name: string | null;
  endDateTime: string;
  daysLeft: number;
}

/** Client secrets and certificates of the app registration, plus the SAML signing certificate of the enterprise app. */
export function credentialsOf(app: GraphApplication | null, sp: AppServicePrincipal, now = Date.now()): Credential[] {
  const daysLeft = (end: string) => Math.floor((Date.parse(end) - now) / DAY_MS);
  const creds: Credential[] = [];
  for (const c of app?.passwordCredentials ?? []) {
    if (c.endDateTime) {
      creds.push({
        type: 'secret',
        name: c.displayName ?? c.hint ?? null,
        endDateTime: c.endDateTime,
        daysLeft: daysLeft(c.endDateTime),
      });
    }
  }
  for (const c of app?.keyCredentials ?? []) {
    if (c.endDateTime) {
      creds.push({
        type: 'certificate',
        name: c.displayName ?? null,
        endDateTime: c.endDateTime,
        daysLeft: daysLeft(c.endDateTime),
      });
    }
  }
  if (sp.preferredSingleSignOnMode === 'saml') {
    for (const c of sp.keyCredentials ?? []) {
      if (c.usage !== 'Sign' || !c.endDateTime) continue;
      creds.push({
        type: 'saml signing certificate',
        name: c.displayName ?? null,
        endDateTime: c.endDateTime,
        daysLeft: daysLeft(c.endDateTime),
      });
    }
  }
  return creds.sort((a, b) => a.daysLeft - b.daysLeft);
}

/**
 * A credential only matters when nothing newer of the same kind replaces it: an app with one expired secret and one
 * valid secret is fine (the expired one is clutter); an app whose every secret expired is down.
 */
export function credentialFindings(creds: Credential[], appId: string): Finding[] {
  const findings: Finding[] = [];
  const next = `tenantctl entra apps expiring --days ${EXPIRY_WARNING_DAYS * 2}`;
  for (const type of ['secret', 'certificate', 'saml signing certificate'] as const) {
    const ofType = creds.filter((c) => c.type === type);
    if (!ofType.length) continue;
    const valid = ofType.filter((c) => c.daysLeft >= 0);
    const latest = valid.at(-1);
    if (!valid.length) {
      const last = ofType.at(-1) as Credential;
      findings.push({
        severity: 'high',
        area: 'credentials',
        issue: `Every ${type} of the app has expired`,
        detail: `The last one${last.name ? ` (${last.name})` : ''} expired ${-last.daysLeft} day(s) ago. Anything that signs in with it fails (AADSTS7000222). Create a new one and update the service that uses it.`,
        next,
      });
    } else if (latest && latest.daysLeft <= EXPIRY_WARNING_DAYS) {
      findings.push({
        severity: 'medium',
        area: 'credentials',
        issue: `The app's ${type} expires in ${latest.daysLeft} day(s)`,
        detail: `${latest.name ?? 'Unnamed'}, ends ${latest.endDateTime}. Add a new one and update the consuming service before then.`,
        next,
      });
    }
    const expired = ofType.length - valid.length;
    if (valid.length && expired) {
      findings.push({
        severity: 'info',
        area: 'credentials',
        issue: `${expired} expired ${type}${expired === 1 ? '' : 's'} still listed`,
        detail: 'A valid one exists; remove the expired ones to keep the app tidy.',
        next: `tenantctl entra apps get ${appId}`,
      });
    }
  }
  return findings;
}

export function assignmentFindings(sp: AppServicePrincipal, assigned: AssignedPrincipal[] | null): Finding[] {
  const findings: Finding[] = [];
  if (sp.accountEnabled === false) {
    findings.push({
      severity: 'high',
      area: 'app',
      issue: 'The enterprise app is disabled',
      detail: 'No one can sign in to it and it cannot get tokens (AADSTS7000112).',
      next: `tenantctl entra apps enable ${sp.id}`,
    });
  }
  if (sp.appRoleAssignmentRequired && assigned && !assigned.length) {
    findings.push({
      severity: 'high',
      area: 'assignment',
      issue: 'Assignment is required but no one is assigned',
      detail:
        'Every user sign-in fails with AADSTS50105. Assign users or groups to the app, or turn off "Assignment required".',
      next: `tenantctl entra apps get ${sp.id}`,
    });
  }
  return findings;
}

export interface FailureSummary {
  errorCode: number;
  name: string | null;
  meaning: string | null;
  action: string | null;
  count: number;
  users: number;
  exampleUsers: string[];
  lastSeen: string;
  failedPolicies: string[];
  /** Microsoft's lookup page, for codes this tool cannot explain. */
  lookup?: string;
}

/** Failed sign-ins across every user, grouped by error code with how many people each code hits. */
export function summarizeFailures(signins: RawSignIn[], days: number, truncated: boolean): FailureSummary[] {
  const analysis = analyzeSignins(signins, days, truncated);
  return analysis.failureGroups
    .filter((g) => !g.benign)
    .map((g) => {
      const users = [
        ...new Set(
          signins
            .filter((s) => s.status?.errorCode === g.errorCode)
            .map((s) => s.userPrincipalName)
            .filter((u): u is string => Boolean(u)),
        ),
      ];
      return {
        errorCode: g.errorCode,
        name: g.name,
        meaning: g.meaning,
        action: g.action,
        count: g.count,
        users: users.length,
        exampleUsers: users.slice(0, 5),
        lastSeen: g.lastSeen,
        failedPolicies: g.failedPolicies,
        ...(g.lookup ? { lookup: g.lookup } : {}),
      };
    })
    .sort((a, b) => b.count - a.count);
}

/**
 * Widespread failures are high. A code this tool cannot explain with only a handful of hits is usually a client
 * interrupt (re-auth, session expiry), so it ranks low until it spreads.
 */
export function failureFindings(failures: FailureSummary[], appId: string, days: number): Finding[] {
  return failures.map((f) => ({
    severity: f.users >= 3 || f.count >= 10 ? (f.meaning ? 'high' : 'medium') : f.meaning ? 'medium' : 'low',
    area: 'sign-in',
    issue:
      `${f.count} failed sign-in${f.count === 1 ? '' : 's'} by ${f.users} user${f.users === 1 ? '' : 's'} with ${f.errorCode} ${f.name ?? ''}`.trim(),
    detail: [
      f.meaning,
      f.failedPolicies.length ? `Blocked by: ${f.failedPolicies.join('; ')}` : null,
      f.exampleUsers.length ? `Users: ${f.exampleUsers.join(', ')}.` : null,
      f.action ? `Fix: ${f.action}` : null,
      f.lookup ? `Look up the code: ${f.lookup}` : null,
    ]
      .filter(Boolean)
      .join(' '),
    next: `tenantctl entra signins --app ${appId} --error-code ${f.errorCode} --days ${days}`,
  }));
}

export interface CaTargeting {
  targeting: { policy: string; state: string; grant: string | null }[];
  excluding: { policy: string; state: string }[];
  /** Policies on "All cloud apps" that do not exclude this app: they apply too. */
  allApps: number;
}

export function caTargeting(policies: CaPolicy[], appId: string): CaTargeting {
  const result: CaTargeting = { targeting: [], excluding: [], allApps: 0 };
  for (const p of policies) {
    const apps = p.conditions?.applications;
    const state = CA_STATE[p.state] ?? p.state;
    if (apps?.excludeApplications?.includes(appId)) {
      result.excluding.push({ policy: p.displayName, state });
    } else if (apps?.includeApplications?.includes(appId)) {
      const g = p.grantControls;
      const grant = g?.builtInControls?.length ? g.builtInControls.join(` ${g.operator ?? 'OR'} `) : null;
      result.targeting.push({ policy: p.displayName, state, grant });
    } else if (apps?.includeApplications?.includes('All') && p.state !== 'disabled') {
      result.allApps++;
    }
  }
  return result;
}

function caFindings(ca: CaTargeting): Finding[] {
  return ca.targeting
    .filter((t) => t.state === 'enabled')
    .map((t) => ({
      severity: t.grant?.includes('block') ? 'medium' : 'info',
      area: 'conditional access',
      issue: t.grant?.includes('block')
        ? `Conditional Access "${t.policy}" blocks this app`
        : `Conditional Access "${t.policy}" applies to this app${t.grant ? ` (requires ${t.grant})` : ''}`,
      next: `tenantctl entra ca get ${shellQuote(t.policy)}`,
    }));
}

function consentSummary(delegated: DelegatedGrant[], application: { resource: string; permission: string }[]) {
  return {
    applicationPermissions: application.map((a) => `${a.resource}: ${a.permission}`),
    delegatedAdminConsent: delegated
      .filter((g) => g.consent === 'admin')
      .map((g) => `${g.resource}: ${g.scopes.join(' ')}`),
    delegatedUserConsents: delegated.filter((g) => g.consent === 'user').length,
  };
}

async function registration(ctx: Context, appId: string): Promise<GraphApplication | null> {
  const { items } = await ctx.graph.list<GraphApplication>('/applications', {
    query: { $filter: `appId eq ${odata(appId)}`, $select: 'id,appId,displayName,passwordCredentials,keyCredentials' },
    limit: 1,
  });
  return items[0] ?? null;
}

async function assignedPrincipals(ctx: Context, spId: string): Promise<AssignedPrincipal[]> {
  const { items } = await ctx.graph.list<AssignedPrincipal>(`/servicePrincipals/${seg(spId)}/appRoleAssignedTo`, {
    query: { $select: 'principalId,principalType,principalDisplayName' },
    limit: ALL,
  });
  return items;
}

async function failedSignins(ctx: Context, appId: string, days: number) {
  return ctx.graph.list<RawSignIn>('/auditLogs/signIns', {
    query: {
      $filter: `appId eq ${odata(appId)} and createdDateTime ge ${daysAgo(days)} and status/errorCode ne 0`,
    },
    limit: MAX_FAILURES,
  });
}

async function caPolicies(ctx: Context): Promise<CaPolicy[]> {
  const { items } = await ctx.graph.list<CaPolicy>('/identity/conditionalAccess/policies', { limit: ALL });
  return items;
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'app',
    summary: 'Why an enterprise app fails: disabled, unassigned users, expired secrets, sign-in errors, CA policies',
    description:
      'Use for "nobody can sign in to <app>" or "the integration stopped working". Checks the enterprise app ' +
      '(service principal) is enabled, whether assignment is required and who is assigned, client secrets and ' +
      'certificates of its app registration and its SAML signing certificate (expired or expiring within 30 ' +
      'days), the permissions granted to it, failed sign-ins to it across all users grouped by error code ' +
      '(Entra ID P1), and the Conditional Access policies that name it. Accepts the app name, appId or object ' +
      'id. Credentials are only visible for apps registered in this tenant.',
    examples: [
      'tenantctl troubleshoot app "Salesforce"',
      'tenantctl troubleshoot app 00000000-1111-2222-3333-444444444444 --days 2',
    ],
    args: [
      { name: 'app', type: 'string', required: true, positional: true, description: 'App name, appId or object id.' },
      { name: 'days', type: 'number', default: 7, description: 'Sign-in failures to analyze, in days (max 30).' },
    ],
    risk: 'read',
    permissions: permissionsOf(
      entraCommands,
      ['entra apps get', 'entra apps expiring', 'entra apps consents', 'entra signins', 'entra ca list'],
      ['Global Reader', 'Cloud Application Administrator', 'Reports Reader'],
    ),
    async run(ctx, args) {
      const sp = (await resolveServicePrincipal(
        ctx,
        args.app,
        `${SP_SELECT},preferredSingleSignOnMode,keyCredentials`,
      )) as AppServicePrincipal;
      const sections = await ctx.sections({
        registration: registration(ctx, sp.appId),
        assigned: assignedPrincipals(ctx, sp.id),
        delegated: loadDelegatedGrants(ctx, sp.id),
        application: loadApplicationPermissions(ctx, sp.id),
        signins: failedSignins(ctx, sp.appId, args.days),
        conditionalAccess: caPolicies(ctx),
      });
      const creds = credentialsOf(isSettledError(sections.registration) ? null : sections.registration, sp);
      const assigned = isSettledError(sections.assigned) ? null : sections.assigned;
      const failures = isSettledError(sections.signins)
        ? sections.signins
        : summarizeFailures(sections.signins.items, args.days, sections.signins.truncated);
      const ca = isSettledError(sections.conditionalAccess)
        ? sections.conditionalAccess
        : caTargeting(sections.conditionalAccess, sp.appId);
      const findings = sortFindings([
        ...assignmentFindings(sp, assigned),
        ...credentialFindings(creds, sp.appId),
        ...(isSettledError(failures) ? [] : failureFindings(failures, sp.appId, args.days)),
        ...(isSettledError(ca) ? [] : caFindings(ca)),
      ]);
      if (sp.appRoleAssignmentRequired === false && sp.servicePrincipalType === 'Application') {
        findings.push({
          severity: 'info',
          area: 'assignment',
          issue: 'Any user in the tenant can sign in (assignment not required)',
        });
      }
      const missing = unavailable(sections);
      const name = sp.displayName;
      return {
        app: compact({ ...shapeServicePrincipal(sp), singleSignOn: sp.preferredSingleSignOnMode ?? undefined }),
        verdict: verdict(name, findings, missing),
        findings,
        unavailable: missing,
        credentials: isSettledError(sections.registration)
          ? sections.registration
          : creds.map((c) => ({ ...c, expired: c.daysLeft < 0 })),
        assigned: assigned
          ? {
              count: assigned.length,
              users: assigned.filter((a) => a.principalType === 'User').length,
              groups: assigned
                .filter((a) => a.principalType === 'Group')
                .map((a) => a.principalDisplayName ?? a.principalId),
            }
          : sections.assigned,
        permissions:
          isSettledError(sections.delegated) || isSettledError(sections.application)
            ? { delegated: sections.delegated, application: sections.application }
            : consentSummary(sections.delegated, sections.application),
        signinFailures: failures,
        conditionalAccess: ca,
      };
    },
  }),
];
