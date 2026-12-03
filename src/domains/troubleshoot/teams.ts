import { odata, seg } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { daysAgo, isSettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import type { GraphUser, ServicePlan } from '../entra/users.ts';
import { commands as healthCommands, type HealthIssue, ISSUE_SELECT } from '../health/index.ts';
import { type CallRecord, commands as callCommands, summarizeCallQuality } from '../teams/calls.ts';
import { commands as teamsCommands } from '../teams/index.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';
import { analyzeSignins, fetchSignins, signinFindings } from './signins.ts';

const SOURCES = [...entraCommands, ...teamsCommands, ...callCommands, ...healthCommands];
const TEAMS_SERVICE = 'Microsoft Teams';
/** Each call record is a separate expanded read; the newest few are enough to see a pattern. */
const MAX_CALLS = 5;
const USER_SELECT = 'id,displayName,userPrincipalName,mail,accountEnabled,userType,usageLocation,assignedLicenses';

/** The service plans that switch Teams itself on (commercial, government and free); add-ons are not listed. */
const TEAMS_PLANS: Record<string, true> = {
  TEAMS1: true,
  TEAMS_GOV: true,
  TEAMS_GCCHIGH: true,
  TEAMS_AR_GCCHIGH: true,
  TEAMS_AR_DOD: true,
  TEAMS_FREE: true,
};

interface LicenseDetail {
  skuId: string;
  skuPartNumber?: string;
  servicePlans: ServicePlan[];
}

interface Presence {
  availability?: string | null;
  activity?: string | null;
}

export interface TeamsPlan {
  sku: string;
  plan: string;
  status: string | null;
}

export interface CallQualityRow {
  id: string;
  startDateTime: string | null;
  verdict: 'poor' | 'ok' | 'no media data' | 'not in call';
  poorReasons: string[];
  connectionTypes: string[];
  minWifiSignalStrength: number | null;
  failures: number;
}

export interface CallQuality {
  callsInWindow: number;
  inspected: CallQualityRow[];
}

export function teamsPlans(details: LicenseDetail[]): TeamsPlan[] {
  return details.flatMap((d) =>
    d.servicePlans
      .filter((p) => TEAMS_PLANS[p.servicePlanName])
      .map((p) => ({ sku: d.skuPartNumber ?? d.skuId, plan: p.servicePlanName, status: p.provisioningStatus ?? null })),
  );
}

export function licenceFindings(user: GraphUser, plans: TeamsPlan[] | null): Finding[] {
  const upn = shellQuote(user.userPrincipalName);
  const findings: Finding[] = [];
  if (user.accountEnabled === false) {
    findings.push({
      severity: 'high',
      area: 'account',
      issue: 'Account is disabled',
      detail: 'Teams sign-in fails until it is re-enabled.',
      next: `tenantctl entra users enable ${upn}`,
    });
  }
  if (!user.usageLocation) {
    findings.push({
      severity: 'medium',
      area: 'licenses',
      issue: 'Usage location is not set',
      detail: 'Licences (and Teams Phone numbers) cannot be assigned until it is.',
      next: `tenantctl troubleshoot license ${upn}`,
    });
  }
  if (!plans) return findings;
  const active = plans.filter((p) => p.status === 'Success');
  if (active.length) return findings;
  if (!plans.length) {
    findings.push({
      severity: 'high',
      area: 'licenses',
      issue: 'No licence includes Teams',
      detail: 'None of the assigned licences has a Teams service plan (TEAMS1). Assign one that does.',
      next: `tenantctl troubleshoot license ${upn}`,
    });
  } else if (plans.every((p) => p.status === 'Disabled')) {
    findings.push({
      severity: 'high',
      area: 'licenses',
      issue: 'Teams is switched off in the user’s licence',
      detail: `${plans.map((p) => `${p.plan} in ${p.sku}`).join(', ')} is disabled. Re-enable the plan on the licence assignment.`,
      next: `tenantctl entra users licenses ${upn}`,
    });
  } else {
    findings.push({
      severity: 'medium',
      area: 'licenses',
      issue: `Teams service plan is not ready (${plans.map((p) => p.status).join(', ')})`,
      detail: 'A newly assigned licence can take up to 24 hours before Teams works for the user.',
      next: `tenantctl entra users licenses ${upn}`,
    });
  }
  return findings;
}

export function callFindings(quality: CallQuality): Finding[] {
  const poor = quality.inspected.filter((c) => c.verdict === 'poor');
  const failed = quality.inspected.filter((c) => c.failures > 0);
  const findings: Finding[] = [];
  if (poor.length) {
    const reasons = [...new Set(poor.flatMap((c) => c.poorReasons))];
    const connections = [...new Set(poor.flatMap((c) => c.connectionTypes))];
    const signals = poor.flatMap((c) => (c.minWifiSignalStrength === null ? [] : [c.minWifiSignalStrength]));
    const weakWifi = signals.length && Math.min(...signals) < 50;
    findings.push({
      severity: poor.length * 2 >= quality.inspected.length ? 'high' : 'medium',
      area: 'call quality',
      issue: `${poor.length} of the last ${quality.inspected.length} calls had poor audio or video`,
      detail:
        `Problems: ${reasons.join(', ') || 'unspecified'}; connection: ${connections.join(', ') || 'unknown'}.` +
        (weakWifi
          ? ` Weakest Wi-Fi signal ${Math.min(...signals)}%: try a wired connection or move closer to the access point.`
          : ''),
      next: `tenantctl teams calls get ${(poor[0] as CallQualityRow).id}`,
    });
  }
  if (failed.length) {
    findings.push({
      severity: 'medium',
      area: 'call quality',
      issue: `${failed.length} of the last ${quality.inspected.length} calls failed to connect or dropped`,
      next: `tenantctl teams calls get ${(failed[0] as CallQualityRow).id}`,
    });
  }
  return findings;
}

export function healthFindings(issues: HealthIssue[]): Finding[] {
  return issues.map((issue) => ({
    severity: issue.classification === 'incident' ? 'high' : 'low',
    area: 'service health',
    issue: `Microsoft Teams ${issue.classification}: ${issue.title}`,
    detail:
      `${issue.impactDescription ?? ''} Status ${issue.status}, since ${issue.startDateTime ?? 'unknown'}.`.trim(),
    next: `tenantctl health issue ${issue.id}`,
  }));
}

/**
 * The user's own quality in their newest calls, using the same per-participant summary as `teams calls get`.
 * Call records need app-only auth (CallRecords.Read.All); under delegated sign-in this section is unavailable.
 */
async function recentCallQuality(ctx: Context, userId: string, days: number): Promise<CallQuality> {
  const { items } = await ctx.graph.list<CallRecord>('/communications/callRecords', {
    query: { $filter: `startDateTime ge ${daysAgo(days)} and participants_v2/any(p:p/id eq ${odata(userId)})` },
    limit: 200,
    pageSize: false,
  });
  const newest = [...items]
    .sort((a, b) => (b.startDateTime ?? '').localeCompare(a.startDateTime ?? ''))
    .slice(0, MAX_CALLS);
  const inspected = await Promise.all(
    newest.map(async (call): Promise<CallQualityRow> => {
      const record = await ctx.graph.get<CallRecord>(`/communications/callRecords/${seg(call.id)}`, {
        query: { $expand: 'sessions($expand=segments)' },
      });
      const { participants, failures } = summarizeCallQuality(record.sessions ?? []);
      const mine = participants.find((p) => p.id === userId);
      return {
        id: call.id,
        startDateTime: call.startDateTime ?? null,
        verdict: mine?.verdict ?? 'not in call',
        poorReasons: mine?.poorReasons ?? [],
        connectionTypes: mine?.connectionTypes ?? [],
        minWifiSignalStrength: mine?.minWifiSignalStrength ?? null,
        failures: failures.length,
      };
    }),
  );
  return { callsInWindow: items.length, inspected };
}

async function teamCount(ctx: Context, userId: string): Promise<number> {
  // joinedTeams accepts no OData query options.
  const { items } = await ctx.graph.list<{ id: string }>(`/users/${seg(userId)}/joinedTeams`, {
    limit: Number.POSITIVE_INFINITY,
    pageSize: false,
  });
  return items.length;
}

async function licenseDetails(ctx: Context, userId: string): Promise<LicenseDetail[]> {
  const { items } = await ctx.graph.list<LicenseDetail>(`/users/${seg(userId)}/licenseDetails`, {
    limit: Number.POSITIVE_INFINITY,
    pageSize: false,
  });
  return items;
}

async function activeTeamsIssues(ctx: Context): Promise<HealthIssue[]> {
  const { items } = await ctx.graph.list<HealthIssue>('/admin/serviceAnnouncement/issues', {
    query: { $filter: `service eq ${odata(TEAMS_SERVICE)} and isResolved eq false`, $select: ISSUE_SELECT },
    limit: 50,
  });
  return items;
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'teams',
    summary: 'Why Teams does not work for a user: licence, account, sign-ins, call quality, presence, outages',
    description:
      'Use for "Teams won\'t load / sign in", "calls are choppy" or "status is stuck". Checks the Teams service ' +
      "plan (TEAMS1) is present and enabled in the user's licences, usage location, account state, Teams " +
      'sign-in failures (grouped by error code), active Microsoft Teams incidents and advisories, presence, how ' +
      'many teams they are in, and their own audio/video quality in their newest calls (poor by Call Quality ' +
      'Dashboard rules). Call records need app-only auth (CallRecords.Read.All); with delegated sign-in ' +
      '`calls` is listed under `unavailable`.',
    examples: ['tenantctl troubleshoot teams jane@contoso.com', 'tenantctl troubleshoot teams "Jane Doe" --days 3'],
    args: [
      {
        name: 'user',
        type: 'string',
        required: true,
        positional: true,
        description: 'User UPN, email, display name, object id, or "me".',
      },
      { name: 'days', type: 'number', default: 7, description: 'Sign-ins and calls to analyze, in days (max 30).' },
    ],
    risk: 'read',
    permissions: permissionsOf(
      SOURCES,
      [
        'entra users get',
        'entra users licenses',
        'entra users signins',
        'teams user',
        'teams presence',
        'teams calls list',
        'teams calls get',
        'health issues',
      ],
      ['Global Reader', 'Teams Administrator', 'Reports Reader'],
    ),
    async run(ctx, args) {
      const user = (await resolveUser(ctx, args.user, USER_SELECT)) as GraphUser;
      const upn = user.userPrincipalName;
      const sections = await ctx.sections({
        licenses: licenseDetails(ctx, user.id),
        signins: fetchSignins(ctx, user.id, args.days, TEAMS_SERVICE),
        presence: ctx.graph.get<Presence>(`/users/${seg(user.id)}/presence`),
        teams: teamCount(ctx, user.id),
        serviceHealth: activeTeamsIssues(ctx),
        calls: recentCallQuality(ctx, user.id, args.days),
      });
      const plans = isSettledError(sections.licenses) ? null : teamsPlans(sections.licenses);
      const signins = isSettledError(sections.signins)
        ? sections.signins
        : analyzeSignins(sections.signins.items, args.days, sections.signins.truncated);
      const findings = sortFindings([
        ...licenceFindings(user, plans),
        ...(isSettledError(signins) ? [] : signinFindings(signins, upn)),
        ...(isSettledError(sections.serviceHealth) ? [] : healthFindings(sections.serviceHealth)),
        ...(isSettledError(sections.calls) ? [] : callFindings(sections.calls)),
      ]);
      if (!isSettledError(sections.presence) && sections.presence.availability === 'PresenceUnknown') {
        findings.push({
          severity: 'low',
          area: 'presence',
          issue: 'Presence is unknown',
          detail: 'No Teams client has reported in recently: the user is not signed in to Teams anywhere.',
        });
      }
      if (sections.teams === 0) {
        findings.push({ severity: 'info', area: 'teams', issue: 'Not a member of any team' });
      }
      if (!isSettledError(signins) && signins.total === 0) {
        findings.push({
          severity: 'info',
          area: 'sign-in',
          issue: `No Teams sign-ins in the last ${args.days} days`,
          detail: 'Either the user has not opened Teams, or attempts never reached Entra ID (wrong account).',
        });
      }
      const missing = unavailable(sections);
      return {
        user: { id: user.id, displayName: user.displayName, userPrincipalName: upn },
        verdict: verdict(upn, findings, missing),
        findings,
        unavailable: missing,
        teamsPlans: plans ?? sections.licenses,
        usageLocation: user.usageLocation ?? null,
        presence: isSettledError(sections.presence)
          ? sections.presence
          : { availability: sections.presence.availability ?? null, activity: sections.presence.activity ?? null },
        teamCount: sections.teams,
        serviceHealth: isSettledError(sections.serviceHealth)
          ? sections.serviceHealth
          : sections.serviceHealth.map((i) => ({
              id: i.id,
              title: i.title,
              classification: i.classification,
              status: i.status,
            })),
        signins,
        calls: sections.calls,
      };
    },
  }),
];
