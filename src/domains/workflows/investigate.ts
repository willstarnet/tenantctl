import { odata, seg } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { daysAgo, isGuid, isSettledError, shellQuote } from '../../core/util.ts';
import { alertsFromHunting, commands as defenderCommands, huntUserAlerts } from '../defender/index.ts';
import {
  type DirectoryAudit,
  type RiskDetection,
  type ServicePrincipal,
  shapeAudit,
  shapeRiskDetection,
  shapeServicePrincipal,
} from '../entra/directory.ts';
import { commands as entraCommands } from '../entra/index.ts';
import {
  commands as exchangeCommands,
  getInboxRules,
  getMailboxForwarding,
  isInternal,
  listTenantDomains,
  type MailboxForwarding,
  type ShapedInboxRule,
} from '../exchange/index.ts';
import {
  type Finding,
  permissionsOf,
  type Severity,
  sortFindings,
  unavailable,
  verdict,
} from '../troubleshoot/findings.ts';
import { fetchSignins, type RawSignIn } from '../troubleshoot/signins.ts';

/**
 * "Is this account compromised?" in one report: Identity Protection risk, sign-in anomalies, persistence an
 * attacker leaves behind (inbox rules, mailbox forwarding, new MFA methods, app consents) and Defender alerts.
 */

const SOURCES = [...entraCommands, ...exchangeCommands, ...defenderCommands];
const MAX_DAYS = 30;
/** Sign-ins newer than this are compared against the rest of the window ("new country", "new app"). */
const RECENT_HOURS = 48;
/** Fewer earlier successful sign-ins than this and "new" means nothing: everything is new. */
const MIN_BASELINE = 5;
/** Wrong-password attempts within GUESS_WINDOW_MS before a success that look like guessing, not typos. */
const GUESS_FAILURES = 5;
const GUESS_WINDOW_MS = 60 * 60_000;
const SPRAY_FAILURES = 10;
const SPRAY_IPS = 3;
/** Wrong password, and Smart Lockout after too many of them. */
const PASSWORD_CODES: Record<number, true> = { 50126: true, 50053: true };
/** Everything else counts as legacy authentication in Conditional Access, which cannot enforce MFA on it. */
const MODERN_CLIENTS: Record<string, true> = { Browser: true, 'Mobile Apps and Desktop clients': true };
const AUTH_METHOD_ACTIVITY =
  /security info|authentication method|authenticator|phone number|fido|passkey|temporary access pass/i;
const AUTH_METHOD_PROPERTY = /^StrongAuthentication/i;
const ROLE_ACTIVITY = /^add (eligible )?member to role/i;
const CONSENT_ACTIVITY = /^consent to application/i;
const PASSWORD_ACTIVITY = /(reset|change) (user )?password/i;
/** Delegated scopes that read or send mail, or read files: what illicit-consent apps ask for. */
const RISKY_SCOPE =
  /^(mail\.|mailboxsettings\.readwrite|files\.read|sites\.|notes\.|contacts\.read|directory\.|user\.readwrite|ews\.|full_access_as_user|imap\.|pop\.|smtp\.)/i;

const MAX_ALERT_FINDINGS = 5;

interface RiskyUser {
  riskLevel?: string | null;
  riskState?: string | null;
  riskDetail?: string | null;
  riskLastUpdatedDateTime?: string | null;
}

interface PermissionGrant {
  id: string;
  clientId: string;
  resourceId: string;
  scope?: string | null;
}

const place = (s: RawSignIn) => [s.location?.city, s.location?.countryOrRegion].filter(Boolean).join(', ') || null;
const succeeded = (s: RawSignIn) => (s.status?.errorCode ?? 0) === 0;

function distinct(values: (string | null | undefined)[], max = 10): string[] {
  return [...new Set(values.filter((v): v is string => Boolean(v)))].slice(0, max);
}

interface SigninBrief {
  time: string;
  app: string | null;
  ipAddress: string | null;
  location: string | null;
}

function brief(s: RawSignIn): SigninBrief {
  return {
    time: s.createdDateTime,
    app: s.appDisplayName ?? null,
    ipAddress: s.ipAddress ?? null,
    location: place(s),
  };
}

export interface SigninSignals {
  window: string;
  total: number;
  successes: number;
  failures: number;
  /** Successful sign-ins before the recent window; "new" is judged against these. */
  baselineSignins: number;
  countries: string[];
  newCountries: { country: string; firstSeen: string; ipAddresses: string[]; apps: string[] }[];
  newApps: string[];
  newIpAddresses: string[];
  riskySignins: (SigninBrief & { riskLevel: string })[];
  legacySignins: (SigninBrief & { clientApp: string })[];
  /** Successful sign-ins right after a burst of wrong passwords. */
  guessedThenSucceeded: (SigninBrief & { failuresBefore: number; failureIpAddresses: string[] })[];
  /** Many wrong passwords from several IPs (whether or not one got in). */
  spray: { failures: number; ipAddresses: string[] } | null;
  truncated: boolean;
}

/**
 * Takeover signals in a user's sign-ins: success after password guessing, risky or legacy-auth successes, and
 * countries/apps/IPs in the last RECENT_HOURS that the rest of the window never saw.
 */
export function signinSignals(signins: RawSignIn[], days: number, truncated: boolean, now = Date.now()): SigninSignals {
  const sorted = [...signins].sort((a, b) => a.createdDateTime.localeCompare(b.createdDateTime));
  const recentFrom = now - Math.min(RECENT_HOURS, days * 12) * 3_600_000;
  const isRecent = (s: RawSignIn) => Date.parse(s.createdDateTime) >= recentFrom;
  const successes = sorted.filter(succeeded);
  const baseline = successes.filter((s) => !isRecent(s));
  const recent = successes.filter(isRecent);
  const enough = baseline.length >= MIN_BASELINE;

  const knownCountries = new Set(baseline.map((s) => s.location?.countryOrRegion).filter(Boolean));
  const knownApps = new Set(baseline.map((s) => s.appDisplayName).filter(Boolean));
  const knownIps = new Set(baseline.map((s) => s.ipAddress).filter(Boolean));
  const newCountries = new Map<string, RawSignIn[]>();
  for (const s of recent) {
    const country = s.location?.countryOrRegion;
    if (!enough || !country || knownCountries.has(country)) continue;
    newCountries.set(country, [...(newCountries.get(country) ?? []), s]);
  }

  const passwordFailures = sorted.filter((s) => PASSWORD_CODES[s.status?.errorCode ?? 0]);
  const guessed: SigninSignals['guessedThenSucceeded'] = [];
  let consumed = 0;
  for (const s of successes) {
    const at = Date.parse(s.createdDateTime);
    const before = passwordFailures.filter((f) => {
      const t = Date.parse(f.createdDateTime);
      return t < at && t >= Math.max(at - GUESS_WINDOW_MS, consumed);
    });
    if (before.length < GUESS_FAILURES) continue;
    guessed.push({
      ...brief(s),
      failuresBefore: before.length,
      failureIpAddresses: distinct(before.map((f) => f.ipAddress)),
    });
    consumed = at;
  }
  const failureIps = distinct(
    passwordFailures.map((f) => f.ipAddress),
    Number.POSITIVE_INFINITY,
  );

  return {
    window: `last ${days} day${days === 1 ? '' : 's'}`,
    total: sorted.length,
    successes: successes.length,
    failures: sorted.length - successes.length,
    baselineSignins: baseline.length,
    countries: distinct(
      successes.map((s) => s.location?.countryOrRegion),
      Number.POSITIVE_INFINITY,
    ),
    newCountries: [...newCountries.entries()].map(([country, list]) => ({
      country,
      firstSeen: (list[0] as RawSignIn).createdDateTime,
      ipAddresses: distinct(list.map((s) => s.ipAddress)),
      apps: distinct(list.map((s) => s.appDisplayName)),
    })),
    newApps: enough ? distinct(recent.map((s) => s.appDisplayName).filter((app) => app && !knownApps.has(app))) : [],
    newIpAddresses: enough ? distinct(recent.map((s) => s.ipAddress).filter((ip) => ip && !knownIps.has(ip))) : [],
    riskySignins: successes
      .filter((s) => s.riskLevelDuringSignIn === 'medium' || s.riskLevelDuringSignIn === 'high')
      .map((s) => ({ ...brief(s), riskLevel: s.riskLevelDuringSignIn as string })),
    legacySignins: successes
      .filter((s) => s.clientAppUsed && !MODERN_CLIENTS[s.clientAppUsed])
      .map((s) => ({ ...brief(s), clientApp: s.clientAppUsed as string })),
    guessedThenSucceeded: guessed,
    spray:
      passwordFailures.length >= SPRAY_FAILURES && failureIps.length >= SPRAY_IPS
        ? { failures: passwordFailures.length, ipAddresses: failureIps.slice(0, 10) }
        : null,
    truncated,
  };
}

function signinFindings(signals: SigninSignals, upn: string, days: number): Finding[] {
  const findings: Finding[] = [];
  const contain = `tenantctl contain user ${shellQuote(upn)}`;
  const history = `tenantctl entra users signins ${shellQuote(upn)} --days ${days}`;
  for (const hit of signals.guessedThenSucceeded) {
    const newIp = hit.ipAddress !== null && signals.newIpAddresses.includes(hit.ipAddress);
    findings.push({
      severity: newIp || hit.failureIpAddresses.length >= SPRAY_IPS ? 'high' : 'medium',
      area: 'sign-in',
      issue: `${hit.failuresBefore} wrong passwords, then a successful sign-in from ${hit.ipAddress ?? 'an unknown IP'}${hit.location ? ` (${hit.location})` : ''}`,
      detail:
        `At ${hit.time} to ${hit.app ?? 'an app'}; failures came from ${hit.failureIpAddresses.join(', ') || 'unknown IPs'}. ` +
        'Password guessing that ends in a success is a classic takeover; ask the user whether it was them.',
      next: contain,
    });
  }
  if (signals.riskySignins.length) {
    const latest = signals.riskySignins.at(-1) as SigninSignals['riskySignins'][number];
    findings.push({
      severity: 'high',
      area: 'sign-in',
      issue: `${signals.riskySignins.length} successful sign-in${signals.riskySignins.length === 1 ? '' : 's'} rated risky by Entra ID Protection`,
      detail: `Latest: ${latest.riskLevel} risk at ${latest.time} from ${latest.ipAddress ?? 'unknown IP'}${latest.location ? ` (${latest.location})` : ''} to ${latest.app ?? 'an app'}.`,
      next: `tenantctl entra risk-detections --user ${shellQuote(upn)} --days ${days}`,
    });
  }
  for (const country of signals.newCountries) {
    findings.push({
      severity: 'medium',
      area: 'sign-in',
      issue: `Signed in from ${country.country}, not seen earlier in the window`,
      detail: `First at ${country.firstSeen} from ${country.ipAddresses.join(', ')} to ${country.apps.join(', ') || 'unknown apps'}. Travel, VPN or an attacker.`,
      next: history,
    });
  }
  if (signals.legacySignins.length) {
    const clients = distinct(signals.legacySignins.map((s) => s.clientApp));
    findings.push({
      severity: 'medium',
      area: 'sign-in',
      issue: `${signals.legacySignins.length} successful sign-in${signals.legacySignins.length === 1 ? '' : 's'} over legacy authentication (${clients.join(', ')})`,
      detail: 'Legacy protocols cannot do MFA, so a stolen password alone gets in. Block legacy authentication.',
      next: history,
    });
  }
  if (signals.spray && !signals.guessedThenSucceeded.length) {
    findings.push({
      severity: 'medium',
      area: 'sign-in',
      issue: `${signals.spray.failures} wrong-password attempts from ${signals.spray.ipAddresses.length}+ IPs`,
      detail: 'Someone is guessing this password; none of the guesses has worked so far. Make sure MFA is enforced.',
      next: `tenantctl entra risk-detections --user ${shellQuote(upn)} --days ${days}`,
    });
  }
  if (signals.newApps.length) {
    findings.push({
      severity: 'low',
      area: 'sign-in',
      issue: `First sign-in to ${signals.newApps.join(', ')} in the window`,
      next: history,
    });
  }
  if (signals.total > 0 && signals.baselineSignins < MIN_BASELINE) {
    findings.push({
      severity: 'info',
      area: 'sign-in',
      issue: 'Too little sign-in history to tell new countries or apps from usual ones',
      detail: `Only ${signals.baselineSignins} successful sign-ins before the last ${RECENT_HOURS} hours; try a longer --days.`,
    });
  }
  return findings;
}

function riskFindings(
  risky: RiskyUser | null,
  detections: RiskDetection[] | null,
  upn: string,
  days: number,
): Finding[] {
  const findings: Finding[] = [];
  if (risky?.riskState === 'atRisk' || risky?.riskState === 'confirmedCompromised') {
    const high =
      risky.riskState === 'confirmedCompromised' || risky.riskLevel === 'high' || risky.riskLevel === 'medium';
    findings.push({
      severity: high ? 'high' : 'medium',
      area: 'risk',
      issue: `Entra ID Protection rates the user ${risky.riskLevel ?? 'at'} risk (${risky.riskState})`,
      detail: `Risk detail: ${risky.riskDetail ?? 'none'}; updated ${risky.riskLastUpdatedDateTime ?? 'unknown'}.`,
      next: `tenantctl contain user ${shellQuote(upn)}`,
    });
  }
  const open = (detections ?? []).filter((d) => d.riskState !== 'remediated' && d.riskState !== 'dismissed');
  const byType = new Map<string, RiskDetection[]>();
  for (const d of open) {
    const type = d.riskEventType ?? 'unknown';
    byType.set(type, [...(byType.get(type) ?? []), d]);
  }
  for (const [type, list] of byType) {
    const levels = list.map((d) => d.riskLevel);
    const severity: Severity = levels.includes('high') ? 'high' : levels.includes('medium') ? 'medium' : 'low';
    const latest = list.reduce((a, b) => ((b.detectedDateTime ?? '') > (a.detectedDateTime ?? '') ? b : a));
    const where = [latest.location?.city, latest.location?.countryOrRegion].filter(Boolean).join(', ');
    findings.push({
      severity,
      area: 'risk',
      issue: `Risk detection ${type} (${list.length}x, ${distinct(levels).join('/') || 'unknown'} risk)`,
      detail: `Latest ${latest.detectedDateTime ?? 'unknown time'} from ${latest.ipAddress ?? 'unknown IP'}${where ? ` (${where})` : ''}.`,
      next: `tenantctl entra risk-detections --user ${shellQuote(upn)} --days ${days}`,
    });
  }
  return findings;
}

function describeEvent(a: DirectoryAudit): string {
  const by = a.initiatedBy?.user?.userPrincipalName || a.initiatedBy?.app?.displayName || 'unknown';
  const ip = a.initiatedBy?.user?.ipAddress;
  return `${a.activityDisplayName} by ${by} at ${a.activityDateTime}${ip ? ` from ${ip}` : ''}`;
}

/** Audit `modifiedProperties` carry the new value as a JSON string (`"\"Global Administrator\""`). */
function newValue(a: DirectoryAudit, property: string): string | null {
  for (const target of a.targetResources ?? []) {
    const found = target.modifiedProperties?.find((p) => p.displayName === property)?.newValue;
    if (found) return found.replace(/^"+|"+$/g, '') || null;
  }
  return null;
}

/** PIM logs one role assignment up to three times (request, completion, directory write): one per role is enough. */
function roleAssignments(raw: DirectoryAudit[]): { role: string; event: DirectoryAudit }[] {
  const byRole = new Map<string, DirectoryAudit>();
  for (const a of raw) {
    if (!ROLE_ACTIVITY.test(a.activityDisplayName) || /requested/i.test(a.activityDisplayName)) continue;
    const named = (a.targetResources ?? []).find((t) => t.type === 'Role')?.displayName;
    const role = (named && !isGuid(named) ? named : newValue(a, 'Role.DisplayName')) ?? 'an admin role';
    const kept = byRole.get(role);
    // Prefer the event that names the person who did it and why over the service's own write.
    if (!kept || (!kept.resultReason && a.resultReason)) byRole.set(role, a);
  }
  return [...byRole].map(([role, event]) => ({ role, event }));
}

function auditFindings(
  raw: DirectoryAudit[],
  userId: string,
  upn: string,
  days: number,
  grantedApps: ReadonlySet<string>,
): Finding[] {
  const findings: Finding[] = [];
  const targetsUser = (a: DirectoryAudit) => (a.targetResources ?? []).some((t) => t.id === userId);
  const authMethods = raw.filter(
    (a) =>
      targetsUser(a) &&
      (AUTH_METHOD_ACTIVITY.test(a.activityDisplayName) ||
        (a.targetResources ?? []).some((t) =>
          (t.modifiedProperties ?? []).some((p) => AUTH_METHOD_PROPERTY.test(p.displayName ?? '')),
        )),
  );
  if (authMethods.length) {
    findings.push({
      severity: 'medium',
      area: 'mfa',
      issue: `Authentication methods changed ${authMethods.length} time${authMethods.length === 1 ? '' : 's'}`,
      detail:
        `${authMethods.slice(0, 3).map(describeEvent).join('; ')}. ` +
        'Attackers register their own MFA method to keep access; confirm each change with the user.',
      next: `tenantctl entra users auth-methods ${shellQuote(upn)}`,
    });
  }
  for (const { role, event } of roleAssignments(raw.filter(targetsUser))) {
    findings.push({
      severity: 'high',
      area: 'roles',
      issue: `Added to ${role}`,
      detail: `${describeEvent(event)}${event.resultReason ? `; reason given: "${event.resultReason}"` : ''}.`,
      next: `tenantctl entra audit --target ${shellQuote(upn)} --category RoleManagement --days ${days}`,
    });
  }
  const consents = raw.filter((a) => !targetsUser(a) && CONSENT_ACTIVITY.test(a.activityDisplayName));
  const apps = distinct(consents.flatMap((a) => (a.targetResources ?? []).map((t) => t.displayName))).filter(
    (app) => !grantedApps.has(app),
  );
  if (apps.length) {
    findings.push({
      severity: 'low',
      area: 'apps',
      issue: `Consented to ${apps.join(', ')} in the window`,
      next: `tenantctl entra apps consents ${shellQuote(apps[0] as string)}`,
    });
  }
  const passwords = raw.filter((a) => targetsUser(a) && PASSWORD_ACTIVITY.test(a.activityDisplayName));
  if (passwords.length) {
    findings.push({
      severity: 'low',
      area: 'account',
      issue: `Password changed or reset ${passwords.length} time${passwords.length === 1 ? '' : 's'}`,
      detail: `${passwords.slice(0, 3).map(describeEvent).join('; ')}.`,
      next: `tenantctl entra audit --target ${shellQuote(upn)} --days ${days}`,
    });
  }
  return findings;
}

/** The publisher facts a consent review needs (a subset of the shaped service principal). */
interface ConsentApp {
  id?: string;
  appId?: string;
  displayName?: string;
  publisher?: string | null;
  publisherVerified?: boolean;
  isMicrosoftApp?: boolean;
}

export interface UserConsent {
  grantId: string;
  app: ConsentApp;
  resource: string;
  scopes: string[];
  riskyScopes: string[];
}

/** Delegated grants the user gave apps themselves (consentType Principal), with the app's publisher facts. */
async function userConsents(ctx: Context, userId: string): Promise<UserConsent[]> {
  const { items } = await ctx.graph.list<PermissionGrant>('/oauth2PermissionGrants', {
    query: { $filter: `principalId eq ${odata(userId)}` },
    limit: Number.POSITIVE_INFINITY,
    pageSize: false,
  });
  if (!items.length) return [];
  const ids = distinct(
    items.flatMap((g) => [g.clientId, g.resourceId]),
    Number.POSITIVE_INFINITY,
  );
  const found = await ctx.graph.post<{ value?: ServicePrincipal[] }>('/directoryObjects/getByIds', {
    ids,
    types: ['servicePrincipal'],
  });
  const byId = new Map((found?.value ?? []).map((sp) => [sp.id, sp]));
  return items.map((g) => {
    const client = byId.get(g.clientId);
    const scopes = (g.scope ?? '').split(' ').filter(Boolean);
    return {
      grantId: g.id,
      app: client ? shapeServicePrincipal(client) : { id: g.clientId },
      resource: byId.get(g.resourceId)?.displayName ?? g.resourceId,
      scopes,
      riskyScopes: scopes.filter((s) => RISKY_SCOPE.test(s)),
    };
  });
}

function consentFindings(consents: UserConsent[]): Finding[] {
  const findings: Finding[] = [];
  for (const consent of consents) {
    const app = consent.app;
    if (!consent.riskyScopes.length || app.isMicrosoftApp) continue;
    const verified = app.publisherVerified === true;
    findings.push({
      severity: verified ? 'low' : 'high',
      area: 'apps',
      issue: `Gave ${verified ? '' : 'unverified '}app "${app.displayName ?? app.id}" ${consent.riskyScopes.join(', ')}`,
      detail: verified
        ? `Publisher ${app.publisher}. Confirm the user meant to grant this.`
        : 'Illicit consent grants keep access to mail and files even after a password reset. Revoke it if the user ' +
          'does not recognise the app.',
      next: `tenantctl entra apps consents ${shellQuote(app.appId ?? app.id ?? '')}`,
    });
  }
  return findings;
}

interface ForwardingCheck extends MailboxForwarding {
  /** null when tenant domains could not be read. */
  forwardsExternally: boolean | null;
}

async function mailboxForwarding(
  ctx: Context,
  upn: string,
  domains: Promise<string[] | null>,
): Promise<ForwardingCheck> {
  const [forwarding, known] = await Promise.all([getMailboxForwarding(ctx, upn), domains]);
  const target = forwarding.forwardingSmtpAddress;
  return { ...forwarding, forwardsExternally: target ? (known ? !isInternal(target, known) : null) : false };
}

function mailboxFindings(rules: ShapedInboxRule[] | null, forwarding: ForwardingCheck | null, upn: string): Finding[] {
  const findings: Finding[] = [];
  const contain = `tenantctl contain user ${shellQuote(upn)}`;
  for (const rule of rules ?? []) {
    if (!rule.enabled) continue;
    const name = rule.name ?? rule.id;
    if (rule.suspicious || rule.forwardsExternally) {
      findings.push({
        severity: 'high',
        area: 'mailbox',
        issue: `Inbox rule "${name}" ${rule.forwardsExternally ? 'forwards mail outside the organization' : 'hides mail from the user'}`,
        detail: `${rule.reason ?? rule.actions.join(', ')}. Attackers add such rules after taking over a mailbox.`,
        next: contain,
      });
    } else if (rule.forwards) {
      findings.push({
        severity: 'low',
        area: 'mailbox',
        issue: `Inbox rule "${name}" forwards mail to ${rule.forwardTargets.join(', ')}`,
        next: `tenantctl exchange rules list ${shellQuote(upn)}`,
      });
    }
  }
  const target = forwarding?.forwardingSmtpAddress ?? forwarding?.forwardingAddress;
  if (forwarding && target) {
    const internal = forwarding.forwardsExternally === false;
    findings.push({
      severity: internal ? 'low' : 'high',
      area: 'mailbox',
      issue: `Mailbox forwards all mail to ${target}${forwarding.forwardsExternally ? ' (outside the organization)' : ''}`,
      detail: 'Set on the mailbox itself, not as an inbox rule: a favourite way to keep reading mail after a takeover.',
      next: internal ? `tenantctl exchange forwarding ${shellQuote(upn)}` : contain,
    });
  }
  return findings;
}

const ALERT_SEVERITY: Record<string, Severity> = { high: 'high', medium: 'medium', low: 'low', informational: 'info' };

/** The hunted-alert fields the findings read. */
interface HuntedAlert {
  alertId: string;
  title: unknown;
  severity: string | null;
  status: string | null;
  time: unknown;
}

function alertFindings(alerts: HuntedAlert[]): Finding[] {
  const open = alerts.filter((a) => a.status !== 'resolved');
  return open.slice(0, MAX_ALERT_FINDINGS).map((alert) => ({
    severity: ALERT_SEVERITY[String(alert.severity)] ?? 'medium',
    area: 'alerts',
    issue: `Defender alert: ${String(alert.title ?? 'untitled')}`,
    detail: `${String(alert.severity ?? 'unknown')} severity, ${alert.status ?? 'status unknown'}, at ${String(alert.time ?? 'unknown time')}${open.length > MAX_ALERT_FINDINGS ? `; ${open.length - MAX_ALERT_FINDINGS} more open alerts in \`alerts\`` : ''}.`,
    ...(alert.alertId ? { next: `tenantctl defender alerts get ${shellQuote(alert.alertId)}` } : {}),
  }));
}

/** Changes made to the user and the app consents the user gave, newest first. */
async function directoryAudits(ctx: Context, userId: string, days: number): Promise<DirectoryAudit[]> {
  const since = `activityDateTime ge ${daysAgo(days)}`;
  const load = (filter: string) =>
    ctx.graph
      .list<DirectoryAudit>('/auditLogs/directoryAudits', { query: { $filter: `${filter} and ${since}` }, limit: 200 })
      .then((r) => r.items);
  const [targeting, initiated] = await Promise.all([
    load(`targetResources/any(t:t/id eq ${odata(userId)})`),
    load(`initiatedBy/user/id eq ${odata(userId)} and startswith(activityDisplayName, 'Consent to application')`),
  ]);
  const byId = new Map([...targeting, ...initiated].map((a) => [a.id, a]));
  return [...byId.values()].sort((a, b) => b.activityDateTime.localeCompare(a.activityDateTime));
}

const USER_SELECT =
  'id,displayName,userPrincipalName,mail,accountEnabled,createdDateTime,lastPasswordChangeDateTime,onPremisesSyncEnabled';

interface InvestigatedUser {
  id: string;
  displayName: string;
  userPrincipalName: string;
  accountEnabled?: boolean;
  createdDateTime?: string | null;
  lastPasswordChangeDateTime?: string | null;
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'investigate',
    name: 'user',
    summary:
      'Is this account compromised? Risk, sign-in anomalies, mailbox rules and forwarding, MFA changes, app consents, alerts',
    description:
      'Start here for "was Jane hacked?", a phishing click, or odd mail sent from an account. Sections run in ' +
      'parallel and degrade on their own (`unavailable` lists what could not be checked: risk needs Entra ID P2, ' +
      "sign-in logs P1, another user's mailbox app-only auth, mailbox forwarding the Exchange bridge, alerts " +
      'Defender XDR). Sign-ins from the last 48 hours are compared with the rest of the window: new countries, ' +
      'new apps, wrong-password bursts that end in a success, risky and legacy-auth successes. Persistence checks: ' +
      'inbox rules that forward, delete or hide mail, mailbox-level forwarding, authentication methods added, ' +
      'admin roles granted, apps the user consented to with mail/file scopes. `findings` is ranked; strong takeover ' +
      'signs point at `tenantctl contain user <user>`.',
    examples: ['tenantctl investigate user jane@contoso.com', 'tenantctl investigate user "Jane Doe" --days 30'],
    args: [
      {
        name: 'user',
        type: 'string',
        required: true,
        positional: true,
        description: 'User UPN, email, display name, object id, or "me".',
      },
      { name: 'days', type: 'number', default: 14, description: `History to examine, in days (max ${MAX_DAYS}).` },
    ],
    risk: 'read',
    permissions: permissionsOf(
      SOURCES,
      [
        'entra users get',
        'entra users signins',
        'entra risky-users',
        'entra risk-detections',
        'entra audit',
        'entra apps consents',
        'exchange rules list',
        'exchange forwarding',
        'defender alerts for-user',
      ],
      ['Security Reader', 'Global Reader'],
    ),
    async run(ctx, args) {
      const days = Math.min(Math.max(Math.round(args.days), 1), MAX_DAYS);
      const user = (await resolveUser(ctx, args.user, USER_SELECT)) as InvestigatedUser;
      const upn = user.userPrincipalName;
      const domains = listTenantDomains(ctx).catch(() => null);
      const sections = await ctx.sections({
        riskyUser: ctx.graph.tryGet<RiskyUser>(`/identityProtection/riskyUsers/${seg(user.id)}`),
        riskDetections: ctx.graph
          .list<RiskDetection>('/identityProtection/riskDetections', {
            query: { $filter: `userId eq ${odata(user.id)} and detectedDateTime ge ${daysAgo(days)}` },
            limit: 100,
          })
          .then<RiskDetection[]>((r) => r.items),
        signins: fetchSignins(ctx, user.id, days),
        directoryAudits: directoryAudits(ctx, user.id, days),
        consents: userConsents(ctx, user.id),
        inboxRules: domains.then<ShapedInboxRule[]>((known) => getInboxRules(ctx, user.id, known)),
        mailboxForwarding: mailboxForwarding(ctx, upn, domains),
        alerts: huntUserAlerts(ctx, upn, days, 25).then<{ items: HuntedAlert[]; truncated: boolean }>(
          async ({ rows, truncated }) => ({ items: await alertsFromHunting(ctx, rows), truncated }),
        ),
      });

      const value = <T>(section: T) => (isSettledError(section) ? null : (section as Exclude<T, { error: unknown }>));
      const signins = isSettledError(sections.signins)
        ? sections.signins
        : signinSignals(sections.signins.items, days, sections.signins.truncated);
      const audits = value(sections.directoryAudits);
      const detections = value(sections.riskDetections);
      const alerts = value(sections.alerts);
      const consents = value(sections.consents) ?? [];
      const grantedApps = new Set(consents.flatMap((c) => (c.app.displayName ? [c.app.displayName] : [])));
      const findings = sortFindings([
        ...riskFindings(value(sections.riskyUser), detections, upn, days),
        ...(isSettledError(signins) ? [] : signinFindings(signins, upn, days)),
        ...mailboxFindings(value(sections.inboxRules), value(sections.mailboxForwarding), upn),
        ...(audits ? auditFindings(audits, user.id, upn, days, grantedApps) : []),
        ...consentFindings(consents),
        ...alertFindings(alerts?.items ?? []),
      ]);
      const missing = unavailable(sections);
      return {
        user: {
          id: user.id,
          displayName: user.displayName,
          userPrincipalName: upn,
          accountEnabled: user.accountEnabled ?? null,
          createdDateTime: user.createdDateTime ?? null,
          lastPasswordChangeDateTime: user.lastPasswordChangeDateTime ?? null,
        },
        verdict: verdict(upn, findings, missing),
        findings,
        unavailable: missing,
        risk: {
          user: sections.riskyUser,
          detections: detections ? detections.map(shapeRiskDetection) : sections.riskDetections,
        },
        signins,
        directoryChanges: audits ? audits.map(shapeAudit) : sections.directoryAudits,
        consents: sections.consents,
        mailbox: { inboxRules: sections.inboxRules, forwarding: sections.mailboxForwarding },
        alerts: sections.alerts,
      };
    },
  }),
];
