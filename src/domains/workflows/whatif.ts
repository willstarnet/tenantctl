import { CliError } from '../../core/errors.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, defineCommand } from '../../core/types.ts';
import { compact, shellQuote } from '../../core/util.ts';
import { type CaPolicy, resolveServicePrincipal, shapeCaPolicy } from '../entra/directory.ts';

/**
 * `whatif signin`: the Conditional Access What If tool (Graph beta `conditionalAccess/evaluate`). Graph reports
 * which policies apply to a described sign-in; it does not say whether their grant controls would be met, so the
 * outcome is derived here from the controls of the enforced policies and the facts the caller supplied.
 */

const PLATFORMS = ['android', 'iOS', 'windows', 'macOS', 'linux', 'windowsPhone'] as const;
const CLIENTS = [
  'all',
  'browser',
  'mobileAppsAndDesktopClients',
  'exchangeActiveSync',
  'easSupported',
  'other',
] as const;
const RISKS = ['none', 'low', 'medium', 'high'] as const;

const EXCHANGE = { appId: '00000002-0000-0ff1-ce00-000000000000', displayName: 'Office 365 Exchange Online' };
const SHAREPOINT = { appId: '00000003-0000-0ff1-ce00-000000000000', displayName: 'Office 365 SharePoint Online' };
const TEAMS = { appId: 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe', displayName: 'Microsoft Teams Services' };

/**
 * Conditional Access targets the resource, not the client: "Outlook" is Exchange Online, "OneDrive" is
 * SharePoint Online. People name the client, and a display-name search for them matches several apps.
 */
const APP_ALIASES: Record<string, { appId: string; displayName: string }> = {
  outlook: EXCHANGE,
  exchange: EXCHANGE,
  'exchange online': EXCHANGE,
  mail: EXCHANGE,
  email: EXCHANGE,
  owa: EXCHANGE,
  sharepoint: SHAREPOINT,
  'sharepoint online': SHAREPOINT,
  onedrive: SHAREPOINT,
  teams: TEAMS,
  'microsoft teams': TEAMS,
};

export interface WhatIfInput {
  userId: string;
  appId: string;
  platform?: string;
  country?: string;
  ip?: string;
  deviceCompliant?: boolean;
  client?: string;
  risk?: string;
  userRisk?: string;
}

/** Request body for `POST /identity/conditionalAccess/evaluate`; conditions not given are left for Graph to default. */
export function whatIfBody(input: WhatIfInput) {
  return {
    signInIdentity: { '@odata.type': '#microsoft.graph.userSignIn', userId: input.userId },
    signInContext: { '@odata.type': '#microsoft.graph.applicationContext', includeApplications: [input.appId] },
    signInConditions: compact({
      devicePlatform: input.platform,
      clientAppType: input.client,
      country: input.country,
      ipAddress: input.ip,
      signInRiskLevel: input.risk,
      userRiskLevel: input.userRisk,
      deviceInfo: input.deviceCompliant ? { isCompliant: true } : undefined,
    }),
    appliedPoliciesOnly: false,
  };
}

export interface WhatIfResult extends CaPolicy {
  policyApplies: boolean;
  analysisReasons?: string | null;
}

export type Outcome = 'blocked' | 'needsMfa' | 'needsCompliantDevice' | 'needsControls' | 'allowed';

const CONTROL_LABELS: Record<string, string> = {
  mfa: 'MFA',
  compliantDevice: 'a compliant device',
  domainJoinedDevice: 'a hybrid-joined device',
  approvedApplication: 'an approved client app',
  compliantApplication: 'an app protection policy',
  passwordChange: 'a password change',
};

/**
 * A policy's grant as alternatives, each a set of controls that together satisfy it: OR gives one alternative
 * per control, AND one alternative of all of them. An authentication strength counts as MFA.
 */
function alternatives(policy: CaPolicy): string[][] {
  const g = policy.grantControls;
  if (!g) return [];
  const controls = [
    ...(g.builtInControls ?? []),
    ...(g.authenticationStrength ? ['mfa'] : []),
    ...(g.termsOfUse?.length ? ['termsOfUse'] : []),
    ...(g.customAuthenticationFactors?.length ? ['customControl'] : []),
  ];
  const unique = [...new Set(controls)];
  if (!unique.length) return [];
  return g.operator === 'AND' ? [unique] : unique.map((c) => [c]);
}

function describeNeed(options: string[][]): string {
  return options.map((o) => o.map((c) => CONTROL_LABELS[c] ?? c).join(' and ')).join(' or ');
}

/** What the sign-in needs to pass the enforced policies that apply, given the facts the caller supplied. */
export function whatIfOutcome(results: WhatIfResult[], facts: { deviceCompliant: boolean }) {
  const applied = results.filter((p) => p.policyApplies);
  const satisfied = new Set(facts.deviceCompliant ? ['compliantDevice'] : []);
  const enforced = applied
    .filter((p) => p.state === 'enabled')
    .map((policy) => {
      const options = alternatives(policy);
      const blocks = options.some((o) => o.includes('block'));
      const met = options.length === 0 || options.some((o) => o.every((c) => satisfied.has(c)));
      // Controls already met drop out; only what is still missing is a requirement.
      const remaining = blocks || met ? [] : options.map((o) => o.filter((c) => !satisfied.has(c)));
      return { policy, blocks, remaining };
    });
  const blockers = enforced.filter((e) => e.blocks);
  const needs = enforced.filter((e) => e.remaining.length);
  const onlyBy = (control: string) => needs.every((e) => e.remaining.some((o) => o.length === 1 && o[0] === control));
  const outcome: Outcome = blockers.length
    ? 'blocked'
    : !needs.length
      ? 'allowed'
      : onlyBy('mfa')
        ? 'needsMfa'
        : onlyBy('compliantDevice')
          ? 'needsCompliantDevice'
          : 'needsControls';
  const names = (list: { policy: CaPolicy }[]) => list.map((e) => `"${e.policy.displayName}"`).join(', ');
  const requires = [...new Set(needs.map((e) => describeNeed(e.remaining)))];
  const verdict =
    outcome === 'blocked'
      ? `Blocked by ${names(blockers)}.`
      : outcome === 'allowed'
        ? enforced.length
          ? 'Allowed: the policies that apply ask for nothing this sign-in lacks.'
          : 'Allowed: no enforced Conditional Access policy applies.'
        : `Allowed after ${requires.join('; and ')} (${names(needs)}).`;
  return {
    outcome,
    verdict,
    requires,
    enforced: enforced.map((e) => {
      const shaped = shapeCaPolicy(e.policy);
      return compact({
        id: e.policy.id,
        name: e.policy.displayName,
        grant: shaped.grant ?? null,
        result: e.blocks ? 'block' : e.remaining.length ? `needs ${describeNeed(e.remaining)}` : 'satisfied',
        session: shaped.session,
      });
    }),
    reportOnly: applied
      .filter((p) => p.state === 'enabledForReportingButNotEnforced')
      .map((p) => {
        const shaped = shapeCaPolicy(p);
        return compact({ id: p.id, name: p.displayName, grant: shaped.grant ?? null, session: shaped.session });
      }),
  };
}

const UNDETERMINED = 'notEnoughInformation';

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'whatif',
    name: 'signin',
    summary: 'Which Conditional Access policies would apply to a sign-in, and whether it would be blocked',
    description:
      "Entra's What If tool. Describe the sign-in (app, platform, country, IP, client type, risk, device " +
      'compliance) and get the policies that apply with their grant and session controls. outcome is blocked, ' +
      'needsMfa, needsCompliantDevice, needsControls (several or other controls; see requires) or allowed; only ' +
      'enforced policies count, reportOnly ones are listed apart. --device-compliant marks the device compliant, ' +
      'so policies satisfied by a compliant device pass. undetermined lists policies Graph could not evaluate ' +
      'because a condition was not supplied (pass --client, --ip or --country). --app takes a name, appId or ' +
      'object id; Outlook/Exchange, SharePoint/OneDrive and Teams map to the resource Conditional Access targets. ' +
      'Read-only; uses the beta API.',
    examples: [
      'tenantctl whatif signin jane@contoso.com --app Outlook --platform iOS',
      'tenantctl whatif signin jane --app Teams --platform windows --client mobileAppsAndDesktopClients --country FR',
      'tenantctl whatif signin jane --app "Salesforce" --ip 203.0.113.5 --device-compliant',
    ],
    args: [
      {
        name: 'user',
        type: 'string',
        required: true,
        positional: true,
        description: 'User UPN, email, display name, object id, or "me".',
      },
      { name: 'app', type: 'string', required: true, description: 'App the user signs in to: name, appId or id.' },
      { name: 'platform', type: 'string', choices: PLATFORMS, description: 'Device platform.' },
      { name: 'country', type: 'string', description: 'Two-letter country the sign-in comes from, e.g. US.' },
      { name: 'ip', type: 'string', description: 'Client IP address (matches IP-based named locations).' },
      { name: 'deviceCompliant', type: 'boolean', description: 'The device is marked compliant.' },
      { name: 'client', type: 'string', choices: CLIENTS, description: 'Client app type.' },
      { name: 'risk', type: 'string', choices: RISKS, description: 'Sign-in risk level.' },
      { name: 'userRisk', type: 'string', choices: RISKS, description: 'User risk level.' },
    ],
    risk: 'read',
    permissions: {
      delegated: ['Policy.Read.All', 'Application.Read.All', 'User.Read.All'],
      application: ['Policy.Read.All', 'Application.Read.All', 'User.Read.All'],
      roles: ['Conditional Access Administrator', 'Security Reader', 'Global Reader'],
    },
    async run(ctx, args) {
      if (args.country !== undefined && !/^[A-Za-z]{2}$/.test(args.country)) {
        throw new CliError('USAGE', `--country must be a two-letter country code, got "${args.country}"`);
      }
      const alias = APP_ALIASES[args.app.trim().toLowerCase()];
      const [user, app] = await Promise.all([
        resolveUser(ctx, args.user),
        alias ?? resolveServicePrincipal(ctx, args.app, 'id,appId,displayName'),
      ]);
      const body = whatIfBody({
        userId: user.id,
        appId: app.appId,
        platform: args.platform,
        country: args.country?.toUpperCase(),
        ip: args.ip,
        deviceCompliant: args.deviceCompliant,
        client: args.client,
        risk: args.risk,
        userRisk: args.userRisk,
      });
      const response = await ctx.graph.post<{ value?: WhatIfResult[] }>('/identity/conditionalAccess/evaluate', body, {
        version: 'beta',
      });
      const results = response?.value ?? [];
      if (ctx.full) return { request: body, results };
      const notApplied: Record<string, string[]> = {};
      for (const p of results) {
        const reason = p.analysisReasons ?? 'unknown';
        if (p.policyApplies || p.state === 'disabled' || reason === 'policyNotEnabled' || reason === UNDETERMINED) {
          continue;
        }
        (notApplied[reason] ??= []).push(p.displayName);
      }
      const undetermined = results.filter((p) => !p.policyApplies && p.analysisReasons === UNDETERMINED);
      return compact({
        user: { id: user.id, displayName: user.displayName, userPrincipalName: user.userPrincipalName },
        app: { appId: app.appId, displayName: app.displayName },
        conditions: body.signInConditions,
        ...whatIfOutcome(results, { deviceCompliant: args.deviceCompliant }),
        undetermined: undetermined.length
          ? undetermined.map((p) => ({ id: p.id, name: p.displayName, state: p.state }))
          : undefined,
        notApplied,
        next: `tenantctl troubleshoot signin ${shellQuote(user.userPrincipalName)}`,
      });
    },
  }),
];
