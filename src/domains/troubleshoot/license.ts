import { seg } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, isSettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { type GraphUser, LICENSE_ERRORS, loadSkus, type ServicePlan, type SubscribedSku } from '../entra/users.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';

const USER_SELECT =
  'id,displayName,userPrincipalName,mail,accountEnabled,userType,usageLocation,assignedLicenses,licenseAssignmentStates';

/** Provisioning states that mean the plan works, or was switched off on purpose (reported separately). */
const PLAN_READY: Record<string, true> = { Success: true, Disabled: true };

type LicenseState = NonNullable<GraphUser['licenseAssignmentStates']>[number];

interface LicenseDetail {
  skuId: string;
  servicePlans: ServicePlan[];
}

/**
 * Each licensing error, in the words an admin acts on, given what this report knows (SKU units, usage location).
 * Group-assigned errors are fixed on the group or the conflicting licence; the group report shows every member hit.
 */
function errorFinding(
  state: LicenseState,
  sku: SubscribedSku | undefined,
  groupName: string | undefined,
  user: GraphUser,
): Finding {
  const name = sku?.skuPartNumber ?? state.skuId;
  const error = state.error as string;
  const upn = user.userPrincipalName;
  const via = state.assignedByGroup ? `through group ${groupName ?? state.assignedByGroup}` : 'directly';
  const free = sku ? (sku.prepaidUnits?.enabled ?? 0) - sku.consumedUnits : null;
  const explain: Record<string, string> = {
    CountViolation:
      free === null
        ? (LICENSE_ERRORS.CountViolation as string)
        : `No ${name} licences left (${free} free of ${sku?.prepaidUnits?.enabled ?? 0}): buy more or remove one from someone who left.`,
    ProhibitedInUsageLocationViolation: `A service plan in ${name} is not sold in the user's usage location (${user.usageLocation ?? 'not set'}): correct the usage location or disable that plan.`,
  };
  let next = `tenantctl entra users licenses ${shellQuote(upn)}`;
  if (error === 'CountViolation') next = 'tenantctl entra licenses';
  else if (state.assignedByGroup) next = `tenantctl troubleshoot group ${state.assignedByGroup}`;
  return {
    severity: 'high',
    area: 'licenses',
    issue: `${name} assigned ${via} failed: ${error}`,
    detail: explain[error] ?? LICENSE_ERRORS[error] ?? LICENSE_ERRORS.Others,
    next,
  };
}

export function licenseFindings(
  user: GraphUser,
  skus: SubscribedSku[] | null,
  details: LicenseDetail[] | null,
  groupNames: Record<string, string>,
): Finding[] {
  const upn = user.userPrincipalName;
  const findings: Finding[] = [];
  const skuById = new Map((skus ?? []).map((s) => [s.skuId, s]));
  const states = user.licenseAssignmentStates ?? [];
  const failing = states.filter((s) => s.error && s.error !== 'None');

  if (!user.usageLocation) {
    findings.push({
      severity: failing.length || !user.assignedLicenses?.length ? 'high' : 'medium',
      area: 'licenses',
      issue: 'Usage location is not set',
      detail:
        'Licences cannot be assigned without one, and group-based licences stay in error until it is set. Set the ' +
        `two-letter country with \`tenantctl entra users update ${shellQuote(upn)} --usage-location <CC>\`.`,
      next: `tenantctl entra users get ${shellQuote(upn)}`,
    });
  }
  for (const state of failing) {
    const group = state.assignedByGroup ? groupNames[state.assignedByGroup] : undefined;
    findings.push(errorFinding(state, skuById.get(state.skuId), group, user));
  }
  if (!states.length && !user.assignedLicenses?.length && user.userType !== 'Guest') {
    findings.push({
      severity: 'medium',
      area: 'licenses',
      issue: 'No licences assigned',
      detail: 'Without one the user has no mailbox, Teams or Office apps.',
      next: 'tenantctl entra licenses',
    });
  }
  for (const skuId of new Set(states.map((s) => s.skuId))) {
    const sku = skuById.get(skuId);
    if (!sku?.capabilityStatus || sku.capabilityStatus === 'Enabled') continue;
    findings.push({
      severity: sku.capabilityStatus === 'Warning' ? 'medium' : 'high',
      area: 'subscription',
      issue: `Subscription ${sku.skuPartNumber} is ${sku.capabilityStatus}`,
      detail:
        sku.capabilityStatus === 'Warning'
          ? 'It expired and is in its grace period: services keep working until it is suspended. Renew it.'
          : 'Services in it stop working for everyone who holds it. Renew or reactivate the subscription.',
      next: 'tenantctl entra licenses',
    });
  }
  for (const detail of details ?? []) {
    const sku = skuById.get(detail.skuId);
    const disabled = new Set(states.find((s) => s.skuId === detail.skuId)?.disabledPlans ?? []);
    const stuck = detail.servicePlans.filter(
      (p) => p.provisioningStatus && !PLAN_READY[p.provisioningStatus] && !disabled.has(p.servicePlanId),
    );
    if (!stuck.length) continue;
    // Intune and some other plans report PendingInput/PendingActivation for good; only Error is a real fault.
    const failed = stuck.some((p) => p.provisioningStatus === 'Error');
    findings.push({
      severity: failed ? 'medium' : 'low',
      area: 'licenses',
      issue: `${stuck.length} service plan${stuck.length === 1 ? '' : 's'} in ${sku?.skuPartNumber ?? detail.skuId} ${failed ? 'failed to provision' : 'not fully provisioned'}`,
      detail:
        `${stuck.map((p) => `${p.servicePlanName} (${p.provisioningStatus})`).join(', ')}. PendingProvisioning ` +
        'usually clears within an hour of assignment; PendingInput and PendingActivation are normal for some ' +
        'plans (e.g. Intune) and wait on first use; Error needs a support case.',
      next: `tenantctl entra users licenses ${shellQuote(upn)}`,
    });
  }
  for (const state of states) {
    if (!state.disabledPlans?.length || (state.error && state.error !== 'None')) continue;
    const sku = skuById.get(state.skuId);
    const names = state.disabledPlans.map(
      (id) => sku?.servicePlans.find((p) => p.servicePlanId === id)?.servicePlanName ?? id,
    );
    findings.push({
      severity: 'info',
      area: 'licenses',
      issue: `${names.length} service plan${names.length === 1 ? '' : 's'} switched off in ${sku?.skuPartNumber ?? state.skuId}`,
      detail: `${names.join(', ')}. The user has no access to these services through this licence.`,
      next: `tenantctl entra users licenses ${shellQuote(upn)}`,
    });
  }
  return findings;
}

async function groupNames(ctx: Context, ids: string[]): Promise<Record<string, string>> {
  const found = await Promise.all(
    ids.map((id) =>
      ctx.graph
        .tryGet<{ id: string; displayName: string }>(`/groups/${seg(id)}`, { query: { $select: 'id,displayName' } })
        .catch(() => null),
    ),
  );
  return Object.fromEntries(found.flatMap((g) => (g ? [[g.id, g.displayName]] : [])));
}

async function licenseDetails(ctx: Context, userId: string): Promise<LicenseDetail[]> {
  const { items } = await ctx.graph.list<LicenseDetail>(`/users/${seg(userId)}/licenseDetails`, {
    limit: Number.POSITIVE_INFINITY,
    pageSize: false,
  });
  return items;
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'license',
    summary: 'Why a user is missing a licence or service: assignment errors, usage location, seats, disabled plans',
    description:
      'Use for "X has no Teams/mailbox/Office" or a licence stuck in error. Explains group-based licensing ' +
      'errors in plain words (CountViolation = no seats left, MutuallyExclusiveViolation = two licences with ' +
      'conflicting plans, DependencyViolation = a plan needs another plan, ProhibitedInUsageLocationViolation = ' +
      'not sold in the usage location, UniquenessViolation = a duplicate attribute such as a proxy address). ' +
      'Also flags a missing usage location, suspended subscriptions, service plans still provisioning and plans ' +
      'switched off in an assignment. `assignments` lists each licence with how it was assigned.',
    examples: ['tenantctl troubleshoot license jane@contoso.com'],
    args: [
      {
        name: 'user',
        type: 'string',
        required: true,
        positional: true,
        description: 'User UPN, email, display name, object id, or "me".',
      },
    ],
    risk: 'read',
    permissions: permissionsOf(
      entraCommands,
      ['entra users licenses', 'entra licenses', 'entra users get'],
      ['Global Reader', 'License Administrator'],
    ),
    async run(ctx, args) {
      const user = (await resolveUser(ctx, args.user, USER_SELECT)) as GraphUser;
      const states = user.licenseAssignmentStates ?? [];
      const groupIds = [...new Set(states.flatMap((s) => (s.assignedByGroup ? [s.assignedByGroup] : [])))];
      const sections = await ctx.sections({
        skus: loadSkus(ctx),
        details: licenseDetails(ctx, user.id),
        groups: groupNames(ctx, groupIds),
      });
      const skus = isSettledError(sections.skus) ? null : sections.skus;
      const names = isSettledError(sections.groups) ? {} : sections.groups;
      const findings = sortFindings(
        licenseFindings(user, skus, isSettledError(sections.details) ? null : sections.details, names),
      );
      const missing = unavailable(sections);
      return {
        user: { id: user.id, displayName: user.displayName, userPrincipalName: user.userPrincipalName },
        verdict: verdict(user.userPrincipalName, findings, missing),
        findings,
        unavailable: missing,
        usageLocation: user.usageLocation ?? null,
        assignments: states.map((s) =>
          compact({
            sku: skus?.find((sku) => sku.skuId === s.skuId)?.skuPartNumber ?? s.skuId,
            assignedVia: s.assignedByGroup ? 'group' : 'direct',
            group: s.assignedByGroup ? (names[s.assignedByGroup] ?? s.assignedByGroup) : undefined,
            state: s.state,
            error: s.error && s.error !== 'None' ? s.error : undefined,
          }),
        ),
      };
    },
  }),
];
