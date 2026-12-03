import { LIST_ARGS } from '../../core/listing.ts';
import { type AnyCommand, defineCommand } from '../../core/types.ts';
import { isSettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { loadSkus, type SubscribedSku } from '../entra/users.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import {
  ACTIVITY_HINT,
  activityOf,
  DAYS_ARG,
  type Gap,
  gapsOf,
  type LoadedUsers,
  loadUsers,
  plural,
  type ReportRow,
  type ReportUser,
  reportList,
  validDays,
} from './common.ts';

/**
 * Lower SKU -> higher SKUs that already contain everything it offers. Service-plan ids alone miss these pairs
 * (an E3 Exchange plan differs from the E1 one), so the well-known suites are listed by part number; anything
 * else is caught by the service-plan subset check.
 */
const INCLUDED_IN: Record<string, readonly string[]> = {
  STANDARDPACK: ['ENTERPRISEPACK', 'ENTERPRISEPREMIUM', 'ENTERPRISEPREMIUM_NOPSTNCONF', 'SPE_E3', 'SPE_E5'],
  ENTERPRISEPACK: ['ENTERPRISEPREMIUM', 'ENTERPRISEPREMIUM_NOPSTNCONF', 'SPE_E3', 'SPE_E5'],
  ENTERPRISEPREMIUM: ['SPE_E5'],
  ENTERPRISEPREMIUM_NOPSTNCONF: ['SPE_E5'],
  SPE_E3: ['SPE_E5'],
  OFFICESUBSCRIPTION: ['ENTERPRISEPACK', 'ENTERPRISEPREMIUM', 'SPE_E3', 'SPE_E5'],
  O365_BUSINESS_ESSENTIALS: ['O365_BUSINESS_PREMIUM', 'SPB'],
  O365_BUSINESS_PREMIUM: ['SPB'],
  O365_BUSINESS: ['O365_BUSINESS_PREMIUM', 'SPB'],
  EXCHANGESTANDARD: [
    'EXCHANGEENTERPRISE',
    'STANDARDPACK',
    'ENTERPRISEPACK',
    'ENTERPRISEPREMIUM',
    'SPE_E3',
    'SPE_E5',
    'O365_BUSINESS_ESSENTIALS',
    'O365_BUSINESS_PREMIUM',
    'SPB',
  ],
  EXCHANGEENTERPRISE: ['ENTERPRISEPACK', 'ENTERPRISEPREMIUM', 'SPE_E3', 'SPE_E5'],
  EMS: ['EMSPREMIUM', 'SPE_E3', 'SPE_E5'],
  EMSPREMIUM: ['SPE_E5'],
  AAD_PREMIUM: ['AAD_PREMIUM_P2', 'EMS', 'EMSPREMIUM', 'SPE_E3', 'SPE_E5', 'SPB'],
  AAD_PREMIUM_P2: ['EMSPREMIUM', 'SPE_E5'],
  INTUNE_A: ['EMS', 'EMSPREMIUM', 'SPE_E3', 'SPE_E5', 'SPB'],
  ATP_ENTERPRISE: ['THREAT_INTELLIGENCE', 'ENTERPRISEPREMIUM', 'SPE_E5', 'SPB'],
  THREAT_INTELLIGENCE: ['ENTERPRISEPREMIUM', 'SPE_E5'],
  MCOMEETADV: ['ENTERPRISEPREMIUM', 'SPE_E5'],
  MCOEV: ['ENTERPRISEPREMIUM', 'SPE_E5'],
  POWER_BI_PRO: ['ENTERPRISEPREMIUM', 'SPE_E5', 'PBI_PREMIUM_PER_USER'],
  WIN10_VDA_E3: ['WIN10_VDA_E5', 'SPE_E3', 'SPE_E5'],
  WIN_DEF_ATP: ['SPE_E5'],
  DEFENDER_ENDPOINT_P1: ['WIN_DEF_ATP', 'SPE_E3', 'SPE_E5'],
  IDENTITY_THREAT_PROTECTION: ['SPE_E5'],
};

/**
 * Free, viral and trial SKUs (huge unit counts, no invoice): unassigned units there cost nothing, so they are
 * left out of the waste totals.
 */
const FREE_SKUS: Record<string, true> = {
  FLOW_FREE: true,
  POWER_BI_STANDARD: true,
  TEAMS_EXPLORATORY: true,
  POWERAPPS_VIRAL: true,
  POWERAPPS_DEV: true,
  STREAM: true,
  WINDOWS_STORE: true,
  CCIBOTS_PRIVPREV_VIRAL: true,
  RIGHTSMANAGEMENT_ADHOC: true,
  MCOPSTNC: true,
  FORMS_PRO: true,
  Microsoft_Teams_Exploratory_Dept: true,
};
const FREE_UNITS = 10_000;

/** Spare units worth flagging: enough to matter (at least 2 and 10%), medium once a quarter of the SKU sits idle. */
const UNUSED_MIN = 2;
const UNUSED_SHARE = 0.1;
const UNUSED_MEDIUM_MIN = 5;
const UNUSED_MEDIUM_SHARE = 0.25;

function isFree(sku: SubscribedSku): boolean {
  return FREE_SKUS[sku.skuPartNumber] === true || (sku.prepaidUnits?.enabled ?? 0) >= FREE_UNITS;
}

/** Paid, user-assignable, active SKUs: the ones an unused unit costs money for. */
export function paidSkus(skus: SubscribedSku[]): SubscribedSku[] {
  return skus.filter((s) => s.appliesTo !== 'Company' && s.capabilityStatus !== 'Suspended' && !isFree(s));
}

/** True when `higher` contains everything `lower` offers: by the suite table, or by its service plans. */
export function includes(higher: SubscribedSku, lower: SubscribedSku): boolean {
  if (higher.skuId === lower.skuId) return false;
  if (INCLUDED_IN[lower.skuPartNumber]?.includes(higher.skuPartNumber)) return true;
  if (INCLUDED_IN[higher.skuPartNumber]?.includes(lower.skuPartNumber)) return false;
  const plans = new Set(higher.servicePlans.map((p) => p.servicePlanId));
  const own = lower.servicePlans.map((p) => p.servicePlanId);
  if (!own.length || !own.every((id) => plans.has(id))) return false;
  if (own.length < plans.size) return true;
  // Same services under two SKUs: the sandbox/trial/free one is the copy to drop; otherwise flag only one of the pair.
  const spare = (s: SubscribedSku) => SPARE_EDITION.test(s.skuPartNumber);
  return spare(lower) === spare(higher) ? lower.skuId > higher.skuId : spare(lower);
}

const SPARE_EDITION = /SANDBOX|TRIAL|_DEV|FREE|VIRAL/i;

/** How the user got the SKU: the remove command differs for direct and group-based assignments. */
function removeCommand(user: ReportUser, sku: SubscribedSku): string {
  const upn = shellQuote(user.userPrincipalName);
  const states = (user.licenseAssignmentStates ?? []).filter((s) => s.skuId === sku.skuId);
  const direct = !states.length || states.some((s) => !s.assignedByGroup);
  if (direct) return `tenantctl entra users license remove ${upn} --sku ${shellQuote(sku.skuPartNumber)}`;
  const group = states.find((s) => s.assignedByGroup)?.assignedByGroup as string;
  return `tenantctl entra groups remove-member ${group} ${upn}`;
}

function viaGroup(user: ReportUser, skuId: string): boolean {
  const states = (user.licenseAssignmentStates ?? []).filter((s) => s.skuId === skuId);
  return states.length > 0 && states.every((s) => s.assignedByGroup);
}

export interface SkuWaste {
  sku: string;
  units: number;
  assigned: number;
  unassigned: number;
  onDisabledUsers: number;
  onInactiveUsers: number;
  redundant: number;
  /** Units that could be cancelled or reassigned now: unassigned plus every flagged assignment. */
  wasted: number;
}

export function licenseWaste(skus: SubscribedSku[], loaded: LoadedUsers, days: number, now = Date.now()) {
  const paid = paidSkus(skus);
  const byId = new Map(paid.map((s) => [s.skuId, s]));
  const waste = new Map<string, SkuWaste>(
    paid.map((s) => {
      const units = s.prepaidUnits?.enabled ?? 0;
      const unassigned = Math.max(0, units - s.consumedUnits);
      return [
        s.skuId,
        {
          sku: s.skuPartNumber,
          units,
          assigned: s.consumedUnits,
          unassigned,
          onDisabledUsers: 0,
          onInactiveUsers: 0,
          redundant: 0,
          wasted: unassigned,
        },
      ];
    }),
  );
  const rows: ReportRow[] = [];
  for (const user of loaded.users) {
    const held = (user.assignedLicenses ?? []).map((l) => byId.get(l.skuId)).filter((s) => s !== undefined);
    if (!held.length) continue;
    const activity = loaded.activityError ? null : activityOf(user, days, now);
    const inactive = activity?.state === 'stale' || activity?.state === 'never';
    const flagged = new Set<string>();
    const add = (
      sku: SubscribedSku,
      row: Pick<ReportRow, 'severity' | 'issue' | 'kind'>,
      field: 'onDisabledUsers' | 'onInactiveUsers' | 'redundant',
    ) => {
      if (flagged.has(sku.skuId)) return;
      flagged.add(sku.skuId);
      const entry = waste.get(sku.skuId) as SkuWaste;
      entry[field]++;
      entry.wasted++;
      rows.push({
        ...row,
        user: user.userPrincipalName,
        sku: sku.skuPartNumber,
        viaGroup: viaGroup(user, sku.skuId),
        next: removeCommand(user, sku),
      });
    };
    for (const sku of held) {
      if (user.accountEnabled === false) {
        add(sku, { severity: 'medium', issue: 'Licence on a disabled account', kind: 'disabled' }, 'onDisabledUsers');
      }
    }
    for (const sku of held) {
      const better = held.find((other) => includes(other, sku));
      if (better) {
        add(
          sku,
          {
            severity: 'medium',
            issue: `${sku.skuPartNumber} adds nothing: ${better.skuPartNumber} already includes its services`,
            kind: 'overlap',
          },
          'redundant',
        );
      }
    }
    if (inactive && activity) {
      const issue =
        activity.state === 'stale'
          ? `Licence on an account with no sign-in for ${activity.days} days`
          : 'Licence on an account that never signed in';
      for (const sku of held) add(sku, { severity: 'low', issue, kind: 'inactive' }, 'onInactiveUsers');
    }
  }
  for (const s of paid) {
    const entry = waste.get(s.skuId) as SkuWaste;
    const idle = entry.unassigned;
    if (idle < Math.max(UNUSED_MIN, Math.ceil(entry.units * UNUSED_SHARE))) continue;
    const medium = idle >= Math.max(UNUSED_MEDIUM_MIN, entry.units * UNUSED_MEDIUM_SHARE);
    rows.push({
      severity: medium ? 'medium' : 'low',
      issue: `${plural(idle, 'unit')} of ${entry.units} not assigned`,
      kind: 'unassigned',
      user: null,
      sku: s.skuPartNumber,
      viaGroup: null,
      next: 'tenantctl entra licenses',
    });
  }
  const perSku = [...waste.values()].sort((a, b) => b.wasted - a.wasted || a.sku.localeCompare(b.sku));
  return { rows, perSku };
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'report',
    name: 'license-waste',
    summary: 'Licences you pay for but nobody uses: disabled or inactive holders, overlapping SKUs, idle units',
    description:
      'Answers "where can we save on licences". Rows: a licence on a disabled account; on an account with no ' +
      'sign-in for --days (or never); a SKU already included in another SKU the same user has (E3 + E5, ' +
      'Exchange Plan 1 + Business Standard, or any SKU whose service plans the other one contains); and SKUs ' +
      'with many unassigned units. `next` removes the assignment: per user when it is direct, by removing the ' +
      'user from the licensing group (`viaGroup`) otherwise. `summary.perSku` gives units, assigned, unassigned ' +
      'and wasted (unassigned plus flagged assignments) per paid SKU; free and trial SKUs are left out. Graph has ' +
      'no prices: multiply `wasted` by your per-unit cost. Inactivity needs AuditLog.Read.All and Entra ID P1/P2; ' +
      'without it only disabled holders, overlaps and idle units are checked.',
    examples: ['tenantctl report license-waste', 'tenantctl report license-waste --days 60 --all --csv'],
    args: [DAYS_ARG, ...LIST_ARGS],
    risk: 'read',
    permissions: permissionsOf(
      entraCommands,
      ['entra users list', 'entra licenses', 'entra users licenses'],
      ['Global Reader', 'License Administrator'],
    ),
    async run(ctx, args) {
      const days = validDays(args.days);
      const sections = await ctx.sections({
        skus: loadSkus(ctx),
        users: loadUsers(ctx, 'assignedLicenses/$count ne 0'),
      });
      const gaps: Gap[] = gapsOf(sections, { users: ACTIVITY_HINT });
      if (isSettledError(sections.skus)) return reportList([], args, { days }, gaps);
      const loaded = isSettledError(sections.users) ? { users: [] } : sections.users;
      if (!isSettledError(sections.users) && sections.users.activityError) {
        gaps.push({ section: 'signInActivity', error: sections.users.activityError });
      }
      const { rows, perSku } = licenseWaste(sections.skus, loaded, days);
      const count = (kind: string) => rows.filter((r) => r.kind === kind).length;
      return reportList(
        rows,
        args,
        {
          days,
          onDisabledUsers: count('disabled'),
          onInactiveUsers: count('inactive'),
          overlapping: count('overlap'),
          unassignedUnits: perSku.reduce((n, s) => n + s.unassigned, 0),
          wastedUnits: perSku.reduce((n, s) => n + s.wasted, 0),
          perSku,
        },
        gaps,
      );
    },
  }),
];
