import { LIST_ARGS } from '../../core/listing.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { daysAgo, daysSince, isSettledError, shellQuote } from '../../core/util.ts';
import type { EntraDevice } from '../entra/directory.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { loadSkus } from '../entra/users.ts';
import { listDevices, type ManagedDevice } from '../intune/common.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import {
  ACTIVITY_HINT,
  ALL,
  activityOf,
  DAYS_ARG,
  type Gap,
  gapsOf,
  type LoadedUsers,
  loadUsers,
  type ReportRow,
  type ReportUser,
  reportList,
  skuNames,
  validDays,
} from './common.ts';

const KINDS = ['users', 'guests', 'devices'] as const;
type Kind = (typeof KINDS)[number];

const INTUNE_SELECT = 'id,deviceName,userPrincipalName,operatingSystem,osVersion,lastSyncDateTime';
const ENTRA_SELECT = 'id,deviceId,displayName,operatingSystem,trustType,approximateLastSignInDateTime';

/** Never-signed-in guests whose invitation is still open: the account was never used, so deleting it is safe. */
export function guestRow(user: ReportUser, days: number, now: number): ReportRow | null {
  const upn = user.userPrincipalName;
  const activity = activityOf(user, days, now);
  const base = { kind: 'guest', user: upn, displayName: user.displayName, licenses: null as string | null };
  if (activity.state === 'never') {
    return {
      severity: 'low',
      issue: `Guest never signed in${activity.createdDaysAgo === null ? '' : ` (invited ${activity.createdDaysAgo} days ago)`}`,
      ...base,
      lastSignIn: null,
      daysInactive: activity.createdDaysAgo,
      next: `tenantctl entra users delete ${shellQuote(upn)}`,
    };
  }
  if (activity.state !== 'stale') return null;
  return {
    severity: 'low',
    issue: `Guest has not signed in for ${activity.days} days`,
    ...base,
    lastSignIn: activity.last,
    daysInactive: activity.days,
    next: `tenantctl entra users disable ${shellQuote(upn)}`,
  };
}

/** Licensed stale members cost money every month, so they rank above unlicensed ones. */
function memberRow(user: ReportUser, days: number, names: Record<string, string>, now: number): ReportRow | null {
  const activity = activityOf(user, days, now);
  if (activity.state !== 'stale' && activity.state !== 'never') return null;
  const upn = user.userPrincipalName;
  const licenses = (user.assignedLicenses ?? []).map((l) => names[l.skuId] ?? l.skuId);
  const synced = user.onPremisesSyncEnabled ? ' (synced from AD: disable it there)' : '';
  return {
    severity: licenses.length ? 'medium' : 'low',
    issue:
      activity.state === 'never'
        ? `Never signed in${activity.createdDaysAgo === null ? '' : ` (created ${activity.createdDaysAgo} days ago)`}${synced}`
        : `No sign-in for ${activity.days} days${synced}`,
    kind: 'user',
    user: upn,
    displayName: user.displayName,
    licenses: licenses.length ? licenses.join(', ') : null,
    lastSignIn: activity.state === 'stale' ? activity.last : null,
    daysInactive: activity.state === 'stale' ? activity.days : activity.createdDaysAgo,
    next: `tenantctl entra users disable ${shellQuote(upn)}`,
  };
}

/** Without sign-in activity the only stale-guest signal left is an invitation nobody redeemed. */
export function pendingGuestRow(user: ReportUser, days: number, now: number): ReportRow | null {
  if (user.externalUserState !== 'PendingAcceptance') return null;
  const created = daysSince(user.createdDateTime, now);
  if (created !== null && created < days) return null;
  return {
    severity: 'low',
    issue: `Guest never accepted the invitation${created === null ? '' : ` (invited ${created} days ago)`}`,
    kind: 'guest',
    user: user.userPrincipalName,
    displayName: user.displayName,
    licenses: null,
    lastSignIn: null,
    daysInactive: created,
    next: `tenantctl entra users delete ${shellQuote(user.userPrincipalName)}`,
  };
}

export function staleUserRows(loaded: LoadedUsers, days: number, names: Record<string, string>, now = Date.now()) {
  const rows: ReportRow[] = [];
  for (const user of loaded.users) {
    if (user.accountEnabled === false) continue;
    const guest = user.userType === 'Guest';
    const row = loaded.activityError
      ? guest
        ? pendingGuestRow(user, days, now)
        : null
      : guest
        ? guestRow(user, days, now)
        : memberRow(user, days, names, now);
    if (row) rows.push(row);
  }
  // Licensed users first, then other members, then guests; oldest activity first inside each group.
  const order = (row: ReportRow) => (row.kind === 'guest' ? 2 : row.licenses ? 0 : 1);
  return rows.sort((a, b) => order(a) - order(b) || Number(b.daysInactive ?? 1e9) - Number(a.daysInactive ?? 1e9));
}

export function intuneRows(devices: ManagedDevice[], now = Date.now()): ReportRow[] {
  return devices.map((d) => {
    const synced = d.lastSyncDateTime && !d.lastSyncDateTime.startsWith('0001-') ? d.lastSyncDateTime : null;
    const since = daysSince(synced, now);
    return {
      severity: 'low',
      issue: since === null ? 'Never checked in with Intune' : `No Intune check-in for ${since} days`,
      kind: 'intune-device',
      device: d.deviceName ?? d.id,
      user: d.userPrincipalName || null,
      os: [d.operatingSystem, d.osVersion].filter(Boolean).join(' ') || null,
      lastSeen: synced,
      daysInactive: since,
      next: `tenantctl intune devices delete ${d.id}`,
    };
  });
}

export function entraDeviceRows(devices: EntraDevice[], now = Date.now()): ReportRow[] {
  return devices.map((d) => {
    const since = daysSince(d.approximateLastSignInDateTime, now);
    return {
      severity: 'low',
      issue: since === null ? 'Device never signed in to Entra ID' : `No Entra sign-in for about ${since} days`,
      kind: 'entra-device',
      device: d.displayName,
      user: null,
      os: d.operatingSystem ?? null,
      lastSeen: d.approximateLastSignInDateTime ?? null,
      daysInactive: since,
      next: `tenantctl entra devices disable ${d.id}`,
    };
  });
}

async function staleIntune(ctx: Context, days: number) {
  const cutoff = daysAgo(days);
  const { items } = await listDevices(
    ctx,
    [{ filter: `lastSyncDateTime lt ${cutoff}`, documented: true, test: (d) => (d.lastSyncDateTime ?? '') < cutoff }],
    ALL,
    INTUNE_SELECT,
  );
  return items;
}

async function staleEntraDevices(ctx: Context, days: number) {
  const { items } = await ctx.graph.list<EntraDevice>('/devices', {
    query: {
      $select: ENTRA_SELECT,
      $filter: `accountEnabled eq true and approximateLastSignInDateTime le ${daysAgo(days)}`,
      $count: true,
    },
    advanced: true,
    limit: ALL,
    pageSize: 999,
  });
  return items;
}

const skip = Promise.resolve(null);

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'report',
    name: 'stale',
    summary: 'Enabled accounts and devices nobody has used for N days, licensed users first',
    description:
      'Cleanup list for "who left without being offboarded" and "which devices are gone". Users: enabled ' +
      'members whose last sign-in of any kind (interactive, token refresh, successful) is older than --days, or ' +
      'who never signed in and were created before that; licensed ones first with their licences (reclaim them ' +
      'with `report license-waste`). Guests: never signed in or inactive. Devices: Intune records not checked in ' +
      'and enabled Entra devices not signed in for --days (Entra updates that date only about every 14 days). ' +
      'Sign-in activity needs AuditLog.Read.All and Entra ID P1/P2; without it users are listed under ' +
      '`unavailable` and only guests who never accepted their invitation are checked. Every row carries the ' +
      'command that cleans it up (disable first; delete guests who never signed in).',
    examples: ['tenantctl report stale', 'tenantctl report stale --days 180 --only users --all --csv'],
    args: [
      DAYS_ARG,
      { name: 'only', type: 'string', choices: KINDS, description: 'Only users, guests or devices.' },
      ...LIST_ARGS,
    ],
    risk: 'read',
    permissions: permissionsOf(
      [...entraCommands, ...intuneCommands],
      ['entra users list', 'entra licenses', 'entra devices list', 'intune devices list'],
      ['Global Reader', 'Reports Reader'],
    ),
    async run(ctx, args) {
      const days = validDays(args.days);
      const only = args.only as Kind | undefined;
      const wantUsers = !only || only === 'users' || only === 'guests';
      const wantDevices = !only || only === 'devices';
      const now = Date.now();
      const sections = await ctx.sections({
        users: wantUsers ? loadUsers(ctx) : skip,
        skus: wantUsers ? loadSkus(ctx) : skip,
        intuneDevices: wantDevices ? staleIntune(ctx, days) : skip,
        entraDevices: wantDevices ? staleEntraDevices(ctx, days) : skip,
      });
      const names = skuNames(isSettledError(sections.skus) ? null : sections.skus);
      const gaps: Gap[] = gapsOf(sections, { users: ACTIVITY_HINT });
      let userRows: ReportRow[] = [];
      if (sections.users && !isSettledError(sections.users)) {
        if (sections.users.activityError) {
          gaps.push({ section: 'signInActivity', error: sections.users.activityError });
        }
        userRows = staleUserRows(sections.users, days, names, now);
      }
      const members = userRows.filter((r) => r.kind === 'user');
      const guests = userRows.filter((r) => r.kind === 'guest');
      const intune = sections.intuneDevices && !isSettledError(sections.intuneDevices) ? sections.intuneDevices : [];
      const entra = sections.entraDevices && !isSettledError(sections.entraDevices) ? sections.entraDevices : [];
      const deviceRows = [...intuneRows(intune, now), ...entraDeviceRows(entra, now)];
      const rows = [
        ...(only === 'guests' ? [] : members),
        ...(only === 'users' ? [] : guests),
        ...(only && only !== 'devices' ? [] : deviceRows),
      ];
      const heldByStale: Record<string, number> = {};
      for (const row of members) {
        for (const sku of String(row.licenses ?? '')
          .split(', ')
          .filter(Boolean)) {
          heldByStale[sku] = (heldByStale[sku] ?? 0) + 1;
        }
      }
      return reportList(
        rows,
        args,
        {
          days,
          staleUsers: members.length,
          staleLicensedUsers: members.filter((r) => r.licenses).length,
          neverSignedIn: members.filter((r) => r.lastSignIn === null).length,
          staleGuests: guests.length,
          staleIntuneDevices: intune.length,
          staleEntraDevices: entra.length,
          licensesOnStaleUsers: heldByStale,
        },
        gaps,
      );
    },
  }),
];
