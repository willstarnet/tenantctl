import { CliError } from '../../core/errors.ts';
import { seg } from '../../core/graph.ts';
import { LIST_ARGS } from '../../core/listing.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { daysAgo, daysSince, isSettledError, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { commands as purviewCommands, runAuditQuery } from '../purview/index.ts';
import { commands as sharepointCommands } from '../sharepoint/index.ts';
import { getSharePointSettings } from '../sharepoint/settings.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import {
  ACTIVITY_HINT,
  DAYS_ARG,
  type Gap,
  gapsOf,
  lastActivity,
  type LoadedUsers,
  loadUsers,
  plural,
  type ReportRow,
  type ReportUser,
  reportList,
  validDays,
} from './common.ts';
import { guestRow, pendingGuestRow } from './stale.ts';

/** The tenant sharing settings this report judges (a subset of `sharepoint settings`). */
export interface SharingSettings {
  sharingCapability: string | null;
  sharingMeans: string | null;
  anonymousLinksAllowed: boolean;
  sharingDomainRestrictionMode: string | null;
  sharingAllowedDomains: string[];
  sharingBlockedDomains: string[];
  isResharingByExternalUsersEnabled: boolean | null;
  guestMustUseInvitedAccount: boolean | null;
}

/**
 * Audit searches usually take 1-5 minutes, longer than a report's default `--budget`. Waiting only briefly keeps
 * the query id in the result (a section cut off by the budget would lose it), so `purview audit results` can
 * collect the links later.
 */
const LINK_WAIT_SECONDS = 8;
const LINK_DAYS_MAX = 180;

export function settingsRows(s: SharingSettings): ReportRow[] {
  const base = { kind: 'tenant', subject: 'SharePoint and OneDrive', guests: null, lastSignIn: null };
  const rows: ReportRow[] = [];
  if (s.anonymousLinksAllowed) {
    rows.push({
      severity: 'medium',
      issue: 'Anyone links are allowed: files can be opened by whoever has the link, without signing in',
      ...base,
      next: 'tenantctl sharepoint settings set --sharing externalUserSharingOnly',
    });
  }
  if (s.sharingCapability !== 'disabled' && s.isResharingByExternalUsersEnabled) {
    rows.push({
      severity: 'low',
      issue: "Guests can reshare items they don't own",
      ...base,
      next: 'tenantctl sharepoint settings',
    });
  }
  if (s.sharingCapability !== 'disabled' && s.guestMustUseInvitedAccount === false) {
    rows.push({
      severity: 'low',
      issue: 'A sharing invitation can be accepted with a different account than the one invited',
      ...base,
      next: 'tenantctl sharepoint settings',
    });
  }
  return rows;
}

/** Every guest, with how long since they last signed in; the stale ones carry the cleanup command. */
export function guestRows(loaded: LoadedUsers, days: number, now = Date.now()): ReportRow[] {
  const rows: ReportRow[] = [];
  for (const guest of loaded.users) {
    if (guest.accountEnabled === false) continue;
    const stale = loaded.activityError ? pendingGuestRow(guest, days, now) : guestRow(guest, days, now);
    const upn = guest.userPrincipalName;
    const shared = { kind: 'guest', subject: guest.mail ?? upn, guests: null };
    if (stale) {
      rows.push({ ...stale, ...shared, lastSignIn: stale.lastSignIn ?? null, next: stale.next });
      continue;
    }
    const last = loaded.activityError ? null : lastActivity(guest.signInActivity);
    rows.push({
      severity: 'info',
      issue: last ? `Guest signed in ${daysSince(last, now)} days ago` : 'Guest (sign-in activity unavailable)',
      ...shared,
      lastSignIn: last,
      next: `tenantctl entra users get ${shellQuote(upn)}`,
    });
  }
  return rows;
}

interface GroupRef {
  id: string;
  displayName?: string | null;
  groupTypes?: string[];
  resourceProvisioningOptions?: string[];
}

export interface SharedGroup {
  id: string;
  name: string;
  team: boolean;
  guests: string[];
}

/**
 * Per-site sharing levels are not in Graph, so the sites actually open to guests are found the other way round:
 * the Microsoft 365 groups (and their Teams and SharePoint sites) that guests are members of.
 */
export function groupsWithGuests(memberships: { guest: string; groups: GroupRef[] }[]): SharedGroup[] {
  const byId = new Map<string, SharedGroup>();
  for (const { guest, groups } of memberships) {
    for (const g of groups) {
      if (!g.groupTypes?.includes('Unified')) continue;
      const entry = byId.get(g.id) ?? {
        id: g.id,
        name: g.displayName ?? g.id,
        team: g.resourceProvisioningOptions?.includes('Team') ?? false,
        guests: [],
      };
      entry.guests.push(guest);
      byId.set(g.id, entry);
    }
  }
  return [...byId.values()].sort((a, b) => b.guests.length - a.guests.length || a.name.localeCompare(b.name));
}

export function sharedGroupRows(groups: SharedGroup[]): ReportRow[] {
  return groups.map((g) => ({
    severity: 'low',
    issue: `${g.team ? 'Team' : 'Microsoft 365 group'} site shared with ${plural(g.guests.length, 'guest')}`,
    kind: 'site',
    subject: g.name,
    guests: g.guests.slice(0, 5).join(', ') + (g.guests.length > 5 ? ` +${g.guests.length - 5}` : ''),
    lastSignIn: null,
    next: `tenantctl entra groups members ${g.id}`,
  }));
}

async function guestGroups(ctx: Context, guests: ReportUser[]) {
  const enabled = guests.filter((g) => g.accountEnabled !== false);
  const results = await ctx.graph.batch<{ value?: GroupRef[] }>(
    enabled.map((g) => ({
      path: `/users/${seg(g.id)}/memberOf/microsoft.graph.group`,
      query: { $select: 'id,displayName,groupTypes,resourceProvisioningOptions', $top: 999 },
    })),
  );
  const failed = results.find((r) => r?.error);
  if (failed?.error && results.every((r) => r?.error)) throw failed.error;
  return groupsWithGuests(
    enabled.map((g, i) => ({ guest: g.mail ?? g.userPrincipalName, groups: results[i]?.body?.value ?? [] })),
  );
}

interface LinkSearch {
  status: string;
  queryId: string;
  next?: string;
  rows: ReportRow[];
}

async function anonymousLinks(ctx: Context, days: number): Promise<LinkSearch> {
  const run = await runAuditQuery(
    ctx,
    {
      start: daysAgo(days),
      end: new Date().toISOString(),
      operations: ['AnonymousLinkCreated'],
      displayName: `tenantctl report external-sharing ${days}d`,
    },
    LINK_WAIT_SECONDS,
    { limit: Number.POSITIVE_INFINITY },
  );
  if (!('records' in run)) return { status: run.status, queryId: run.queryId, next: run.next, rows: [] };
  return {
    status: run.status,
    queryId: run.queryId,
    rows: run.records.map((r) => ({
      severity: 'medium',
      issue: `Anyone link created by ${r.userPrincipalName ?? r.userId ?? 'unknown'} on ${r.createdDateTime ?? '?'}`,
      kind: 'anonymous-link',
      subject: r.objectId ?? null,
      guests: null,
      lastSignIn: null,
      next: r.objectId
        ? `tenantctl sharepoint files permissions ${shellQuote(r.objectId)}`
        : `tenantctl purview audit results ${run.queryId}`,
    })),
  };
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'report',
    name: 'external-sharing',
    summary: 'What is shared outside the company: tenant sharing level, sites open to guests, guests, Anyone links',
    description:
      'External exposure review. `summary.settings` is the tenant SharePoint/OneDrive sharing level (the ceiling ' +
      'every site sits under). Rows: risky tenant settings (Anyone links allowed, guests may reshare), Microsoft ' +
      '365 group/Teams sites that guests are members of (per-site sharing levels are not available through ' +
      'Graph, so guest membership is what shows a site is open), every enabled guest with their last sign-in ' +
      '(never signed in or inactive for --days flagged with the cleanup command), and with --link-days N the ' +
      'Anyone links created in the last N days from the audit log (an audit search: it can take minutes; if it ' +
      'is still running the summary gives the command to collect it). Guest sign-in needs AuditLog.Read.All and ' +
      'Entra ID P1/P2.',
    examples: ['tenantctl report external-sharing', 'tenantctl report external-sharing --link-days 30 --all'],
    args: [
      DAYS_ARG,
      {
        name: 'linkDays',
        type: 'number',
        description: `Also search the audit log for Anyone links created in the last N days (1-${LINK_DAYS_MAX}).`,
      },
      ...LIST_ARGS,
    ],
    risk: 'read',
    permissions: permissionsOf(
      [...entraCommands, ...sharepointCommands, ...purviewCommands],
      ['sharepoint settings', 'entra users list', 'entra groups members', 'purview audit search'],
      ['Global Reader', 'SharePoint Administrator'],
    ),
    async run(ctx, args) {
      const days = validDays(args.days);
      if (args.linkDays !== undefined && (args.linkDays < 1 || args.linkDays > LINK_DAYS_MAX)) {
        throw new CliError('USAGE', `--link-days must be from 1 to ${LINK_DAYS_MAX} (got ${args.linkDays})`);
      }
      const guests = loadUsers(ctx, "userType eq 'Guest'");
      // Typed here: inside `ctx.sections({...})` a `.then` callback is inferred as `Promise<unknown>`.
      const siteLoad: Promise<SharedGroup[]> = guests.then((loaded) => guestGroups(ctx, loaded.users));
      const sections = await ctx.sections({
        settings: getSharePointSettings(ctx),
        guests,
        sites: siteLoad,
        anonymousLinks: args.linkDays ? anonymousLinks(ctx, args.linkDays) : Promise.resolve(null),
      });
      const gaps: Gap[] = gapsOf(sections, { guests: ACTIVITY_HINT });
      const settings = isSettledError(sections.settings) ? null : sections.settings;
      const loaded = isSettledError(sections.guests) ? null : sections.guests;
      if (loaded?.activityError) gaps.push({ section: 'signInActivity', error: loaded.activityError });
      const sites = isSettledError(sections.sites) ? [] : sections.sites;
      const links = isSettledError(sections.anonymousLinks) ? null : sections.anonymousLinks;
      const guestList = loaded ? guestRows(loaded, days) : [];
      const rows = [
        ...(settings ? settingsRows(settings) : []),
        ...(links?.rows ?? []),
        ...sharedGroupRows(sites),
        ...guestList,
      ];
      return reportList(
        rows,
        args,
        {
          settings: settings && {
            sharingCapability: settings.sharingCapability,
            sharingMeans: settings.sharingMeans,
            anonymousLinksAllowed: settings.anonymousLinksAllowed,
            domainRestriction: settings.sharingDomainRestrictionMode,
            allowedDomains: settings.sharingAllowedDomains,
            blockedDomains: settings.sharingBlockedDomains,
          },
          guests: guestList.length,
          guestsNeverSignedIn: guestList.filter((r) => r.next?.startsWith('tenantctl entra users delete')).length,
          guestsInactive: guestList.filter((r) => r.next?.startsWith('tenantctl entra users disable')).length,
          sitesWithGuests: sites.length,
          anonymousLinks: !args.linkDays
            ? 'not searched: pass --link-days N'
            : links
              ? links.next
                ? { status: links.status, queryId: links.queryId, next: links.next }
                : { days: args.linkDays, created: links.rows.length, queryId: links.queryId }
              : null,
        },
        gaps,
      );
    },
  }),
];
