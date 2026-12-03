import { CliError } from '../../core/errors.ts';
import { listLimit } from '../../core/listing.ts';
import type { Context, ListResult } from '../../core/types.ts';
import { daysSince, isSettledError } from '../../core/util.ts';
import type { GraphUser, SignInActivity, SubscribedSku } from '../entra/users.ts';
import type { Severity } from '../troubleshoot/findings.ts';

export const ALL = Number.POSITIVE_INFINITY;

/** One thing to clean up. `next` is the exact command that fixes (or, when no command can, inspects) it. */
export interface ReportRow {
  severity: Severity;
  issue: string;
  next?: string;
  [key: string]: unknown;
}

export type Gap = { section: string; error: { code: string; message: string } };

const RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

/**
 * A report needs every row to classify and count, so it always reads everything and applies `--top` afterwards:
 * the summary describes the whole tenant while the rows shown stay short. Rows keep their order within a
 * severity, so reports put what matters most (licensed users, admins) first.
 */
export function reportList(
  rows: ReportRow[],
  args: { top: number; all: boolean },
  summary: Record<string, unknown>,
  gaps: Gap[] = [],
): ListResult<ReportRow> {
  const sorted = rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => RANK[a.row.severity] - RANK[b.row.severity] || a.index - b.index)
    .map((entry) => entry.row);
  const limit = listLimit(args);
  // `next` third, so a terminal table (which shows the first few columns) always carries the fix.
  const items = sorted
    .slice(0, limit)
    .map(({ severity, issue, next, ...rest }) => ({ severity, issue, next, ...rest }));
  return {
    items,
    truncated: sorted.length > items.length,
    total: sorted.length,
    summary,
    ...(gaps.length ? { unavailable: gaps } : {}),
  };
}

/** Sections that failed, with a hint naming the usual cause, in the list envelope's `unavailable` shape. */
export function gapsOf(sections: Record<string, unknown>, hints: Record<string, string> = {}): Gap[] {
  const out: Gap[] = [];
  for (const [section, value] of Object.entries(sections)) {
    if (!isSettledError(value)) continue;
    const hint = hints[section];
    const { code, message } = value.error;
    out.push({ section, error: { code, message: hint && code !== 'TIMEOUT' ? `${message} ${hint}` : message } });
  }
  return out;
}

export const DAYS_ARG = {
  name: 'days',
  type: 'number',
  default: 90,
  description: 'Days without activity before an account or device counts as stale.',
} as const;

export function validDays(days: number, max = 3650): number {
  if (!Number.isInteger(days) || days < 1 || days > max) {
    throw new CliError('USAGE', `--days must be a whole number from 1 to ${max} (got ${days})`);
  }
  return days;
}

export interface ReportUser extends GraphUser {
  externalUserState?: string | null;
}

const USER_FIELDS =
  'id,displayName,userPrincipalName,mail,accountEnabled,userType,createdDateTime,onPremisesSyncEnabled,' +
  'externalUserState,assignedLicenses,licenseAssignmentStates';

export interface LoadedUsers {
  users: ReportUser[];
  /** Why sign-in activity is missing (needs AuditLog.Read.All and Entra ID P1/P2); undefined when it loaded. */
  activityError?: { code: string; message: string };
}

export const ACTIVITY_HINT = 'Sign-in activity needs AuditLog.Read.All and Entra ID P1 or P2.';

/**
 * Users with their sign-in activity. Selecting `signInActivity` without AuditLog.Read.All or a P1 licence fails
 * the whole request, so the list is retried without it and the report says which checks it had to skip.
 */
export async function loadUsers(ctx: Context, filter?: string) {
  const advanced = filter?.includes('$count') ?? false;
  const load = (activity: boolean) =>
    ctx.graph.list<ReportUser>('/users', {
      query: {
        $select: activity ? `${USER_FIELDS},signInActivity` : USER_FIELDS,
        $filter: filter,
        $count: advanced ? true : undefined,
      },
      advanced,
      limit: ALL,
      // Graph caps pages at 120 users once signInActivity is selected.
      pageSize: activity ? 120 : 999,
    });
  try {
    return { users: (await load(true)).items } satisfies LoadedUsers;
  } catch (error) {
    if (error instanceof CliError && error.code === 'THROTTLED') throw error;
    const users = (await load(false)).items;
    const reason = error instanceof CliError ? error : new CliError('GRAPH_ERROR', String(error));
    return {
      users,
      activityError: { code: reason.code, message: `${reason.message} ${ACTIVITY_HINT}` },
    } satisfies LoadedUsers;
  }
}

/** Most recent sign-in of any kind: interactive, non-interactive (token refresh) or the last successful one. */
export function lastActivity(activity: SignInActivity | null | undefined): string | null {
  const times = [
    activity?.lastSignInDateTime,
    activity?.lastNonInteractiveSignInDateTime,
    activity?.lastSuccessfulSignInDateTime,
  ].filter((t): t is string => typeof t === 'string' && Date.parse(t) > 0);
  return times.sort().at(-1) ?? null;
}

export type Activity =
  | { state: 'active'; last: string; days: number }
  | { state: 'stale'; last: string; days: number }
  | { state: 'never'; createdDaysAgo: number | null }
  /** Created within the window and never signed in yet: a new account, not a stale one. */
  | { state: 'new' };

export function activityOf(user: ReportUser, days: number, now = Date.now()): Activity {
  const last = lastActivity(user.signInActivity);
  if (last) {
    const since = daysSince(last, now) ?? 0;
    return { state: since >= days ? 'stale' : 'active', last, days: since };
  }
  const created = daysSince(user.createdDateTime, now);
  if (created !== null && created < days) return { state: 'new' };
  return { state: 'never', createdDaysAgo: created };
}

/** SKU part numbers by id, so rows say SPE_E3 rather than a GUID. */
export function skuNames(skus: SubscribedSku[] | null): Record<string, string> {
  return Object.fromEntries((skus ?? []).map((s) => [s.skuId, s.skuPartNumber]));
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * Methods in `userRegistrationDetails.methodsRegistered` that do not count as MFA (email and security questions
 * only reset passwords; a Temporary Access Pass is short-lived), and the phone methods Microsoft calls weakest.
 * Everything else (Authenticator, OTP, FIDO2, passkeys, Windows Hello, ...) is strong, so new method types
 * count as strong without a code change.
 */
const NOT_MFA: Record<string, true> = {
  email: true,
  securityQuestion: true,
  temporaryAccessPass: true,
  appPassword: true,
  none: true,
};
const PHONE: Record<string, true> = {
  mobilePhone: true,
  alternateMobilePhone: true,
  officePhone: true,
  sms: true,
  voice: true,
};

export type MfaStrength = 'strong' | 'phone-only' | 'none';

export function mfaStrength(methods: readonly string[] | null | undefined): MfaStrength {
  const list = methods ?? [];
  if (list.some((m) => !NOT_MFA[m] && !PHONE[m])) return 'strong';
  if (list.some((m) => PHONE[m])) return 'phone-only';
  return 'none';
}

export interface RegistrationDetail {
  id: string;
  userPrincipalName?: string;
  userDisplayName?: string;
  userType?: string;
  isAdmin?: boolean;
  isMfaRegistered?: boolean;
  isMfaCapable?: boolean;
  methodsRegistered?: string[];
  lastUpdatedDateTime?: string;
}

export const REGISTRATION_PATH = '/reports/authenticationMethods/userRegistrationDetails';
export const REGISTRATION_HINT = 'The MFA registration report needs AuditLog.Read.All and Entra ID P1 or P2.';
