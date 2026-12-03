import { CliError } from '../../core/errors.ts';
import { seg } from '../../core/graph.ts';
import { type ResolvedUser, resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand, type ListResult } from '../../core/types.ts';
import { compact, daysAgo, daysSince, isSettledError, shellQuote } from '../../core/util.ts';
import { targetKind } from '../intune/assignments.ts';
import {
  AUTOPILOT_DEVICES_PATH,
  type AutopilotDevice,
  type AutopilotEvent,
  EVENTS_PATH,
  eventFailed,
  intuneRecords,
  resolveAutopilotDevice,
  shapeAutopilotDevice,
  shapeEvent,
} from '../intune/autopilot.ts';
import { deviceSummary, listDevices, type ManagedDevice, primaryUserClause, scan } from '../intune/common.ts';
import { CONFIGS_PATH, type EnrollmentConfig, keySettings, typeOf } from '../intune/enrollment.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';

const ALL = Number.POSITIVE_INFINITY;
const MAX_DEVICES = 10;
const STALE_SYNC_DAYS = 7;
/** A device that enrolled this long ago and never checked in after its first sync is stuck. */
const STUCK_AFTER_HOURS = 2;
const HOUR_MS = 3_600_000;

interface CleanupRule {
  displayName?: string | null;
  deviceCleanupRulePlatformType?: string | null;
  deviceInactivityBeforeRetirementInDays?: number | null;
}

interface DeviceCheck {
  device: AutopilotDevice;
  profile: string | null;
  intune: ManagedDevice[];
  events: AutopilotEvent[];
}

const label = (d: AutopilotDevice) => d.serialNumber || d.id;
const realDate = (iso: string | null | undefined) => (iso && !iso.startsWith('0001-') ? iso : null);

function profileFindings(d: AutopilotDevice, enrolled: boolean): Finding[] {
  const serial = shellQuote(label(d));
  const status = d.deploymentProfileAssignmentStatus ?? 'unknown';
  if (status === 'notAssigned' || (status === 'unknown' && !enrolled)) {
    return [
      {
        severity: 'high',
        area: 'autopilot profile',
        issue: `${label(d)} has no Autopilot deployment profile`,
        detail:
          `It gets the normal Windows setup instead of Autopilot. Put it in a device group a profile targets` +
          `${d.groupTag ? ` (its group tag is "${d.groupTag}")` : ' (it has no group tag)'}, then wait for assignedInSync before resetting it.`,
        next: 'tenantctl intune autopilot profiles list',
      },
    ];
  }
  if (status === 'failed') {
    return [
      {
        severity: 'high',
        area: 'autopilot profile',
        issue: `Assigning the deployment profile to ${label(d)} failed`,
        detail: d.deploymentProfileAssignmentDetailedStatus ?? undefined,
        next: `tenantctl intune autopilot get ${serial}`,
      },
    ];
  }
  // assignedUnkownSyncState (sic) shows on devices that deploy fine, so only pending and out-of-sync warn.
  if (status === 'pending' || (!enrolled && status === 'assignedOutOfSync')) {
    return [
      {
        severity: 'medium',
        area: 'autopilot profile',
        issue: `${label(d)} profile assignment is ${status}`,
        detail:
          'Do not reset or power on the device for setup until the status is assignedInSync, or it may skip Autopilot.',
        next: `tenantctl intune autopilot get ${serial}`,
      },
    ];
  }
  return [];
}

function intuneFindings(
  d: AutopilotDevice,
  records: ManagedDevice[],
  cleanupDays: number | null,
  now: number,
): Finding[] {
  const serial = shellQuote(label(d));
  const findings: Finding[] = [];
  if (d.enrollmentState === 'failed' || d.enrollmentState === 'blocked') {
    findings.push({
      severity: 'high',
      area: 'enrollment',
      issue: `Intune enrollment of ${label(d)} is ${d.enrollmentState}`,
      detail:
        d.enrollmentState === 'blocked'
          ? 'An enrollment restriction or the device limit stopped it; see the restrictions in this report.'
          : 'See the latest Autopilot event for the phase that failed.',
      next: `tenantctl intune autopilot events ${serial}`,
    });
  }
  if (!records.length) {
    if (d.enrollmentState === 'enrolled') {
      findings.push({
        severity: 'medium',
        area: 'enrollment',
        issue: `${label(d)} shows as enrolled but has no Intune device record`,
        detail: cleanupDays
          ? `A cleanup rule hides devices inactive for ${cleanupDays} days, or the record was deleted. Re-enroll (reset) the device.`
          : 'The record was deleted. Re-enroll (reset) the device.',
        next: `tenantctl intune autopilot get ${serial}`,
      });
    } else if (d.enrollmentState === 'notContacted') {
      findings.push({
        severity: 'info',
        area: 'enrollment',
        issue: `${label(d)} has never enrolled`,
        detail: 'Normal for a new device that has not been turned on yet.',
      });
    }
    return findings;
  }
  if (records.length > 1) {
    findings.push({
      severity: 'low',
      area: 'enrollment',
      issue: `${records.length} Intune records share serial ${label(d)}`,
      detail: 'Usually left over from re-enrolling; old records can confuse reports and compliance.',
      next: `tenantctl intune devices list --search ${serial}`,
    });
  }
  const latest = [...records].sort((a, b) =>
    (b.enrolledDateTime ?? '').localeCompare(a.enrolledDateTime ?? ''),
  )[0] as ManagedDevice;
  const name = shellQuote(latest.deviceName ?? latest.id);
  const enrolled = realDate(latest.enrolledDateTime);
  const synced = realDate(latest.lastSyncDateTime);
  const sinceEnrolHours = enrolled ? (now - Date.parse(enrolled)) / HOUR_MS : null;
  const syncedAfterEnrol = enrolled && synced ? (Date.parse(synced) - Date.parse(enrolled)) / HOUR_MS : null;
  const stale = daysSince(synced, now);
  if (
    sinceEnrolHours !== null &&
    sinceEnrolHours > STUCK_AFTER_HOURS &&
    (syncedAfterEnrol === null || syncedAfterEnrol < 0.25)
  ) {
    findings.push({
      severity: 'high',
      area: 'enrollment',
      issue: `${latest.deviceName ?? label(d)} enrolled ${Math.round(sinceEnrolHours)} h ago and has not checked in since`,
      detail: 'Setup is stuck (often the Enrollment Status Page) or the device never finished its first sync.',
      next: `tenantctl troubleshoot device ${name}`,
    });
  } else if (stale !== null && stale > STALE_SYNC_DAYS) {
    findings.push({
      severity: 'medium',
      area: 'enrollment',
      issue: `${latest.deviceName ?? label(d)} has not checked in with Intune for ${stale} days`,
      detail: cleanupDays ? `A cleanup rule removes it after ${cleanupDays} days without a check-in.` : undefined,
      next: `tenantctl troubleshoot device ${name}`,
    });
  }
  if (latest.complianceState === 'noncompliant') {
    findings.push({
      severity: 'medium',
      area: 'compliance',
      issue: `${latest.deviceName ?? label(d)} is not compliant`,
      next: `tenantctl troubleshoot device ${name}`,
    });
  }
  return findings;
}

/** The newest deployment decides: an old failure followed by a success is history. */
function eventFindings(d: AutopilotDevice, events: AutopilotEvent[], now: number): Finding[] {
  const serial = shellQuote(label(d));
  const latest = events[0];
  if (!latest) return [];
  const shaped = shapeEvent(latest);
  const findings: Finding[] = [];
  if (eventFailed(latest)) {
    findings.push({
      severity: 'high',
      area: 'deployment',
      issue: `Latest Autopilot deployment of ${label(d)} failed${shaped.failedPhase ? ` in ${shaped.failedPhase}` : ''}`,
      detail:
        [
          shaped.failureDetails,
          shaped.failedPhase === 'deviceSetup'
            ? 'A blocking app, policy or certificate in the Enrollment Status Page device phase failed or timed out.'
            : shaped.failedPhase === 'accountSetup'
              ? 'Something in the Enrollment Status Page user phase failed or timed out.'
              : null,
          `At ${shaped.time ?? 'unknown time'}, profile ${shaped.profile ?? 'unknown'}, ESP ${shaped.enrollmentStatusPage ?? 'unknown'}.`,
        ]
          .filter(Boolean)
          .join(' ') || undefined,
      next: `tenantctl intune autopilot events ${serial}`,
    });
  } else if (latest.deploymentState === 'successWithTimeout') {
    findings.push({
      severity: 'medium',
      area: 'deployment',
      issue: `Latest Autopilot deployment of ${label(d)} hit the Enrollment Status Page timeout`,
      detail: `Took ${shaped.totalMinutes ?? '?'} minutes; something it waited for did not finish. Raise the ESP timeout or remove slow blocking apps.`,
      next: `tenantctl intune autopilot events ${serial}`,
    });
  } else if (latest.deploymentState === 'inProgress') {
    const hours = latest.eventDateTime ? (now - Date.parse(latest.eventDateTime)) / HOUR_MS : 0;
    if (hours > STUCK_AFTER_HOURS) {
      findings.push({
        severity: 'medium',
        area: 'deployment',
        issue: `Autopilot deployment of ${label(d)} has been in progress for ${Math.round(hours)} h`,
        detail: 'It is probably stuck on the Enrollment Status Page.',
        next: `tenantctl intune autopilot events ${serial}`,
      });
    }
  }
  const earlier = events.slice(1).filter(eventFailed).length;
  if (earlier && !eventFailed(latest)) {
    findings.push({
      severity: 'low',
      area: 'deployment',
      issue: `${earlier} earlier failed deployment${earlier === 1 ? '' : 's'} of ${label(d)}`,
      detail: 'The latest attempt got past them.',
      next: `tenantctl intune autopilot events ${serial}`,
    });
  }
  return findings;
}

export interface AppliedConfig {
  type: string;
  name: string | null;
  priority: number | null;
  settings: unknown;
}

/**
 * The configuration of each type that applies to a user: the lowest-priority one assigned to a group they are in
 * (or to all users/devices), else the built-in default. Device-targeted Enrollment Status Pages are not resolved.
 */
export function applicableConfigs(configs: EnrollmentConfig[], groupIds: Set<string> | null): AppliedConfig[] {
  const byType = new Map<string, EnrollmentConfig[]>();
  for (const config of configs) byType.set(typeOf(config), [...(byType.get(typeOf(config)) ?? []), config]);
  const out: AppliedConfig[] = [];
  for (const [type, list] of byType) {
    const isDefault = (c: EnrollmentConfig) =>
      c.priority === 0 || (c.deviceEnrollmentConfigurationType ?? '').startsWith('default');
    const applies = (c: EnrollmentConfig) => {
      const targets = c.assignments ?? [];
      const hit = (kinds: string[]) =>
        targets.some((a) => {
          const kind = targetKind(a.target);
          if (kind === 'allUsers' || kind === 'allDevices') return kinds.includes('group');
          const id = a.target?.groupId;
          return kinds.includes(kind) && typeof id === 'string' && groupIds?.has(id);
        });
      return hit(['group']) && !hit(['exclude']);
    };
    const chosen =
      list.filter((c) => !isDefault(c) && applies(c)).sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))[0] ??
      list.find(isDefault);
    if (!chosen) continue;
    out.push({
      type,
      name: chosen.displayName ?? null,
      priority: chosen.priority ?? null,
      settings: keySettings(chosen, {}),
    });
  }
  return out;
}

export function configFindings(applied: AppliedConfig[], userDevices: number | null, upn: string | null): Finding[] {
  const findings: Finding[] = [];
  for (const config of applied) {
    const settings = config.settings as Record<string, unknown> | undefined;
    if (config.type === 'platformRestrictions' || config.type === 'platformRestriction') {
      const platforms = (settings?.platforms ?? []) as { platform: string; blocked?: boolean | null }[];
      const windows = platforms.find((p) => p.platform.toLowerCase() === 'windows');
      if (windows?.blocked) {
        findings.push({
          severity: 'high',
          area: 'restrictions',
          issue: `Windows enrollment is blocked by "${config.name ?? 'default restriction'}"`,
          next: `tenantctl intune enrollment get ${shellQuote(config.name ?? 'default')}`,
        });
      }
    }
    if (config.type === 'deviceLimit' && typeof settings?.limit === 'number' && userDevices !== null) {
      if (userDevices >= settings.limit) {
        findings.push({
          severity: 'high',
          area: 'restrictions',
          issue: `User has reached the device limit (${userDevices} of ${settings.limit})`,
          detail: `Set by "${config.name ?? 'default'}". Further enrollments fail until a device is removed or the limit is raised.`,
          next: upn
            ? `tenantctl intune devices list --user ${shellQuote(upn)}`
            : 'tenantctl intune enrollment list --type deviceLimit',
        });
      }
    }
    if (config.type === 'enrollmentStatusPage' && settings?.blockDeviceUseUntilInstalled) {
      const apps = settings.blockingApps;
      findings.push({
        severity: 'info',
        area: 'enrollment status page',
        issue: `Setup waits for ${Array.isArray(apps) ? `${apps.length} app(s)` : 'all required apps'} ("${config.name ?? 'default'}", timeout ${settings.timeoutMinutes ?? '?'} min)`,
        detail: 'A blocking app that fails or installs slowly makes Autopilot fail or time out.',
        next: `tenantctl intune enrollment get ${shellQuote(config.name ?? 'default')}`,
      });
    }
  }
  return findings;
}

type Subject = { kind: 'device'; device: AutopilotDevice } | { kind: 'user'; user: ResolvedUser };

/** A serial or device first (what is usually typed); then a user. The device error wins when neither matches. */
async function resolveSubject(ctx: Context, ref: string): Promise<Subject> {
  const value = ref.trim();
  if (value.includes('@') || value.toLowerCase() === 'me') return { kind: 'user', user: await resolveUser(ctx, value) };
  try {
    return { kind: 'device', device: await resolveAutopilotDevice(ctx, value) };
  } catch (error) {
    if (!(error instanceof CliError && error.code === 'NOT_FOUND')) throw error;
    try {
      return { kind: 'user', user: await resolveUser(ctx, value) };
    } catch (userError) {
      if (userError instanceof CliError && userError.code === 'NOT_FOUND') throw error;
      throw userError;
    }
  }
}

async function userAutopilotDevices(
  ctx: Context,
  user: ResolvedUser,
  devices: ManagedDevice[],
): Promise<AutopilotDevice[]> {
  const serials = new Set(devices.flatMap((d) => (d.serialNumber ? [d.serialNumber.toLowerCase()] : [])));
  const upn = user.userPrincipalName.toLowerCase();
  const { items } = await scan<AutopilotDevice>(
    ctx,
    AUTOPILOT_DEVICES_PATH,
    {},
    (d) => (d.userPrincipalName ?? '').toLowerCase() === upn || serials.has((d.serialNumber ?? '').toLowerCase()),
    MAX_DEVICES,
    'beta',
  );
  return items;
}

/** Events for these serials (and the user), newest first. eventDateTime filtering is undocumented: fall back on 400. */
async function deploymentEvents(ctx: Context, serials: string[], upn: string | null, days: number) {
  const wanted = new Set(serials.map((s) => s.toLowerCase()));
  const since = daysAgo(days);
  const keep = (e: AutopilotEvent) =>
    (wanted.has((e.deviceSerialNumber ?? '').toLowerCase()) ||
      (upn !== null && (e.userPrincipalName ?? '').toLowerCase() === upn.toLowerCase())) &&
    (e.eventDateTime ?? '') >= since;
  let events: ListResult<AutopilotEvent>;
  try {
    events = await scan<AutopilotEvent>(ctx, EVENTS_PATH, { $filter: `eventDateTime ge ${since}` }, keep, ALL, 'beta');
  } catch (error) {
    if (!(error instanceof CliError && error.status === 400)) throw error;
    events = await scan<AutopilotEvent>(ctx, EVENTS_PATH, {}, keep, ALL, 'beta');
  }
  return [...events.items].sort((a, b) => (b.eventDateTime ?? '').localeCompare(a.eventDateTime ?? ''));
}

async function profileName(ctx: Context, device: AutopilotDevice): Promise<string | null> {
  const expanded = await ctx.graph.get<{ deploymentProfile?: { displayName?: string | null } | null }>(
    `${AUTOPILOT_DEVICES_PATH}/${seg(device.id)}`,
    { version: 'beta', query: { $expand: 'deploymentProfile' } },
  );
  return expanded.deploymentProfile?.displayName ?? null;
}

async function enrollmentConfigs(ctx: Context): Promise<EnrollmentConfig[]> {
  const { items } = await ctx.graph.list<EnrollmentConfig>(CONFIGS_PATH, {
    version: 'beta',
    query: { $expand: 'assignments' },
    limit: ALL,
  });
  return items;
}

async function cleanupRules(ctx: Context): Promise<CleanupRule[]> {
  const { items } = await ctx.graph.list<CleanupRule>('/deviceManagement/managedDeviceCleanupRules', {
    version: 'beta',
    limit: ALL,
  });
  return items;
}

async function userGroupIds(ctx: Context, userId: string): Promise<Set<string>> {
  const { items } = await ctx.graph.list<{ id: string }>(
    `/users/${seg(userId)}/transitiveMemberOf/microsoft.graph.group`,
    {
      query: { $select: 'id' },
      limit: ALL,
    },
  );
  return new Set(items.map((g) => g.id));
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'enrollment',
    summary: 'Why a Windows device fails Autopilot or Intune enrollment: profile, restrictions, ESP, stuck devices',
    description:
      'Use for "new laptop didn\'t get our setup", "stuck on Enrollment Status Page" or "can\'t enroll". Pass a ' +
      'serial number or Intune device name to check that device, or a user to check the Autopilot devices ' +
      'assigned to them or matching their Intune devices (up to 10). Checks the Autopilot deployment profile ' +
      'assignment, the newest Autopilot deployment events (failed phase, ESP timeout, stuck in progress), ' +
      'whether an Intune record exists and has checked in since enrolling, the enrollment restrictions, device ' +
      'limit and Enrollment Status Page that apply to the user, and device cleanup rules. --days limits events.',
    examples: [
      'tenantctl troubleshoot enrollment 5CG1234XYZ',
      'tenantctl troubleshoot enrollment jane@contoso.com --days 7',
    ],
    args: [
      {
        name: 'target',
        type: 'string',
        required: true,
        positional: true,
        description: 'Serial number, Intune device name, or user (UPN, email, name).',
      },
      { name: 'days', type: 'number', default: 30, description: 'Autopilot events to read, in days.' },
    ],
    risk: 'read',
    permissions: permissionsOf(
      intuneCommands,
      ['intune autopilot get', 'intune autopilot events', 'intune enrollment list', 'intune devices list'],
      ['Intune Administrator', 'Global Reader'],
    ),
    async run(ctx, args) {
      const subject = await resolveSubject(ctx, args.target);
      // Autopilot often has no assigned user; the Intune record's primary user then decides which restrictions,
      // device limit and ESP apply.
      const deviceRecords =
        subject.kind === 'device' ? await intuneRecords(ctx, subject.device).catch(() => null) : null;
      const userRef =
        subject.kind === 'device'
          ? subject.device.userPrincipalName || deviceRecords?.[0]?.userPrincipalName || null
          : null;
      const user =
        subject.kind === 'user' ? subject.user : userRef ? await resolveUser(ctx, userRef).catch(() => null) : null;
      // Only feeds the device-limit check and the user's serials, so a failure must not sink the report.
      const userDevices = user
        ? await listDevices(ctx, [primaryUserClause(user)], 100).then(
            (r) => r.items,
            () => null,
          )
        : null;
      const autopilot =
        subject.kind === 'device' ? [subject.device] : await userAutopilotDevices(ctx, subject.user, userDevices ?? []);
      const serials = autopilot.flatMap((d) => (d.serialNumber ? [d.serialNumber] : []));
      const sections = await ctx.sections({
        intune: deviceRecords
          ? Promise.resolve([deviceRecords])
          : Promise.all(autopilot.map((d) => intuneRecords(ctx, d))),
        profiles: Promise.all(autopilot.map((d) => profileName(ctx, d).catch(() => null))),
        events: deploymentEvents(ctx, serials, user?.userPrincipalName ?? null, args.days),
        configs: enrollmentConfigs(ctx),
        userGroups: user ? userGroupIds(ctx, user.id) : Promise.resolve(null),
        cleanupRules: cleanupRules(ctx),
      });
      const now = Date.now();
      const cleanup = isSettledError(sections.cleanupRules) ? [] : sections.cleanupRules;
      const cleanupDays =
        cleanup
          .filter((r) => ['all', 'windows'].includes(r.deviceCleanupRulePlatformType ?? 'all'))
          .map((r) => r.deviceInactivityBeforeRetirementInDays ?? 0)
          .filter((d) => d > 0)
          .sort((a, b) => a - b)[0] ?? null;
      const events = isSettledError(sections.events) ? [] : sections.events;
      const checks: DeviceCheck[] = autopilot.map((device, index) => ({
        device,
        profile: isSettledError(sections.profiles) ? null : (sections.profiles[index] ?? null),
        intune: isSettledError(sections.intune) ? [] : (sections.intune[index] ?? []),
        events: events.filter(
          (e) => (e.deviceSerialNumber ?? '').toLowerCase() === (device.serialNumber ?? '').toLowerCase(),
        ),
      }));
      const groups = isSettledError(sections.userGroups) ? null : sections.userGroups;
      const applied = isSettledError(sections.configs) || !groups ? [] : applicableConfigs(sections.configs, groups);
      const findings = sortFindings([
        ...checks.flatMap((c) => [
          ...profileFindings(c.device, c.device.enrollmentState === 'enrolled' || c.intune.length > 0),
          ...(isSettledError(sections.intune) ? [] : intuneFindings(c.device, c.intune, cleanupDays, now)),
          ...eventFindings(c.device, c.events, now),
        ]),
        ...configFindings(applied, userDevices?.length ?? null, user?.userPrincipalName ?? null),
      ]);
      if (subject.kind === 'user' && !autopilot.length) {
        findings.unshift({
          severity: 'medium',
          area: 'autopilot',
          issue: 'No Autopilot device is assigned to the user or matches their Intune devices',
          detail: 'Register the device with its hardware hash, or pass its serial number.',
          next: `tenantctl intune autopilot list --user ${shellQuote(subject.user.userPrincipalName)}`,
        });
      }
      const missing = unavailable(sections);
      const name = subject.kind === 'user' ? subject.user.userPrincipalName : label(subject.device);
      return {
        subject: compact({
          kind: subject.kind,
          serialNumber: subject.kind === 'device' ? (subject.device.serialNumber ?? null) : undefined,
          user: user?.userPrincipalName ?? null,
        }),
        verdict: verdict(name, findings, missing),
        findings,
        unavailable: missing,
        devices: checks.map((c) => ({
          autopilot: shapeAutopilotDevice(c.device),
          deploymentProfile: c.profile,
          intune: c.intune.map(deviceSummary),
          latestEvent: c.events[0] ? shapeEvent(c.events[0]) : null,
        })),
        enrollmentConfigurations: user
          ? applied.map((a) => ({ type: a.type, name: a.name, priority: a.priority }))
          : null,
        cleanupRules: isSettledError(sections.cleanupRules)
          ? sections.cleanupRules
          : cleanup.map((r) => ({
              name: r.displayName ?? null,
              platform: r.deviceCleanupRulePlatformType ?? null,
              inactiveDays: r.deviceInactivityBeforeRetirementInDays ?? null,
            })),
      };
    },
  }),
];
