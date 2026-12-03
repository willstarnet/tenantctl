import { odata, seg } from '../../core/graph.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, daysSince, isSettledError, shellQuote } from '../../core/util.ts';
import {
  type Assignment,
  type AssignmentFilter,
  assignmentGroupNames,
  listAssignments,
  listFilters,
  platformFamily,
  type Subject,
  targetKind,
} from '../intune/assignments.ts';
import {
  APPS_PATH,
  type ManagedDevice,
  odataType,
  platformOf,
  resolveCatalogItem,
  resolveManagedDevice,
  shapeManagedDevice,
} from '../intune/common.ts';
import { fetchReportRows, type ReportRow } from '../intune/devices.ts';
import { commands as intuneCommands } from '../intune/index.ts';
import { type Finding, permissionsOf, sortFindings, unavailable, verdict } from './findings.ts';

const ALL = Number.POSITIVE_INFINITY;
const NO_USER = '00000000-0000-0000-0000-000000000000';
const STALE_CHECKIN_DAYS = 1;

/**
 * Install errors seen most often, by the hex code Intune reports. Win32 errors (0x8007xxxx) not listed here are
 * still decoded to their Windows error number in `explainInstallError`.
 */
const INSTALL_ERRORS: Record<string, string> = {
  '0x87D1041C':
    'The app installed but Intune could not detect it afterwards: the detection rule does not match what the installer put on disk.',
  '0x87D30065':
    'The device could not get the app content from Intune: a network, proxy or Delivery Optimization problem.',
  '0x80070643':
    'Fatal error during installation (MSI 1603): run the installer by hand on the device to see the real error.',
  '0x80070652': 'Another installation was in progress (MSI 1618): Intune retries later.',
  '0x8007064C': 'The installation source was not available (MSI 1612).',
  '0x80070641': 'The Windows Installer service could not be reached (MSI 1601).',
  '0x80070002': 'A file was not found: check the install command and the paths in the package.',
  '0x80070005': 'Access denied: the installer ran without the rights it needs (check install context system/user).',
  '0x80073CF3': 'The package failed update, dependency or conflict validation.',
  '0x80073CF9': 'The app package failed to install (MSIX/AppX deployment error).',
  '0x80073CFB': 'The same package is already installed with different content: remove it first.',
  '0x80073D02': 'The app is running and could not be updated: close it, or let Intune retry.',
};

export function explainInstallError(code: string | null): string | null {
  if (!code) return null;
  const known = INSTALL_ERRORS[code.toUpperCase().replace(/^0X/, '0x')];
  if (known) return known;
  const win32 = code.match(/^0x8007([0-9a-f]{4})$/i);
  if (win32) return `Windows error ${Number.parseInt(win32[1] as string, 16)}.`;
  return null;
}

export interface AssignmentCheck {
  intent: string | null;
  target: string;
  group?: string | null;
  /** The device or its primary user is a (transitive) member of the target, or the target is all users/devices. */
  inScope: boolean;
  filter?: string | null;
  filterMode?: string;
  /** Whether the device matches the filter rule now; null when it could not be evaluated. */
  filterMatches?: boolean | null;
  applies: boolean;
}

interface FilterRef {
  id: string;
  mode: string;
}

function filterOf(assignment: Assignment): FilterRef | null {
  const id = assignment.target?.deviceAndAppManagementAssignmentFilterId;
  const mode = assignment.target?.deviceAndAppManagementAssignmentFilterType;
  return id && mode && mode !== 'none' ? { id, mode } : null;
}

/**
 * How each assignment lands on this device. Exclusion wins over inclusion, as in Intune; an include filter must
 * match and an exclude filter must not, or the assignment is skipped.
 */
export function checkAssignments(
  assignments: Assignment[],
  device: Pick<ManagedDevice, 'userId'>,
  groups: Set<string>,
  names: Record<string, string | null>,
  filters: Record<string, string | null>,
  matches: Record<string, boolean | null>,
): AssignmentCheck[] {
  const hasUser = Boolean(device.userId && device.userId !== NO_USER);
  return assignments.map((assignment) => {
    const kind = targetKind(assignment.target);
    const groupId = typeof assignment.target?.groupId === 'string' ? assignment.target.groupId : undefined;
    const inScope =
      kind === 'allDevices' || (kind === 'allUsers' && hasUser) || (groupId !== undefined && groups.has(groupId));
    const filter = filterOf(assignment);
    const match = filter ? (matches[filter.id] ?? null) : undefined;
    const filterOk = !filter || match === null || (filter.mode === 'include' ? match : !match);
    return compact({
      intent: assignment.intent ?? null,
      target: kind,
      group: groupId ? (names[groupId] ?? null) : undefined,
      inScope,
      filter: filter ? (filters[filter.id] ?? null) : undefined,
      filterMode: filter?.mode,
      filterMatches: match,
      applies: kind !== 'exclude' && inScope && filterOk,
    }) as AssignmentCheck;
  });
}

export interface InstallState {
  state: string;
  detail: string | null;
  errorCode: string | null;
  user: string | null;
  appVersion: string | null;
  lastModifiedDateTime: string | null;
}

export function shapeInstallRows(rows: ReportRow[]): InstallState[] {
  const text = (value: unknown) => (typeof value === 'string' && value !== '' ? value : null);
  return rows.map((r) => {
    const code = typeof r.ErrorCode === 'number' ? r.ErrorCode : 0;
    return {
      state: text(r.AppInstallState_loc) ?? 'unknown',
      detail: text(r.AppInstallStateDetails_loc),
      errorCode: text(r.HexErrorCode) ?? (code ? `0x${(code >>> 0).toString(16).toUpperCase()}` : null),
      user: r.UserId === NO_USER ? null : text(r.UserPrincipalName),
      appVersion: text(r.AppVersion),
      lastModifiedDateTime: text(r.LastModifiedDateTime),
    };
  });
}

export function appInstallFindings(input: {
  app: Subject;
  device: ManagedDevice;
  checks: AssignmentCheck[] | null;
  states: InstallState[] | null;
  now?: number;
}): Finding[] {
  const { app, device, checks, states } = input;
  const findings: Finding[] = [];
  const deviceName = device.deviceName ?? device.id;
  const deviceRef = shellQuote(deviceName);
  const appRef = shellQuote(app.name);
  const appFamily = platformFamily(app.platform);
  const deviceFamily = platformOf(device);
  if (appFamily && deviceFamily !== 'other' && appFamily !== deviceFamily) {
    findings.push({
      severity: 'high',
      area: 'platform',
      issue: `${app.name} is a ${appFamily} app; ${deviceName} runs ${device.operatingSystem ?? deviceFamily}`,
      detail: 'It can never install there. Pick the app built for this platform.',
      next: `tenantctl intune apps list --search ${appRef}`,
    });
  }
  if (checks) {
    const excluded = checks.filter((c) => c.target === 'exclude' && c.inScope);
    const applying = checks.filter((c) => c.applies);
    const filteredOut = checks.filter((c) => c.target !== 'exclude' && c.inScope && !c.applies);
    if (excluded.length) {
      findings.push({
        severity: 'high',
        area: 'assignment',
        issue: `${deviceName} or its user is in an excluded group: ${excluded.map((c) => c.group ?? '(unknown group)').join(', ')}`,
        detail: 'Exclusions win over every inclusion, so the app is not deployed to this device.',
        next: `tenantctl intune apps assignments ${appRef}`,
      });
    } else if (!applying.length && filteredOut.length) {
      for (const check of filteredOut) {
        findings.push({
          severity: 'high',
          area: 'assignment filter',
          issue: `Assignment filter "${check.filter ?? 'unknown'}" (${check.filterMode}) keeps the app off ${deviceName}`,
          detail: `The ${check.intent ?? ''} assignment to ${check.group ?? check.target} reaches the device, but the filter ${check.filterMode === 'include' ? 'does not match' : 'matches'} it.`,
          next: `tenantctl intune filters get ${shellQuote(check.filter ?? '')}`,
        });
      }
    } else if (!applying.length) {
      findings.push({
        severity: 'high',
        area: 'assignment',
        issue: `${app.name} is not assigned to ${deviceName} or its user`,
        detail: checks.length
          ? 'None of its assignments targets a group the device or its primary user is in.'
          : 'The app has no assignments.',
        next: `tenantctl intune apps assignments ${appRef}`,
      });
    } else if (applying.some((c) => c.intent === 'uninstall')) {
      findings.push({
        severity: 'high',
        area: 'assignment',
        issue: `${app.name} is assigned to ${deviceName} as uninstall`,
        detail: `Via ${applying
          .filter((c) => c.intent === 'uninstall')
          .map((c) => c.group ?? c.target)
          .join(', ')}.`,
        next: `tenantctl intune apps assignments ${appRef}`,
      });
    } else if (applying.every((c) => c.intent === 'available' || c.intent === 'availableWithoutEnrollment')) {
      findings.push({
        severity: 'info',
        area: 'assignment',
        issue: `${app.name} is only available, not required, for this device`,
        detail: 'Nothing installs it automatically; the user installs it from Company Portal.',
      });
    }
    const unknownFilters = checks.filter((c) => c.filterMode && c.inScope && c.filterMatches === null);
    if (unknownFilters.length) {
      findings.push({
        severity: 'info',
        area: 'assignment filter',
        issue: `Could not evaluate filter ${unknownFilters.map((c) => `"${c.filter ?? 'unknown'}"`).join(', ')} for this device`,
        next: `tenantctl intune filters get ${shellQuote(unknownFilters[0]?.filter ?? '')}`,
      });
    }
  }
  const stale = daysSince(device.lastSyncDateTime, input.now);
  // One row per user context (system, then each signed-in user); the newest says where things stand now.
  const newest = [...(states ?? [])].sort((a, b) =>
    (b.lastModifiedDateTime ?? '').localeCompare(a.lastModifiedDateTime ?? ''),
  );
  const worst = newest[0];
  const isInstalled = (s: InstallState) => /installed/i.test(s.state) && !/not installed/i.test(s.state);
  const failure = newest.find((s) => /fail/i.test(s.state));
  if (failure && worst && isInstalled(worst)) {
    findings.push({
      severity: 'low',
      area: 'install',
      issue: `Install failed earlier${failure.errorCode ? ` with ${failure.errorCode}` : ''}, installed since`,
      detail: [failure.detail, explainInstallError(failure.errorCode), `Installed ${worst.lastModifiedDateTime ?? ''}.`]
        .filter(Boolean)
        .join(' '),
    });
  } else if (failure) {
    const meaning = explainInstallError(failure.errorCode);
    findings.push({
      severity: 'high',
      area: 'install',
      issue: `Install failed on ${deviceName}${failure.errorCode ? ` with ${failure.errorCode}` : ''}`,
      detail: [
        failure.detail,
        meaning,
        failure.lastModifiedDateTime ? `Reported ${failure.lastModifiedDateTime}.` : null,
      ]
        .filter(Boolean)
        .join(' '),
      next: `tenantctl intune apps status ${appRef} --failed-only`,
    });
  } else if (worst && /pending/i.test(worst.state)) {
    findings.push({
      severity: 'medium',
      area: 'install',
      issue: `Install pending on ${deviceName}`,
      detail: `${worst.detail ?? 'Intune is waiting for the device.'} It installs at the next check-in.`,
      next: `tenantctl intune devices sync ${deviceRef}`,
    });
  } else if (worst && /not applicable/i.test(worst.state)) {
    findings.push({
      severity: 'medium',
      area: 'install',
      issue: `${app.name} is not applicable to ${deviceName}`,
      detail: `${worst.detail ?? 'A requirement rule (OS version, architecture, disk space...) is not met.'}`,
      next: `tenantctl intune apps status ${appRef}`,
    });
  } else if (worst && /not installed/i.test(worst.state)) {
    findings.push({
      severity: 'medium',
      area: 'install',
      issue: `${app.name} is not installed on ${deviceName}`,
      detail: worst.detail ?? undefined,
      next: `tenantctl intune apps status ${appRef}`,
    });
  } else if (states && !states.length && checks?.some((c) => c.applies && c.intent === 'required')) {
    findings.push({
      severity: 'medium',
      area: 'install',
      issue: `Intune has no install result for ${app.name} on ${deviceName} yet`,
      detail: 'The device has not processed the assignment: it reports at its next check-in.',
      next: `tenantctl intune devices sync ${deviceRef}`,
    });
  }
  if (stale !== null && stale > STALE_CHECKIN_DAYS) {
    findings.push({
      severity: worst && (failure || isInstalled(worst)) ? 'low' : 'medium',
      area: 'device',
      issue: `${deviceName} last checked in ${stale} days ago`,
      detail: 'Install state and new assignments only change when the device checks in.',
      next: `tenantctl troubleshoot device ${deviceRef}`,
    });
  }
  return findings;
}

/** Transitive group ids of the device's Entra object and of its primary user: what Intune targets resolve against. */
async function groupsOf(ctx: Context, device: ManagedDevice): Promise<Set<string>> {
  const ids = new Set<string>();
  const add = async (path: string) => {
    const { items } = await ctx.graph.list<{ id: string }>(path, { query: { $select: 'id' }, limit: ALL });
    for (const g of items) ids.add(g.id);
  };
  const lookups: Promise<void>[] = [];
  if (device.userId && device.userId !== NO_USER) {
    lookups.push(add(`/users/${seg(device.userId)}/transitiveMemberOf/microsoft.graph.group`));
  }
  if (device.azureADDeviceId) {
    lookups.push(
      ctx.graph
        .list<{ id: string }>('/devices', {
          query: { $filter: `deviceId eq ${odata(device.azureADDeviceId)}`, $select: 'id' },
          limit: 1,
        })
        .then(async ({ items }) => {
          if (items[0]) await add(`/devices/${seg(items[0].id)}/transitiveMemberOf/microsoft.graph.group`);
        }),
    );
  }
  await Promise.all(lookups);
  return ids;
}

interface FilterEvaluation {
  Columns?: { Name: string }[];
  Values?: unknown[][];
}

/**
 * Whether the device matches a filter rule right now, by asking Intune to evaluate the rule against devices whose
 * name matches this one. A read despite the POST. Null when Intune cannot evaluate it.
 */
async function evaluateFilter(ctx: Context, filter: AssignmentFilter, device: ManagedDevice): Promise<boolean | null> {
  if (!filter.rule || !filter.platform) return null;
  const raw = await ctx.graph
    .post<unknown>(
      '/deviceManagement/evaluateAssignmentFilter',
      {
        data: {
          platform: filter.platform,
          rule: filter.rule,
          top: 50,
          skip: 0,
          search: device.deviceName ?? device.id,
        },
      },
      { version: 'beta' },
    )
    .catch(() => null);
  if (raw === null) return null;
  let page: FilterEvaluation;
  try {
    page = (typeof raw === 'string' ? JSON.parse(raw) : raw) as FilterEvaluation;
  } catch {
    return null;
  }
  const column = (page.Columns ?? []).findIndex((c) => c.Name === 'deviceId');
  if (column < 0) return null;
  return (page.Values ?? []).some((row) => String(row[column]).toLowerCase() === device.id.toLowerCase());
}

async function filterMatches(
  ctx: Context,
  assignments: Assignment[],
  filters: AssignmentFilter[],
  device: ManagedDevice,
): Promise<Record<string, boolean | null>> {
  const ids = [...new Set(assignments.flatMap((a) => (filterOf(a) ? [filterOf(a)?.id as string] : [])))];
  const results = await Promise.all(
    ids.map((id) => {
      const filter = filters.find((f) => f.id === id);
      return filter ? evaluateFilter(ctx, filter, device) : Promise.resolve(null);
    }),
  );
  return Object.fromEntries(ids.map((id, i) => [id, results[i] ?? null]));
}

async function allFilters(ctx: Context): Promise<AssignmentFilter[]> {
  return (await listFilters(ctx)).items;
}

async function installRows(ctx: Context, appId: string, deviceId: string): Promise<ReportRow[]> {
  // The report cannot filter by device (no DeviceId filter property), so the app's rows are narrowed here.
  const rows = await fetchReportRows(
    ctx,
    'retrieveDeviceAppInstallationStatusReport',
    { filter: `(ApplicationId eq ${odata(appId)})` },
    'app install',
  );
  return rows.filter((r) => String(r.DeviceId ?? '').toLowerCase() === deviceId.toLowerCase());
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'troubleshoot',
    name: 'app-install',
    summary: 'Why an Intune app did not install on a device: assignment, groups, filters, install error, check-in',
    description:
      'Use for "Zoom never installed on Bob\'s laptop". Reads the app\'s install state on that device (same report ' +
      'as `intune apps status`) with the error code explained, every assignment of the app and whether the device ' +
      'or its primary user is in the target group (transitively), whether exclusions or assignment filters keep ' +
      'it off (filters are evaluated against the device by Intune), platform mismatches, and when the device last ' +
      'checked in. `assignments[].applies` is true for the assignments that reach the device.',
    examples: ['tenantctl troubleshoot app-install LAPTOP-7 "Zoom Workplace"'],
    args: [
      {
        name: 'device',
        type: 'string',
        required: true,
        positional: true,
        description: 'Device name, serial number, Intune or Entra device id.',
      },
      { name: 'app', type: 'string', required: true, positional: true, description: 'Intune app name or id.' },
    ],
    risk: 'read',
    permissions: permissionsOf(
      intuneCommands,
      ['intune apps status', 'intune apps assignments', 'intune filters list', 'intune devices get'],
      ['Intune Administrator', 'Global Reader'],
    ),
    async run(ctx, args) {
      const [device, item] = await Promise.all([
        resolveManagedDevice(ctx, args.device),
        resolveCatalogItem(ctx, APPS_PATH, args.app, 'app'),
      ]);
      const app: Subject = { kind: 'app', id: item.id, name: item.displayName ?? item.id, platform: odataType(item) };
      const sections = await ctx.sections({
        install: installRows(ctx, app.id, device.id),
        assignments: listAssignments(ctx, app),
        groups: groupsOf(ctx, device),
        filters: allFilters(ctx),
      });
      const assignments = isSettledError(sections.assignments) ? null : sections.assignments;
      const filters = isSettledError(sections.filters) ? [] : sections.filters;
      let checks: AssignmentCheck[] | null = null;
      if (assignments && !isSettledError(sections.groups)) {
        const [names, matches] = await Promise.all([
          assignmentGroupNames(ctx, assignments),
          filterMatches(ctx, assignments, filters, device),
        ]);
        const filterNames = Object.fromEntries(filters.map((f) => [f.id, f.displayName ?? null]));
        checks = checkAssignments(assignments, device, sections.groups, names, filterNames, matches);
      }
      const states = isSettledError(sections.install) ? null : shapeInstallRows(sections.install);
      const findings = sortFindings(appInstallFindings({ app, device, checks, states }));
      const missing = unavailable(sections);
      return {
        device: shapeManagedDevice(device),
        app: { id: app.id, name: app.name, type: app.platform ?? null },
        verdict: verdict(`${app.name} on ${device.deviceName ?? device.id}`, findings, missing),
        findings,
        unavailable: missing,
        installState: states ?? sections.install,
        assignments: checks ?? (isSettledError(sections.assignments) ? sections.assignments : sections.groups),
      };
    },
  }),
];
