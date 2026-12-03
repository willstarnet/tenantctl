import { kebab, parseArgs } from './args.ts';
import { approvalSummary, approverFor, type Approver, bulkApprovalSummary, effectiveConfirmMode } from './approval.ts';
import { Authenticator, decodeClaims, type Resource } from './auth.ts';
import { type CacheContext, cached } from './cache.ts';
import { DEFAULT_GRAPH_URL, type Profile, readSecrets, writesEnabled } from './config.ts';
import { CliError, toCliError } from './errors.ts';
import { createExoRunner, EXO_SYSTEM_MAILBOX, type ExoConnection, type ExoRunner } from './exo.ts';
import { type LiveRegion, terminalRegion } from './live.ts';
import { GraphClient } from './graph.ts';
import {
  appendAudit,
  type AuditEntry,
  type ConfirmBinding,
  issueConfirmToken,
  planDigest,
  previewTarget,
  redactArgs,
  verifyConfirmToken,
} from './safety.ts';
import { mapLimit, READ_CONCURRENCY, type TargetItem, type TargetsResult, WRITE_CONCURRENCY } from './targets.ts';
import type { AnyCommand, Context } from './types.ts';
import { isSettledError, settle, TIMEOUT_CODE } from './util.ts';

const DEFENDER_API = 'https://api.security.microsoft.com/api';

export interface GlobalOptions {
  profile?: string;
  full: boolean;
  debug: boolean;
  dryRun: boolean;
  confirm?: string;
  /** `--budget`: seconds a composite report waits for its sections; 0 waits for all. */
  budgetSeconds?: number;
  /** `--fresh` / TENANTCTL_FRESH=1: ignore cached tenant data and refresh it. */
  fresh?: boolean;
  /** `--targets` / `--targets-from`: run once per target, given as the command's first positional argument. */
  targets?: string[];
}

export interface RunEnvironment {
  profileName: string;
  profile: Profile;
  /** Overridable for tests. */
  fetch?: typeof fetch;
  log?: (message: string) => void;
  /** Human approval; defaults to the profile's confirm mode. Tests inject a stub. */
  approver?: Approver;
  /** Exchange admin cmdlet runner; tests inject a fake. */
  exo?: ExoRunner;
  /** Progress panel factory: default is a stderr region when stderr is a terminal; `null` turns it off (tests). */
  live?: (() => LiveRegion) | null;
  /**
   * `--stream`: receives a report's sections as they land. When set, no progress panel is drawn (the caller is
   * rendering progress itself).
   */
  onSection?: (event: SectionEvent) => void;
}

/** A composite report's progress, for `--stream`: its section names first, then each section as it lands. */
export type SectionEvent =
  | { event: 'start'; sections: string[] }
  | { event: 'section'; section: string; ms: number; data: unknown };

/**
 * Stderr checklist of a report's sections while they load, so a person at a terminal sees what is still running
 * instead of a silent wait. Cleared before the result prints.
 */
function sectionPanel(region: LiveRegion, names: string[]) {
  const started = Date.now();
  const done = new Map<string, string>();
  const paint = (code: string, text: string) => (region.color ? `\x1b[${code}m${text}\x1b[0m` : text);
  const draw = () => {
    const seconds = Math.floor((Date.now() - started) / 1000);
    region.render([
      paint('2', `Checking ${done.size}/${names.length} (${seconds} s)`),
      ...names.map((name) => done.get(name) ?? `  ${paint('2', '…')} ${name}`),
    ]);
  };
  const ticker = setInterval(draw, 1000);
  draw();
  return {
    settled(name: string, value: unknown) {
      const seconds = ((Date.now() - started) / 1000).toFixed(1);
      done.set(
        name,
        isSettledError(value)
          ? `  ${paint(value.error.code === TIMEOUT_CODE ? '33' : '31', '✗')} ${name}  ${value.error.code}`
          : `  ${paint('32', '✓')} ${name}  ${paint('2', `${seconds} s`)}`,
      );
      draw();
    },
    close() {
      clearInterval(ticker);
      region.render([]);
    },
  };
}

export type Outcome =
  | { kind: 'result'; result: unknown }
  | { kind: 'confirm'; preview: unknown; token: string; expiresAt: string };

/**
 * Exchange admin API requests name the tenant and a routing mailbox: the signed-in admin (delegated), or the
 * tenant's system mailbox at its *.onmicrosoft.com domain (app-only, which has no mailbox of its own).
 */
async function exoConnection(token: string, graph: GraphClient, ctx: CacheContext): Promise<ExoConnection> {
  const { profile } = ctx;
  const claims = decodeClaims(token);
  const tenant = claims.tid ?? profile.tenantId ?? profile.exchangeAccount?.tenantId ?? profile.account?.tenantId;
  if (!tenant) {
    throw new CliError('CONFIG', 'Unknown tenant for Exchange Online', {
      hint: 'Run `tenantctl auth login --service exchange`, or set the profile tenant with `tenantctl config init`.',
    });
  }
  if (profile.authMode === 'app') {
    const initial = await cached(ctx, 'exchange:initial-domain', 24 * 3600, async () => {
      const org = await graph.get<{ value?: { verifiedDomains?: { name: string; isInitial?: boolean }[] }[] }>(
        '/organization',
        { query: { $select: 'verifiedDomains' } },
      );
      const name = org.value?.[0]?.verifiedDomains?.find((d) => d.isInitial)?.name;
      if (!name) throw new CliError('CONFIG', "Could not find the tenant's .onmicrosoft.com domain for Exchange");
      return name;
    });
    return { token, tenant, anchorMailbox: `APP:${EXO_SYSTEM_MAILBOX}@${initial}` };
  }
  const upn = claims.upn ?? claims.preferred_username ?? profile.exchangeAccount?.username;
  if (!upn) {
    throw new CliError('AUTH_REQUIRED', 'The Exchange Online sign-in names no user', {
      hint: 'Run `tenantctl auth login --service exchange` with an Exchange admin account.',
    });
  }
  return { token, tenant, anchorMailbox: `UPN:${upn}` };
}

export function createContext(
  env: RunEnvironment,
  options: Pick<GlobalOptions, 'full' | 'debug' | 'budgetSeconds' | 'fresh'>,
): Context {
  const log = env.log ?? ((message: string) => process.stderr.write(`${message}\n`));
  const auth = new Authenticator(env.profileName, env.profile, readSecrets());
  // Concurrent first requests (report sections, `--targets`) share one token acquisition instead of racing.
  const tokens = new Map<Resource, Promise<string>>();
  const token = (resource: Resource) => {
    let pending = tokens.get(resource);
    if (!pending) {
      pending = auth.getToken(resource);
      tokens.set(resource, pending);
      pending.catch(() => tokens.delete(resource));
    }
    return pending;
  };
  const debug = options.debug ? log : undefined;
  const graph = new GraphClient({
    baseUrl: env.profile.graphUrl ?? DEFAULT_GRAPH_URL,
    getToken: () => token('graph'),
    fetch: env.fetch,
    debug,
  });
  const defender = new GraphClient({
    baseUrl: DEFENDER_API,
    getToken: () => token('defender'),
    fetch: env.fetch,
    debug,
    versioned: false,
  });
  const cacheScope = { profileName: env.profileName, profile: env.profile, fresh: options.fresh ?? false };
  const exo =
    env.exo ??
    createExoRunner(async () => exoConnection(await token('exchange'), graph, cacheScope), { fetch: env.fetch, debug });
  const approver = env.approver ?? approverFor(effectiveConfirmMode(env.profile));
  const live =
    env.live === undefined
      ? process.stderr.isTTY
        ? () => terminalRegion(process.stderr)
        : undefined
      : (env.live ?? undefined);
  return {
    graph,
    defender,
    exo,
    profileName: env.profileName,
    profile: env.profile,
    full: options.full,
    fresh: cacheScope.fresh,
    live,
    log,
    async requireApproval(summary) {
      if (!(await approver(summary))) {
        throw new CliError('DENIED', 'The change was not approved', {
          hint: 'Nothing was changed. Ask the user whether they still want it before trying again.',
        });
      }
    },
    async sections(tasks) {
      const names = Object.keys(tasks);
      const started = Date.now();
      env.onSection?.({ event: 'start', sections: names });
      const panel = !env.onSection && live ? sectionPanel(live(), names) : undefined;
      try {
        return await settle(tasks, {
          budgetMs: (options.budgetSeconds ?? 0) * 1000,
          onSettled(section, data) {
            env.onSection?.({ event: 'section', section, ms: Date.now() - started, data });
            panel?.settled(section, data);
          },
        });
      } finally {
        panel?.close();
      }
    },
  };
}

/** Commands list every permission they need together, so the hint names all of them, not alternatives. */
function permissionHint(command: AnyCommand, profile: Profile): string {
  const { delegated, application, roles } = command.permissions;
  const parts: string[] = [];
  if (profile.authMode === 'app' && application?.length) {
    parts.push(`The app registration needs application permission ${application.join(' and ')} with admin consent`);
  } else if (delegated?.length) {
    // Re-running the default login re-requests the full scope set; `--scopes` would replace it.
    const login = command.risk === 'read' ? 'tenantctl auth login' : 'tenantctl auth login --include-writes';
    parts.push(`Needs delegated scope ${delegated.join(' and ')}: run \`${login}\` (an admin may need to consent)`);
  }
  if (command.permissions.exchange) {
    parts.push(
      profile.authMode === 'app'
        ? 'For the Exchange part: Office 365 Exchange Online Exchange.ManageAsApp and an Exchange role on the app'
        : 'For the Exchange part: an Exchange admin role, signed in with `tenantctl auth login --service exchange`',
    );
  }
  if (command.permissions.defender?.length) {
    parts.push(`Defender for Endpoint (WindowsDefenderATP) permission ${command.permissions.defender.join(' and ')}`);
  }
  if (roles?.length && profile.authMode !== 'app') parts.push(`and an admin role such as ${roles.join(' or ')}`);
  return parts.length ? `${parts.join('. ')}.` : 'The signed-in identity lacks permission for this operation.';
}

/** A bare Graph 403 gains the command's permission needs; a hint the command wrote itself is more specific. */
function enrich(error: unknown, command: AnyCommand, profile: Profile): unknown {
  if (error instanceof CliError && error.code === 'FORBIDDEN' && !error.hint) {
    return new CliError('FORBIDDEN', error.message, {
      status: error.status,
      graphCode: error.graphCode,
      requestId: error.requestId,
      hint: permissionHint(command, profile),
    });
  }
  return error;
}

function requireWrites(commandId: string, env: RunEnvironment): void {
  if (writesEnabled(env.profile)) return;
  throw new CliError('WRITES_DISABLED', `"${commandId}" changes the tenant and writes are disabled`, {
    hint:
      'Writes are off by default. Ask the user before enabling them: export TENANTCTL_ALLOW_WRITES=1 for this ' +
      'session, or `tenantctl config set allowWrites true` for the profile. Use --dry-run to preview meanwhile.',
  });
}

/** What every audit entry for one run of a write records, before its outcome. */
type AuditFields = Omit<AuditEntry, 'outcome' | 'error'>;

function auditFields(
  command: AnyCommand,
  commandId: string,
  env: RunEnvironment,
  args: Record<string, unknown>,
): AuditFields {
  return {
    command: commandId,
    profile: env.profileName,
    tenant: env.profile.tenantId ?? env.profile.account?.tenantId,
    actor: env.profile.authMode === 'app' ? `app:${env.profile.clientId}` : env.profile.account?.username,
    risk: command.risk,
    args: redactArgs(command.args, args),
  };
}

/** Run a write and record how it ended; `approved` is the preview a person approved (destructive only). */
async function runAudited(
  command: AnyCommand,
  ctx: Context,
  audit: AuditFields,
  args: Record<string, unknown>,
  approved?: unknown,
): Promise<unknown> {
  try {
    const result = await command.run(ctx, args, approved);
    appendAudit({ ...audit, outcome: 'success' });
    return result;
  } catch (error) {
    appendAudit({ ...audit, outcome: 'error', error: error instanceof Error ? error.message : String(error) });
    throw error;
  }
}

/** `--targets` results: in the order given, so a target's line in the output matches its place in the list. */
function targetsOutcome(items: TargetItem[]): Outcome {
  const result: TargetsResult = { items, truncated: false };
  return { kind: 'result', result };
}

/**
 * `--targets`: the command once per target, in one process with one sign-in. The target fills the command's first
 * positional argument; every other argument is shared and checked once. A target that fails (not found, ambiguous,
 * refused) becomes an error item and never stops the others.
 *
 * Reads and previews run 8 at a time, changes 4 at a time. A destructive command previews every target first and
 * asks once for the whole set; targets whose preview failed are left out of it, and the summary says so. In
 * `token` mode one token covers the exact target list and the objects their previews resolved.
 */
async function executeTargets(
  command: AnyCommand,
  commandId: string,
  tokens: string[],
  targets: string[],
  options: GlobalOptions,
  env: RunEnvironment,
): Promise<Outcome> {
  const positional = command.args.find((spec) => spec.positional);
  if (!positional) {
    throw new CliError('USAGE', `"${commandId}" takes no target argument, so --targets does not apply`, {
      hint: `Run \`tenantctl ${commandId} --help\` for its arguments.`,
    });
  }
  const flag = `--${kebab(positional.name)}`;
  // Shared arguments are checked once, so a mistake in them is one usage error rather than one per target.
  const shared = parseArgs(
    command.args.map((spec) =>
      spec === positional
        ? { ...spec, positional: false, required: false, default: undefined, choices: undefined }
        : spec,
    ),
    tokens,
  );
  if (shared[positional.name] !== undefined) {
    throw new CliError('USAGE', `--targets replaces ${flag}; list every target in --targets instead`);
  }
  // One progress panel per target would fight over the terminal; the list result is the progress report.
  const ctx = createContext({ ...env, live: null, onSection: undefined }, options);
  const argsFor = (target: string) => parseArgs(command.args, [`${flag}=${target}`, ...tokens]);
  const attempt = async (target: string, fn: () => Promise<unknown>): Promise<TargetItem> => {
    try {
      return { target, ok: true, result: await fn() };
    } catch (error) {
      return { target, ok: false, error: toCliError(enrich(error, command, env.profile)).toJSON() };
    }
  };
  const preview = async (args: Record<string, unknown>) =>
    command.preview ? command.preview(ctx, args) : { command: commandId, args };

  if (command.risk === 'read') {
    return targetsOutcome(
      await mapLimit(targets, READ_CONCURRENCY, (target) => attempt(target, () => command.run(ctx, argsFor(target)))),
    );
  }
  if (options.dryRun) {
    return targetsOutcome(
      await mapLimit(targets, READ_CONCURRENCY, (target) =>
        attempt(target, async () => ({
          dryRun: true,
          command: commandId,
          risk: command.risk,
          preview: await preview(argsFor(target)),
        })),
      ),
    );
  }
  requireWrites(commandId, env);

  if (command.risk === 'write') {
    return targetsOutcome(
      await mapLimit(targets, WRITE_CONCURRENCY, (target) =>
        attempt(target, () => {
          const args = argsFor(target);
          return runAudited(command, ctx, auditFields(command, commandId, env, args), args);
        }),
      ),
    );
  }

  const previewed = await mapLimit(targets, READ_CONCURRENCY, (target) =>
    attempt(target, () => preview(argsFor(target))),
  );
  // Two names for one object (a UPN and its id) would run the change twice, concurrently: keep the first.
  const firstFor = new Map<string, string>();
  const shown = previewed.map((item): TargetItem => {
    const id = item.ok ? previewTarget(item.result) : undefined;
    if (!id) return item;
    const first = firstFor.get(id);
    if (first === undefined) {
      firstFor.set(id, item.target);
      return item;
    }
    return {
      target: item.target,
      ok: false,
      error: { code: 'DUPLICATE', message: `Same object as ${first}; it is changed once, as ${first}` },
    };
  });
  const approved = shown.filter((item) => item.ok);
  const leftOut = shown.filter((item) => !item.ok);
  if (!approved.length) return targetsOutcome(shown);
  const audits = new Map(approved.map(({ target }) => [target, auditFields(command, commandId, env, argsFor(target))]));
  const tenant = env.profile.tenantId ?? env.profile.account?.tenantId;

  if (effectiveConfirmMode(env.profile) === 'token') {
    const binding: ConfirmBinding = {
      command: commandId,
      profile: env.profileName,
      tenant,
      args: shared,
      targets: shown.map(({ target, ok, result }) => ({
        target,
        ok,
        id: ok ? previewTarget(result) : undefined,
        plan: ok ? planDigest(result) : undefined,
      })),
    };
    if (!options.confirm) {
      const { token, expiresAt } = issueConfirmToken(binding);
      for (const audit of audits.values()) appendAudit({ ...audit, outcome: 'confirmation_issued' });
      return {
        kind: 'confirm',
        preview: {
          targets: approved.map(({ target, result }) => ({ target, preview: result })),
          ...(leftOut.length ? { leftOut: leftOut.map(({ target, error }) => ({ target, error })) } : {}),
        },
        token,
        expiresAt,
      };
    }
    verifyConfirmToken(options.confirm, binding);
  }

  const summary = bulkApprovalSummary(
    commandId,
    `${env.profileName}${tenant ? ` (${tenant})` : ''}`,
    redactArgs(command.args, shared),
    approved.map(({ target, result }) => ({ target, preview: result })),
    leftOut.map(({ target, error }) => ({ target, error: { message: String(error?.message) } })),
  );
  try {
    await ctx.requireApproval(summary);
  } catch (error) {
    if (error instanceof CliError && error.code === 'DENIED') {
      for (const audit of audits.values()) appendAudit({ ...audit, outcome: 'denied' });
    }
    throw error;
  }

  const done = new Map(
    (
      await mapLimit(approved, WRITE_CONCURRENCY, ({ target, result }) =>
        attempt(target, () => runAudited(command, ctx, audits.get(target) as AuditFields, argsFor(target), result)),
      )
    ).map((item) => [item.target, item]),
  );
  return targetsOutcome(shown.map((item) => done.get(item.target) ?? item));
}

/**
 * Parse, gate and run one command.
 *
 * Reads run directly. Writes need writes enabled for the profile. Destructive commands also need a person: in
 * `dialog` and `tty` confirm modes the person approves the current preview on a channel the agent cannot answer,
 * in one run. In `token` mode (no person available) they run in two steps: without `--confirm` they return a
 * preview and a token bound to the exact arguments; with a valid token they execute. `--dry-run` previews any
 * write without needing writes enabled.
 */
export async function execute(
  command: AnyCommand,
  commandId: string,
  tokens: string[],
  options: GlobalOptions,
  env: RunEnvironment,
): Promise<Outcome> {
  if (options.targets) return executeTargets(command, commandId, tokens, options.targets, options, env);
  const args = parseArgs(command.args, tokens);
  const ctx = createContext(env, options);
  const preview = async () => (command.preview ? command.preview(ctx, args) : { command: commandId, args });

  try {
    if (command.risk === 'read') return { kind: 'result', result: await command.run(ctx, args) };

    if (options.dryRun) {
      return {
        kind: 'result',
        result: { dryRun: true, command: commandId, risk: command.risk, preview: await preview() },
      };
    }
    requireWrites(commandId, env);
    const audit = auditFields(command, commandId, env, args);

    let approved: unknown;
    if (command.risk === 'destructive') {
      const shown = await preview();
      const target = previewTarget(shown);
      const plan = planDigest(shown);
      if (effectiveConfirmMode(env.profile) === 'token') {
        const binding: ConfirmBinding = {
          command: commandId,
          profile: env.profileName,
          tenant: audit.tenant,
          args,
          ...(target ? { target } : {}),
          ...(plan ? { plan } : {}),
        };
        if (!options.confirm) {
          const { token, expiresAt } = issueConfirmToken(binding);
          appendAudit({ ...audit, outcome: 'confirmation_issued' });
          return { kind: 'confirm', preview: shown, token, expiresAt };
        }
        verifyConfirmToken(options.confirm, binding);
      }
      const label = `${env.profileName}${audit.tenant ? ` (${audit.tenant})` : ''}`;
      const summary = approvalSummary(commandId, label, shown);
      try {
        await ctx.requireApproval(summary);
      } catch (error) {
        if (error instanceof CliError && error.code === 'DENIED') appendAudit({ ...audit, outcome: 'denied' });
        throw error;
      }
      approved = shown;
    }

    return { kind: 'result', result: await runAudited(command, ctx, audit, args, approved) };
  } catch (error) {
    throw enrich(error, command, env.profile);
  }
}
