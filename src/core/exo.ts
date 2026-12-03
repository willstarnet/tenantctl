import { CliError, type ErrorCode } from './errors.ts';

/**
 * Exchange Online admin features Graph lacks (mailbox permissions, shared mailboxes, mailbox forwarding,
 * distribution lists, quarantine, holds) run as cmdlets over the Exchange admin API: the HTTPS endpoint the
 * ExchangeOnlineManagement 3.x module itself calls (`POST /adminapi/beta/{tenant}/InvokeCommand` with
 * `{ CmdletInput: { CmdletName, Parameters } }`), with the Exchange token this CLI already holds. One request per
 * cmdlet (plus pages), no PowerShell. Cmdlet names come from code; parameter values travel as JSON data.
 */
export interface ExoStep {
  /** Verb-Noun cmdlet name; always a constant in the calling command. */
  cmdlet: string;
  params?: Record<string, unknown>;
  /** Properties to return (strongly recommended: Exchange objects carry hundreds). */
  select?: string[];
  /** Keep running later steps if this one fails (each failure is reported on its own result). */
  continueOnError?: boolean;
}

export interface ExoStepResult {
  ok: boolean;
  data: Record<string, unknown>[];
  error?: string;
}

export interface ExoRunner {
  run(steps: ExoStep[]): Promise<ExoStepResult[]>;
}

export interface ExoConnection {
  token: string;
  /** Tenant id (or a tenant domain) in the request path. */
  tenant: string;
  /** `X-AnchorMailbox` routing hint: `UPN:<admin>` delegated, `APP:` + {@link EXO_SYSTEM_MAILBOX} app-only. */
  anchorMailbox: string;
}

export interface ExoRunnerOptions {
  fetch?: typeof fetch;
  debug?: (message: string) => void;
  maxRetries?: number;
  sleep?: (ms: number) => Promise<void>;
}

/** Arbitration mailbox every tenant has; app-only requests (no admin mailbox) are routed by it, `@<initial domain>`. */
export const EXO_SYSTEM_MAILBOX = 'SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}';

const ADMIN_API = 'https://outlook.office365.com/adminapi/beta';
const CMDLET = /^[A-Z][A-Za-z]+-[A-Z][A-Za-z]+$/;
/** Reads have no side effects, so a run of them goes out at once; writes keep their order. */
const READ = /^Get-/;
/** The module's page size and its result cap when a cmdlet gets no ResultSize. */
const PAGE_SIZE = 1000;
const TIMEOUT_MS = 240_000;
const MAX_RETRY_WAIT_MS = 30_000;
const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);
/** Transient server-side failures the module retries (its `$RetryableExceptions`). */
const RETRYABLE_EXCEPTION =
  /DCOverloadedException|SuitabilityDirectoryException|ServerInMMException|ADServerSettingsChangedException|StorageTransientException/;

interface InvokeResponse {
  value?: Record<string, unknown>[];
  '@odata.nextLink'?: string;
  /** Non-terminating cmdlet errors on an otherwise successful response. */
  '@adminapi.errors'?: string[];
  error?: {
    message?: string;
    details?: { message?: string }[];
    innererror?: { internalexception?: { message?: string } };
  };
}

/** Map an Exchange error message to the CLI's error codes so agents branch the same way as for Graph. */
export function exoErrorCode(message: string): ErrorCode {
  if (/couldn't be found|couldn't find|isn't found|not found|doesn't exist/i.test(message)) return 'NOT_FOUND';
  if (/access denied|isn't within your current|not authorized|permission|role assignment/i.test(message))
    return 'FORBIDDEN';
  if (/throttl|too many requests|micro delay/i.test(message)) return 'THROTTLED';
  return 'GRAPH_ERROR';
}

/**
 * Exchange reports cmdlet failures as `<id>|<exception type>|<message>` in `error.details[0].message`, others in
 * the inner exception: keep just the message a person would see in PowerShell.
 */
function cmdletMessage(raw: string): string {
  return raw.replace(/^[A-Za-z0-9]*\|[\w.`]+\|/, '').trim();
}

function errorMessage(body: InvokeResponse | undefined): string | undefined {
  const error = body?.error;
  const raw = error?.details?.[0]?.message || error?.innererror?.internalexception?.message || error?.message;
  return raw ? cmdletMessage(raw) : undefined;
}

/**
 * Plain values, as the cmdlets' PowerShell output read: `@odata.type` / `@data.type` annotations dropped, dates in
 * UTC ISO form, and every selected property present (null when Exchange left it out).
 */
function plainRow(row: Record<string, unknown>, select: string[] | undefined): Record<string, unknown> {
  const keys = select?.length ? select : Object.keys(row).filter((key) => !key.includes('@'));
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    let value = row[key] ?? null;
    if (typeof value === 'string' && row[`${key}@data.type`] === 'System.DateTime' && /[+-]\d\d:\d\d$/.test(value)) {
      value = value.endsWith('+00:00') ? `${value.slice(0, -6)}Z` : new Date(value).toISOString();
    }
    out[key] = value;
  }
  return out;
}

/** `ResultSize` as the module reads it: a count, `Unlimited`, or (absent) one page. */
function resultSize(params: Record<string, unknown> | undefined): number {
  const size = params?.ResultSize;
  if (size === 'Unlimited') return Number.POSITIVE_INFINITY;
  const count = Number(size);
  return size !== undefined && Number.isInteger(count) && count > 0 ? count : PAGE_SIZE;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof Date);
}

/** A hashtable parameter (`@{ Add = 'x' }`) as Exchange parses it: tagged `#Exchange.GenericHashTable`, nested too. */
function hashtable(value: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { '@odata.type': '#Exchange.GenericHashTable' };
  for (const [key, inner] of Object.entries(value)) out[key] = isPlainObject(inner) ? hashtable(inner) : inner;
  return out;
}

/** Parameters typed the way the module sends them: hashtables tagged, dates as UTC ISO strings. */
function cmdletParameters(params: Record<string, unknown> | undefined): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value instanceof Date) out[key] = value.toISOString();
    else if (isPlainObject(value)) out[key] = hashtable(value);
    else if (Array.isArray(value) && value.length && value.every(isPlainObject)) {
      out[`${key}@odata.type`] = '#Collection(Exchange.GenericHashTable)';
      out[key] = value;
    } else out[key] = value;
  }
  return out;
}

export function createExoRunner(connect: () => Promise<ExoConnection>, options: ExoRunnerOptions = {}): ExoRunner {
  const fetchImpl = options.fetch ?? fetch;
  const maxRetries = options.maxRetries ?? 4;
  const sleep = options.sleep ?? ((ms: number) => Bun.sleep(ms));
  // One id for every request of this run: Exchange keeps them on the same server (no replication lag between steps).
  const connectionId = crypto.randomUUID();

  async function post(url: string, body: string, pageSize: number, connection: ExoConnection, cmdlet: string) {
    const headers = {
      Authorization: `Bearer ${connection.token}`,
      Accept: 'application/json',
      'Content-Type': 'application/json; charset=utf-8',
      // Exchange sends an undecodable body with some refusals when gzip is accepted; payloads are small (`$select`).
      'Accept-Encoding': 'identity',
      'X-ResponseFormat': 'json',
      'X-AnchorMailbox': connection.anchorMailbox,
      'X-CmdletName': cmdlet,
      Prefer: `odata.maxpagesize=${pageSize}`,
      'connection-id': connectionId,
      'client-request-id': crypto.randomUUID(),
    };
    for (let attempt = 0; ; attempt++) {
      const started = Date.now();
      let response: Response;
      try {
        response = await fetchImpl(url, { method: 'POST', headers, body, signal: AbortSignal.timeout(TIMEOUT_MS) });
      } catch (error) {
        if ((error as Error).name === 'TimeoutError') {
          throw new CliError('GRAPH_ERROR', `Exchange Online did not answer ${cmdlet} within ${TIMEOUT_MS / 1000} s`);
        }
        if (attempt >= maxRetries) {
          throw new CliError('GRAPH_ERROR', `Network error calling Exchange Online: ${(error as Error).message}`);
        }
        await sleep(1000 * 2 ** attempt);
        continue;
      }
      const text = await response.text();
      options.debug?.(`POST ${url.split('?')[0]} ${cmdlet} -> ${response.status} (${Date.now() - started} ms)`);
      let parsed: InvokeResponse | undefined;
      try {
        parsed = text ? (JSON.parse(text) as InvokeResponse) : undefined;
      } catch {
        // Gateway pages and empty refusals are not JSON; the status speaks for them.
      }
      const retryable =
        RETRYABLE_STATUS.has(response.status) || (!response.ok && RETRYABLE_EXCEPTION.test(text.slice(0, 4000)));
      if (retryable && attempt < maxRetries) {
        const retryAfter = Number(response.headers.get('retry-after'));
        const wait = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 1000 * 2 ** attempt;
        await sleep(Math.min(wait, MAX_RETRY_WAIT_MS));
        continue;
      }
      return { status: response.status, ok: response.ok, body: parsed };
    }
  }

  async function runStep(step: ExoStep, connection: ExoConnection): Promise<ExoStepResult> {
    const parameters = cmdletParameters(step.params);
    const body = JSON.stringify({ CmdletInput: { CmdletName: step.cmdlet, Parameters: parameters } });
    const select = step.select?.length ? `?$select=${encodeURIComponent(step.select.join(','))}` : '';
    let url = `${ADMIN_API}/${encodeURIComponent(connection.tenant)}/InvokeCommand${select}`;
    let remaining = resultSize(step.params);
    const data: Record<string, unknown>[] = [];
    for (;;) {
      const pageSize = Math.min(remaining, PAGE_SIZE);
      const response = await post(url, body, pageSize, connection, step.cmdlet);
      if (response.status === 401) {
        throw new CliError('AUTH_FAILED', `Exchange Online rejected the token (${step.cmdlet})`, {
          hint:
            'Delegated: run `tenantctl auth login --service exchange` with an Exchange admin account. App-only: the ' +
            'app needs the Exchange.ManageAsApp application permission (Office 365 Exchange Online) and an Exchange ' +
            'role assignment.',
        });
      }
      if (!response.ok) {
        const message =
          errorMessage(response.body) ??
          (response.status === 403
            ? `Access denied: ${step.cmdlet} is not available to this identity (no Exchange role grants it)`
            : `Exchange Online returned HTTP ${response.status}`);
        return { ok: false, data: [], error: message };
      }
      const page = response.body ?? {};
      const failure = page['@adminapi.errors']?.[0];
      if (failure) return { ok: false, data: [], error: cmdletMessage(failure) };
      const rows = page.value ?? [];
      for (const row of rows) data.push(plainRow(row, step.select));
      const next = page['@odata.nextLink'];
      // The module's rule: follow the next page while more were asked for than this page could hold.
      if (!next || (Number.isFinite(remaining) && (rows.length < pageSize || remaining <= pageSize))) break;
      remaining -= pageSize;
      url = next;
    }
    return { ok: true, data };
  }

  return {
    async run(steps) {
      for (const step of steps) {
        if (!CMDLET.test(step.cmdlet)) throw new CliError('INTERNAL', `Invalid cmdlet name "${step.cmdlet}"`);
      }
      const connection = await connect();
      const results: ExoStepResult[] = [];
      for (let start = 0; start < steps.length;) {
        let end = start + 1;
        if (READ.test(steps[start]?.cmdlet ?? '')) {
          while (end < steps.length && READ.test(steps[end]?.cmdlet ?? '')) end++;
        }
        const batch = steps.slice(start, end);
        const settled = await Promise.all(batch.map((step) => runStep(step, connection)));
        for (const [index, result] of settled.entries()) {
          results.push(result);
          if (!result.ok && !batch[index]?.continueOnError) return results;
        }
        start = end;
      }
      return results;
    },
  };
}

/** Run steps and fail on the first failed step, as most commands want. */
export async function exoRun(runner: ExoRunner, steps: ExoStep[]): Promise<Record<string, unknown>[][]> {
  const results = await runner.run(steps);
  return steps.map((step, index) => {
    const result = results[index];
    if (!result) throw new CliError('GRAPH_ERROR', `${step.cmdlet} did not run (an earlier step failed)`);
    if (!result.ok) throw new CliError(exoErrorCode(result.error ?? ''), `${step.cmdlet}: ${result.error ?? 'failed'}`);
    return result.data;
  });
}
