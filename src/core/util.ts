import { CliError } from './errors.ts';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isGuid(value: string): boolean {
  return GUID.test(value);
}

/** ISO timestamp `days` days before now, for `ge` filters on date-time properties. */
export function daysAgo(days: number, now = Date.now()): string {
  return new Date(now - days * 86_400_000).toISOString();
}

/** Whole days since an ISO timestamp, or null when absent/unparseable. */
export function daysSince(iso: string | null | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  const time = Date.parse(iso);
  if (Number.isNaN(time) || time <= 0) return null;
  return Math.floor((now - time) / 86_400_000);
}

export type SettledError = { error: { code: string; message: string } };
export type Settled<T> = { [K in keyof T]: Awaited<T[K]> | SettledError };

/** True for a section `settle()` turned into `{ error }` (and nothing else). */
export function isSettledError(value: unknown): value is SettledError {
  return typeof value === 'object' && value !== null && 'error' in value && Object.keys(value).length === 1;
}

export interface SettleOptions {
  /**
   * Stop waiting after this many milliseconds: sections still running become `{ error: { code: 'TIMEOUT' } }`
   * and the rest of the report goes out without them. Undefined or 0 waits for every section.
   */
  budgetMs?: number;
  /** Called once per section as soon as it settles (or times out), in completion order. */
  onSettled?: (key: string, value: unknown) => void;
}

export const TIMEOUT_CODE = 'TIMEOUT';

function settledError(reason: unknown): SettledError {
  return {
    error: {
      code: reason instanceof CliError ? reason.code : 'INTERNAL',
      message: reason instanceof Error ? reason.message : String(reason),
    },
  };
}

/**
 * Run independent lookups concurrently; a failing section becomes `{ error }` instead of failing the whole
 * composite. Troubleshooting views stay useful when the caller lacks one permission.
 */
export async function settle<T extends Record<string, Promise<unknown>>>(
  tasks: T,
  options: SettleOptions = {},
): Promise<Settled<T>> {
  const out: Record<string, unknown> = {};
  const keys = Object.keys(tasks);
  const finish = (key: string, value: unknown) => {
    if (key in out) return;
    out[key] = value;
    options.onSettled?.(key, value);
  };
  const all = Promise.all(
    keys.map((key) =>
      (tasks[key] as Promise<unknown>).then(
        (value) => finish(key, value),
        (reason) => finish(key, settledError(reason)),
      ),
    ),
  );
  if (options.budgetMs) {
    const seconds = Math.round(options.budgetMs / 100) / 10;
    const cutoff = Promise.withResolvers<void>();
    const timer = setTimeout(cutoff.resolve, options.budgetMs);
    await Promise.race([all, cutoff.promise]);
    clearTimeout(timer);
    for (const key of keys) {
      finish(key, {
        error: {
          code: TIMEOUT_CODE,
          message: `Still loading after ${seconds} s; re-run with --budget 0 to wait for it`,
        },
      });
    }
  } else {
    await all;
  }
  // Keep the caller's key order, not completion order.
  return Object.fromEntries(keys.map((key) => [key, out[key]])) as Settled<T>;
}

/** Turn a rejected promise into `{ error }` so one failing item does not sink a composite (one-promise `settle`). */
export async function attempt<T>(promise: Promise<T>): Promise<T | SettledError> {
  try {
    return await promise;
  } catch (error) {
    return settledError(error);
  }
}

/** Build a compact object, dropping undefined values (keeps null: null means "Graph says empty"). */
export function compact<T extends Record<string, unknown>>(value: T): Partial<T> {
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) if (entry !== undefined) out[key] = entry;
  return out as Partial<T>;
}

export function bytesToGb(bytes: number | null | undefined): number | null {
  if (typeof bytes !== 'number') return null;
  return Math.round((bytes / 1024 ** 3) * 100) / 100;
}

/**
 * Quote one value for a shell command line an agent may run verbatim (`next`, hints, confirm re-runs). Tenant data
 * such as device names, group names and mail addresses is user-controlled, so it must never reach the shell with
 * `$(...)`, backticks or `;` live. Plain tokens stay unquoted for readability.
 */
export function shellQuote(value: string): string {
  return /^[\w@%+=:,./-]+$/.test(value) ? value : `'${value.replace(/'/g, `'\\''`)}'`;
}
