import { readFile } from 'node:fs/promises';
import { CliError } from './errors.ts';

/** Concurrent targets for reads and previews (Graph allows plenty; more mostly earns 429s). */
export const READ_CONCURRENCY = 8;
/** Concurrent targets for changes: slower, so a throttled tenant backs off before many requests are in flight. */
export const WRITE_CONCURRENCY = 4;

/** One target's outcome in a `--targets` run. */
export interface TargetItem {
  target: string;
  ok: boolean;
  result?: unknown;
  error?: Record<string, unknown>;
}

export interface TargetsResult {
  items: TargetItem[];
  truncated: false;
}

/** Trimmed, non-blank entries; repeats (in any letter case: names and ids are case-insensitive) kept once, in order. */
function uniqueTargets(values: Iterable<string>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of values) {
    const value = raw.trim();
    const key = value.toLowerCase();
    if (!value || seen.has(key)) continue;
    seen.add(key);
    out.push(value);
  }
  return out;
}

export interface TargetSources {
  /** `--targets a,b,c` */
  list?: string;
  /** `--targets-from <file|->`: one target per line; `-` reads stdin. */
  from?: string;
}

/** Collect `--targets` and `--targets-from` into one list; the readers are injectable for tests. */
export async function loadTargets(
  sources: TargetSources,
  io: { readFile?: (path: string) => Promise<string>; readStdin?: () => Promise<string> } = {},
): Promise<string[]> {
  const read = io.readFile ?? ((path: string) => readFile(path, 'utf8'));
  const stdin = io.readStdin ?? (() => Bun.stdin.text());
  const values = sources.list === undefined ? [] : sources.list.split(',');
  if (sources.from !== undefined) {
    let text: string;
    try {
      text = await (sources.from === '-' ? stdin() : read(sources.from));
    } catch (error) {
      throw new CliError('USAGE', `Cannot read --targets-from ${sources.from}`, {
        hint: error instanceof Error ? error.message : String(error),
      });
    }
    values.push(...text.split(/\r?\n/));
  }
  const targets = uniqueTargets(values);
  if (!targets.length) {
    throw new CliError('USAGE', 'No targets given', {
      hint: 'Pass --targets a,b,c or --targets-from <file> with one target per line (- reads stdin).',
    });
  }
  return targets;
}

/** `fn` over `items` with at most `limit` running at once; results keep the input order. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}
