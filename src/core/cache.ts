import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { configDir } from './config.ts';
import type { Context } from './types.ts';

/**
 * Disk cache for tenant data that rarely changes (SKUs, verified domains, the initial domain, name lookups), so
 * repeated runs skip requests whose answer they already know. Never store anything secret here (LAPS passwords,
 * BitLocker keys, tokens): files are plain JSON, readable by the user only.
 *
 * One directory per profile and tenant, one file per key. Unreadable, corrupt, foreign-format and expired files
 * count as misses. `--fresh` (or TENANTCTL_FRESH=1) skips reads but still writes, so it refreshes the cache.
 */

export type CacheContext = Pick<Context, 'profileName' | 'profile' | 'fresh'>;

interface Entry<T> {
  v: typeof VERSION;
  key: string;
  expiresAt: number;
  value: T;
}

const VERSION = 1;

/**
 * Keys may hold names and addresses: file names are their hash, the key itself is checked on read. Without a known
 * tenant entries could mix tenants, so nothing is cached.
 */
function entryPath(ctx: CacheContext, key: string): string | undefined {
  const tenant = ctx.profile.tenantId ?? ctx.profile.account?.tenantId;
  if (!tenant) return undefined;
  const file = createHash('sha256').update(key).digest('hex').slice(0, 32);
  return join(configDir(), 'cache', encodeURIComponent(ctx.profileName), encodeURIComponent(tenant), `${file}.json`);
}

/** A live entry for `key`, or undefined (miss, expired, unreadable, or `--fresh`). */
export function readCache<T>(ctx: CacheContext, key: string): T | undefined {
  if (ctx.fresh) return undefined;
  const path = entryPath(ctx, key);
  if (!path) return undefined;
  try {
    const entry = JSON.parse(readFileSync(path, 'utf8')) as Partial<Entry<T>>;
    if (entry.v !== VERSION || entry.key !== key || typeof entry.expiresAt !== 'number') return undefined;
    return entry.expiresAt > Date.now() ? entry.value : undefined;
  } catch {
    return undefined;
  }
}

/** Store `value` for `ttlSeconds`, atomically. Failing to write only costs the next run a request. */
export function writeCache<T>(ctx: CacheContext, key: string, ttlSeconds: number, value: T): void {
  const path = entryPath(ctx, key);
  if (!path) return;
  const entry: Entry<T> = { v: VERSION, key, expiresAt: Date.now() + ttlSeconds * 1000, value };
  // Unique per write: concurrent report sections may store the same key at once.
  const tmp = `${path}.${process.pid}.${crypto.randomUUID()}.tmp`;
  try {
    mkdirSync(join(path, '..'), { recursive: true, mode: 0o700 });
    writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 });
    renameSync(tmp, path);
  } catch {
    rmSync(tmp, { force: true });
  }
}

/** `load()` once per `ttlSeconds`; errors propagate and are never cached. */
export async function cached<T>(
  ctx: CacheContext,
  key: string,
  ttlSeconds: number,
  load: () => Promise<T>,
): Promise<T> {
  const hit = readCache<T>(ctx, key);
  if (hit !== undefined) return hit;
  const value = await load();
  writeCache(ctx, key, ttlSeconds, value);
  return value;
}
