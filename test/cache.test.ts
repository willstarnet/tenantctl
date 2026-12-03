import { describe, expect, setSystemTime, test } from 'bun:test';
import { readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { cached, type CacheContext } from '../src/core/cache.ts';
import { resolveGroup, resolveUser } from '../src/core/resolve.ts';
import { loadSkus } from '../src/domains/entra/users.ts';
import { mockContext, page } from './helpers/graphMock.ts';

/** A tenant no other test uses, so entries written here never answer another test. */
function scope(fresh = false): CacheContext {
  return { profileName: 'cache-test', profile: { authMode: 'delegated', tenantId: crypto.randomUUID() }, fresh };
}

function counter<T>(value: T) {
  let calls = 0;
  return {
    load: async () => {
      calls++;
      return value;
    },
    get calls() {
      return calls;
    },
  };
}

describe('cached', () => {
  test('loads once, then answers from disk until the TTL passes', async () => {
    const ctx = scope();
    const source = counter(['contoso.com']);
    expect(await cached(ctx, 'domains', 60, source.load)).toEqual(['contoso.com']);
    expect(await cached(ctx, 'domains', 60, source.load)).toEqual(['contoso.com']);
    expect(source.calls).toBe(1);
    try {
      setSystemTime(new Date(Date.now() + 61_000));
      expect(await cached(ctx, 'domains', 60, source.load)).toEqual(['contoso.com']);
      expect(source.calls).toBe(2);
    } finally {
      setSystemTime();
    }
  });

  test('--fresh skips the stored entry but refreshes it for the next run', async () => {
    const ctx = scope();
    await cached(ctx, 'skus', 60, async () => 'old');
    expect(await cached({ ...ctx, fresh: true }, 'skus', 60, async () => 'new')).toBe('new');
    expect(await cached(ctx, 'skus', 60, async () => 'unused')).toBe('new');
  });

  test('entries are per profile and tenant', async () => {
    const ctx = scope();
    await cached(ctx, 'skus', 60, async () => 'tenant A');
    const otherTenant = { ...ctx, profile: { ...ctx.profile, tenantId: crypto.randomUUID() } };
    expect(await cached(otherTenant, 'skus', 60, async () => 'tenant B')).toBe('tenant B');
    expect(await cached({ ...ctx, profileName: 'other' }, 'skus', 60, async () => 'profile B')).toBe('profile B');
  });

  test('a corrupt or foreign file is a miss and gets replaced', async () => {
    const ctx = scope();
    await cached(ctx, 'skus', 60, async () => 'first');
    const dir = join(process.env.TENANTCTL_CONFIG_DIR as string, 'cache', 'cache-test', ctx.profile.tenantId as string);
    const [file] = readdirSync(dir);
    writeFileSync(join(dir, file as string), '{"v":1,"key":"skus","expiresAt":');
    expect(await cached(ctx, 'skus', 60, async () => 'second')).toBe('second');
    writeFileSync(join(dir, file as string), JSON.stringify({ v: 0, key: 'skus', expiresAt: Date.now() + 1e6 }));
    expect(await cached(ctx, 'skus', 60, async () => 'third')).toBe('third');
  });

  test('errors are not cached', async () => {
    const ctx = scope();
    await expect(cached(ctx, 'skus', 60, async () => Promise.reject(new Error('down')))).rejects.toThrow('down');
    expect(await cached(ctx, 'skus', 60, async () => 'recovered')).toBe('recovered');
  });

  test('without a known tenant nothing is cached', async () => {
    const ctx: CacheContext = { profileName: 'cache-test', profile: { authMode: 'delegated' }, fresh: false };
    const source = counter(1);
    await cached(ctx, 'skus', 60, source.load);
    await cached(ctx, 'skus', 60, source.load);
    expect(source.calls).toBe(2);
  });
});

describe('cached tenant lookups', () => {
  const tenant = () => ({ profile: { tenantId: crypto.randomUUID() }, fresh: false });

  test('a second SKU lookup in the TTL makes no request', async () => {
    const options = tenant();
    const routes = [{ path: '/subscribedSkus', reply: page([{ skuId: 's1', skuPartNumber: 'SPE_E3' }]) }];
    const first = mockContext(routes, options);
    await loadSkus(first.ctx);
    const second = mockContext(routes, options);
    expect((await loadSkus(second.ctx))[0]?.skuPartNumber).toBe('SPE_E3');
    expect(second.calls).toHaveLength(0);
  });

  test('a user name resolves from cache; other fields are read fresh by id', async () => {
    const options = tenant();
    const jane = { id: 'u1', displayName: 'Jane Doe', userPrincipalName: 'jane@contoso.com', mail: 'jane@contoso.com' };
    const routes = [
      { path: '/users', reply: page([jane]) },
      { path: '/users/u1', reply: { body: { ...jane, accountEnabled: false } } },
    ];
    await resolveUser(mockContext(routes, options).ctx, 'Jane Doe');

    const again = mockContext(routes, options);
    expect(await resolveUser(again.ctx, 'jane doe')).toEqual(jane);
    expect(again.calls).toHaveLength(0);

    const detail = mockContext(routes, options);
    const user = await resolveUser(detail.ctx, 'Jane Doe', 'id,displayName,userPrincipalName,accountEnabled');
    expect(user).toMatchObject({ id: 'u1', accountEnabled: false });
    expect(detail.calls.map((c) => c.path)).toEqual(['/users/u1']);
  });

  test('an ambiguous name is not cached', async () => {
    const options = tenant();
    const groups = [
      { id: 'g1', displayName: 'Sales EU', mail: null },
      { id: 'g2', displayName: 'Sales US', mail: null },
    ];
    const routes = [{ path: '/groups', reply: page(groups) }];
    await expect(resolveGroup(mockContext(routes, options).ctx, 'Sales')).rejects.toMatchObject({ code: 'AMBIGUOUS' });
    const again = mockContext(routes, options);
    await expect(resolveGroup(again.ctx, 'Sales')).rejects.toMatchObject({ code: 'AMBIGUOUS' });
    expect(again.calls.length).toBeGreaterThan(0);
  });
});
