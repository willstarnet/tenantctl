import { describe, expect, test } from 'bun:test';
import { existsSync, readFileSync } from 'node:fs';
import { parseArgs } from '../src/core/args.ts';
import { CliError } from '../src/core/errors.ts';
import { parseCsv } from '../src/core/graph.ts';
import { envelope, renderSuccess } from '../src/core/output.ts';
import { resolveUser } from '../src/core/resolve.ts';
import { auditLogPath, issueConfirmToken, requireApprovedTarget, verifyConfirmToken } from '../src/core/safety.ts';
import { defineCommand } from '../src/core/types.ts';
import { graphError, mockContext, page, runCommand } from './helpers/graphMock.ts';
import { createContext, type SectionEvent } from '../src/core/execute.ts';

describe('parseArgs', () => {
  const specs = [
    { name: 'user', type: 'string', positional: true, required: true, description: '' },
    { name: 'days', type: 'number', default: 7, description: '' },
    { name: 'failuresOnly', type: 'boolean', description: '' },
    { name: 'groups', type: 'string[]', description: '' },
    { name: 'state', type: 'string', choices: ['on', 'off'], description: '' },
  ] as const;

  test('positional, kebab flags, defaults, arrays', () => {
    expect(parseArgs(specs, ['jane@contoso.com', '--failures-only', '--groups', 'a,b', '--groups=c'])).toEqual({
      user: 'jane@contoso.com',
      days: 7,
      failuresOnly: true,
      groups: ['a', 'b', 'c'],
    });
  });

  test('flag form of a positional and --no- negation', () => {
    expect(parseArgs(specs, ['--user', 'x', '--no-failures-only', '--days=30'])).toMatchObject({
      user: 'x',
      days: 30,
      failuresOnly: false,
    });
  });

  test('rejects bad numbers, choices, unknown flags, missing required, extra positionals', () => {
    expect(() => parseArgs(specs, ['x', '--days', 'ten'])).toThrow('expects a number');
    expect(() => parseArgs(specs, ['x', '--state', 'maybe'])).toThrow('must be one of');
    expect(() => parseArgs(specs, ['x', '--nope'])).toThrow('Unknown option --nope');
    expect(() => parseArgs(specs, [])).toThrow('Missing required');
    expect(() => parseArgs(specs, ['x', 'y'])).toThrow('Unexpected argument');
  });

  test('choices match in any letter case and come back in the declared spelling', () => {
    expect(parseArgs(specs, ['x', '--state', 'ON'])).toMatchObject({ state: 'on' });
  });
});

describe('GraphClient', () => {
  test('list pages through nextLink and stops at the limit', async () => {
    const { ctx, calls } = mockContext([
      {
        path: '/users',
        reply: (req) =>
          req.query.$skiptoken
            ? page([{ id: '3' }, { id: '4' }])
            : page([{ id: '1' }, { id: '2' }], 'https://graph.test/v1.0/users?$skiptoken=x'),
      },
    ]);
    const result = await ctx.graph.list('/users', { limit: 3 });
    expect(result.items.map((u) => u.id)).toEqual(['1', '2', '3']);
    expect(result.truncated).toBe(true);
    expect(calls[0]?.query.$top).toBe('3');
    const all = await ctx.graph.list('/users', { limit: Number.POSITIVE_INFINITY });
    expect(all).toEqual({ items: [{ id: '1' }, { id: '2' }, { id: '3' }, { id: '4' }], truncated: false });
  });

  test('maps Graph errors to CLI error codes', async () => {
    const { ctx } = mockContext([
      { path: '/users/x', reply: graphError(403, 'Authorization_RequestDenied', 'Insufficient privileges') },
    ]);
    const error = await ctx.graph.get('/users/x').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CliError);
    expect((error as CliError).code).toBe('FORBIDDEN');
    expect((error as CliError).requestId).toBe('test-request-id');
    expect(await ctx.graph.tryGet('/users/missing')).toBeNull();
  });

  test('list reports @odata.count as total, and the envelope says how many of the total are shown', async () => {
    const { ctx } = mockContext([
      {
        path: '/groups/g/members',
        reply: {
          body: {
            '@odata.count': 62,
            value: [{ id: '1' }, { id: '2' }],
            '@odata.nextLink': 'https://graph.test/v1.0/groups/g/members?$skiptoken=x',
          },
        },
      },
    ]);
    const result = await ctx.graph.list('/groups/g/members', { query: { $count: true }, limit: 2 });
    expect(result).toEqual({ items: [{ id: '1' }, { id: '2' }], truncated: true, total: 62 });
    expect(envelope('entra groups members', result).meta).toEqual({
      count: 2,
      total: 62,
      truncated: true,
      hint: '2 of 62 shown: raise --top or pass --all.',
    });
  });

  test('a list summary survives --top: it lands in meta and prints above the table', () => {
    const result = { items: [{ user: 'a' }], truncated: true, total: 3, summary: { staleUsers: 3 } };
    expect(envelope('report stale', result).meta?.summary).toEqual({ staleUsers: 3 });
    const text = renderSuccess('report stale', result, { format: 'table' });
    expect(text.indexOf('staleUsers')).toBeLessThan(text.indexOf('user'));
    expect(renderSuccess('report stale', result, { format: 'csv' })).not.toContain('staleUsers');
  });

  test('concurrent identical GETs share one request, each caller gets its own copy; later GETs go out again', async () => {
    const { ctx, calls } = mockContext([{ path: '/domains', reply: { ...page([{ id: 'contoso.com' }]), delayMs: 5 } }]);
    const [a, b] = await Promise.all([ctx.graph.get<{ value: unknown[] }>('/domains'), ctx.graph.get('/domains')]);
    expect(calls).toHaveLength(1);
    a.value.push('mutated');
    expect(b).toEqual({ value: [{ id: 'contoso.com' }] });
    await ctx.graph.get('/domains');
    expect(calls).toHaveLength(2);
  });

  test('report sections stream as they land; one past the budget comes back as TIMEOUT', async () => {
    const events: SectionEvent[] = [];
    const ctx = createContext(
      {
        profileName: 'test',
        profile: { authMode: 'delegated' },
        log: () => {},
        live: null,
        onSection: (event) => events.push(event),
      },
      { full: false, debug: false, budgetSeconds: 0.05 },
    );
    const never = Promise.withResolvers<string>().promise;
    const result = await ctx.sections({ slow: never, fast: Promise.resolve('ok') });
    expect(result.fast).toBe('ok');
    expect(result.slow).toMatchObject({ error: { code: 'TIMEOUT' } });
    expect(events.map((e) => (e.event === 'start' ? e.sections : [e.section, e.data]))).toEqual([
      ['slow', 'fast'],
      ['fast', 'ok'],
      ['slow', { error: { code: 'TIMEOUT', message: expect.any(String) } }],
    ]);
  });

  test('parseCsv handles BOM, quotes, embedded commas and CRLF', () => {
    expect(parseCsv('\uFEFFName,Note\r\n"Doe, Jane","said ""hi"""\r\nBob,\r\n')).toEqual([
      { Name: 'Doe, Jane', Note: 'said "hi"' },
      { Name: 'Bob', Note: '' },
    ]);
  });
});

describe('resolveUser', () => {
  test('UPN goes straight to /users/{upn}', async () => {
    const { ctx, calls } = mockContext([
      { path: '/users/jane@contoso.com', reply: { body: { id: 'u1', displayName: 'Jane' } } },
    ]);
    expect((await resolveUser(ctx, 'jane@contoso.com')).id).toBe('u1');
    expect(calls).toHaveLength(1);
  });

  test('a display name with several matches is AMBIGUOUS with candidates, unless one matches exactly', async () => {
    const users = [
      { id: 'u1', displayName: 'Jane Doe', userPrincipalName: 'jane@contoso.com' },
      { id: 'u2', displayName: 'Jane Doe-Smith', userPrincipalName: 'jds@contoso.com' },
    ];
    const { ctx } = mockContext([{ path: '/users', reply: page(users) }]);
    expect((await resolveUser(ctx, 'jane doe')).id).toBe('u1');
    const error = (await resolveUser(ctx, 'Doe').catch((e: unknown) => e)) as CliError;
    expect(error.code).toBe('AMBIGUOUS');
    expect(error.details).toHaveLength(2);
  });
});

describe('write gating and confirmation', () => {
  let runs = 0;
  const wipe = defineCommand({
    domain: 'test',
    name: 'wipe',
    summary: 'wipe',
    args: [{ name: 'device', type: 'string', required: true, positional: true, description: '' }],
    risk: 'destructive',
    permissions: { application: ['X.ReadWrite.All'] },
    preview: async (_ctx, args) => ({ device: args.device, action: 'wipe' }),
    run: async () => {
      runs++;
      return { done: true };
    },
  });

  test('writes disabled by default', async () => {
    const start = runs;
    const error = (await runCommand(wipe, ['pc1'], []).catch((e: unknown) => e)) as CliError;
    expect(error.code).toBe('WRITES_DISABLED');
    expect(runs).toBe(start);
  });

  test('dry run previews even with writes disabled', async () => {
    const { outcome } = await runCommand(wipe, ['pc1'], [], { dryRun: true });
    expect(outcome).toEqual({
      kind: 'result',
      result: { dryRun: true, command: 'test wipe', risk: 'destructive', preview: { device: 'pc1', action: 'wipe' } },
    });
  });

  test('destructive needs a token bound to the same args; the token then executes it', async () => {
    // The audit log is shared by every test in the process; only look at what this test appends.
    const before = existsSync(auditLogPath()) ? readFileSync(auditLogPath(), 'utf8').length : 0;
    const start = runs;
    const first = await runCommand(wipe, ['pc1'], [], { allowWrites: true });
    expect(first.outcome.kind).toBe('confirm');
    expect(runs).toBe(start);
    const token = first.outcome.kind === 'confirm' ? first.outcome.token : '';
    const wrongTarget = (await runCommand(wipe, ['pc2'], [], { allowWrites: true, confirm: token }).catch(
      (e: unknown) => e,
    )) as CliError;
    expect(wrongTarget.code).toBe('CONFIRM_INVALID');
    const second = await runCommand(wipe, ['pc1'], [], { allowWrites: true, confirm: token });
    expect(second.outcome).toEqual({ kind: 'result', result: { done: true } });
    expect(runs).toBe(start + 1);
    const log = readFileSync(auditLogPath(), 'utf8')
      .slice(before)
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { outcome: string });
    expect(log.map((e) => e.outcome)).toEqual(['confirmation_issued', 'success']);
  });

  test('expired tokens are refused', () => {
    const binding = { command: 'test wipe', profile: 'p', args: { device: 'pc1' } };
    const { token } = issueConfirmToken(binding, Date.now() - 11 * 60 * 1000);
    expect(() => verifyConfirmToken(token, binding)).toThrow('expired');
  });

  test('a run that resolves a different object than the approved preview changes nothing', async () => {
    // The name "pc1" points at one device during the preview and at another by the time it runs.
    let resolves = 0;
    let deleted = 0;
    const remove = defineCommand({
      domain: 'test',
      name: 'remove',
      summary: 'remove',
      args: [{ name: 'device', type: 'string', required: true, positional: true, description: '' }],
      risk: 'destructive',
      permissions: { application: ['X.ReadWrite.All'] },
      preview: async () => ({ action: 'remove', targetId: `obj-${++resolves}` }),
      run: async (_ctx, _args, approved) => {
        requireApprovedTarget(approved, `obj-${++resolves}`, 'device');
        deleted++;
        return {};
      },
    });
    const run = runCommand(remove, ['pc1'], [], { allowWrites: true, profile: { confirmMode: 'tty' } });
    await expect(run).rejects.toMatchObject({ code: 'DENIED', message: expect.stringContaining('changed after') });
    expect(deleted).toBe(0);
  });

  test('a confirm token is bound to the object its preview resolved', async () => {
    let target = 'obj-1';
    const remove = defineCommand({
      domain: 'test',
      name: 'remove',
      summary: 'remove',
      args: [{ name: 'device', type: 'string', required: true, positional: true, description: '' }],
      risk: 'destructive',
      permissions: { application: ['X.ReadWrite.All'] },
      preview: async () => ({ action: 'remove', targetId: target }),
      run: async () => ({}),
    });
    const first = await runCommand(remove, ['pc1'], [], { allowWrites: true });
    const token = first.outcome.kind === 'confirm' ? first.outcome.token : '';
    target = 'obj-2';
    const second = runCommand(remove, ['pc1'], [], { allowWrites: true, confirm: token });
    await expect(second).rejects.toMatchObject({ code: 'CONFIRM_INVALID' });
  });

  test('FORBIDDEN errors gain a permission hint for the command', async () => {
    const read = defineCommand({
      domain: 'test',
      name: 'read',
      summary: 'read',
      args: [],
      risk: 'read',
      permissions: { delegated: ['User.Read.All'], application: ['User.Read.All'] },
      run: (ctx) => ctx.graph.get('/users'),
    });
    const error = (await runCommand(read, [], [{ path: '/users', reply: graphError(403, 'Forbidden', 'no') }]).catch(
      (e: unknown) => e,
    )) as CliError;
    expect(error.code).toBe('FORBIDDEN');
    expect(error.hint).toContain('User.Read.All');
    expect(existsSync(auditLogPath())).toBe(true);
  });
});
