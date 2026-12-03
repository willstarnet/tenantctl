import { beforeEach, describe, expect, test } from 'bun:test';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { bulkApprovalSummary } from '../src/core/approval.ts';
import type { Profile } from '../src/core/config.ts';
import { CliError } from '../src/core/errors.ts';
import { execute, type Outcome } from '../src/core/execute.ts';
import { auditLogPath, requireApprovedTarget } from '../src/core/safety.ts';
import { loadTargets, type TargetsResult } from '../src/core/targets.ts';
import { type AnyCommand, defineCommand } from '../src/core/types.ts';
import { runCommand, tempConfigDir } from './helpers/graphMock.ts';

/** Devices the fake commands know; anything else is NOT_FOUND, `pc3` fails when acted on. */
const DEVICES: Record<string, string> = { pc1: 'id-1', pc2: 'id-2', pc3: 'id-3' };
const DEVICE_ARG = {
  name: 'device',
  type: 'string',
  required: true,
  positional: true,
  description: 'Device.',
} as const;
let acted: string[] = [];

function idOf(name: string): string {
  const id = DEVICES[name.toLowerCase()];
  if (!id) throw new CliError('NOT_FOUND', `No device matches "${name}"`);
  return id;
}

const get = defineCommand({
  domain: 'test',
  name: 'get',
  summary: 'Get a device',
  args: [DEVICE_ARG],
  risk: 'read',
  permissions: {},
  async run(_ctx, args) {
    return { id: idOf(args.device) };
  },
});

const wipe = defineCommand({
  domain: 'test',
  name: 'wipe',
  summary: 'Wipe a device',
  args: [DEVICE_ARG, { name: 'keepData', type: 'boolean', description: 'Keep user data.' }],
  risk: 'destructive',
  permissions: {},
  async preview(_ctx, args) {
    return { action: `Wipe ${args.device}`, targetId: idOf(args.device) };
  },
  async run(_ctx, args, approved) {
    requireApprovedTarget(approved, idOf(args.device), 'device');
    if (args.device === 'pc3') throw new CliError('GRAPH_ERROR', 'The device refused the wipe');
    acted.push(args.device);
    return { wiped: args.device, keepData: args.keepData };
  },
});

const sync = defineCommand({
  domain: 'test',
  name: 'sync',
  summary: 'Sync a device',
  args: [DEVICE_ARG],
  risk: 'write',
  permissions: {},
  async run(_ctx, args) {
    idOf(args.device);
    acted.push(args.device);
    return { synced: args.device };
  },
});

const status = defineCommand({
  domain: 'test',
  name: 'status',
  summary: 'Tenant status',
  args: [],
  risk: 'read',
  permissions: {},
  async run() {
    return {};
  },
});

interface RunOptions {
  tokens?: string[];
  confirm?: string;
  dryRun?: boolean;
  approve?: boolean;
  profile?: Partial<Profile>;
}

async function run(command: AnyCommand, targets: string[], options: RunOptions = {}) {
  const summaries: string[] = [];
  const outcome = await execute(
    command,
    `${command.domain} ${command.name}`,
    options.tokens ?? [],
    { full: false, debug: false, dryRun: options.dryRun ?? false, confirm: options.confirm, targets },
    {
      profileName: 'test',
      profile: {
        authMode: 'delegated',
        tenantId: 'tenant-test',
        allowWrites: true,
        confirmMode: 'tty',
        ...options.profile,
      },
      log: () => {},
      live: null,
      async approver(summary) {
        summaries.push(summary);
        return options.approve ?? true;
      },
    },
  );
  return { outcome, summaries };
}

function items(outcome: Outcome) {
  if (outcome.kind !== 'result') throw new Error(`Expected a result, got ${outcome.kind}`);
  return (outcome.result as TargetsResult).items;
}

function audit(): { command: string; outcome: string; args: { device: string } }[] {
  const path = auditLogPath();
  return existsSync(path)
    ? readFileSync(path, 'utf8')
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line))
    : [];
}

beforeEach(() => {
  acted = [];
  process.env.TENANTCTL_CONFIG_DIR = tempConfigDir();
});

describe('target lists', () => {
  test('--targets splits on commas, trims, drops blanks and repeats in any case', async () => {
    expect(await loadTargets({ list: ' pc1, ,PC2,pc1,Pc1 ,pc3' })).toEqual(['pc1', 'PC2', 'pc3']);
  });

  test('--targets-from reads one target per line from a file, merged after --targets', async () => {
    const path = join(tempConfigDir(), 'devices.txt');
    writeFileSync(path, 'pc2\r\n\n  pc3  \npc1\n');
    expect(await loadTargets({ list: 'pc1', from: path })).toEqual(['pc1', 'pc2', 'pc3']);
  });

  test('--targets-from - reads stdin', async () => {
    expect(await loadTargets({ from: '-' }, { readStdin: async () => 'a\nb\n\nA\n' })).toEqual(['a', 'b']);
  });

  test('an empty list or an unreadable file is a usage error', async () => {
    await expect(loadTargets({ list: ' , ' })).rejects.toMatchObject({ code: 'USAGE' });
    await expect(loadTargets({ from: join(tempConfigDir(), 'missing.txt') })).rejects.toMatchObject({ code: 'USAGE' });
  });
});

describe('--targets', () => {
  test('a read runs per target; one failing target is reported in its item and the rest still run', async () => {
    const { outcome } = await run(get, ['pc1', 'nope', 'pc2']);
    expect(items(outcome)).toEqual([
      { target: 'pc1', ok: true, result: { id: 'id-1' } },
      { target: 'nope', ok: false, error: { code: 'NOT_FOUND', message: 'No device matches "nope"' } },
      { target: 'pc2', ok: true, result: { id: 'id-2' } },
    ]);
  });

  test('a command without a positional argument refuses --targets', async () => {
    await expect(run(status, ['a'])).rejects.toMatchObject({ code: 'USAGE' });
  });

  test('the target argument cannot also be given directly', async () => {
    await expect(run(get, ['pc1'], { tokens: ['pc2'] })).rejects.toMatchObject({ code: 'USAGE' });
    await expect(run(get, ['pc1'], { tokens: ['--device', 'pc2'] })).rejects.toMatchObject({ code: 'USAGE' });
  });

  test('shared options apply to every target', async () => {
    const { outcome } = await run(wipe, ['pc1', 'pc2'], { tokens: ['--keep-data'] });
    expect(items(outcome).map((item) => item.result)).toEqual([
      { wiped: 'pc1', keepData: true },
      { wiped: 'pc2', keepData: true },
    ]);
  });

  test('a destructive change asks once for every target, leaves out unresolved ones and isolates failures', async () => {
    const { outcome, summaries } = await run(wipe, ['pc1', 'ghost', 'pc2', 'pc3']);
    expect(summaries).toHaveLength(1);
    expect(summaries[0]).toContain('3 targets:\n  - Wipe pc1\n  - Wipe pc2\n  - Wipe pc3');
    expect(summaries[0]).toContain('Left out (1), nothing will change for:\n  - ghost: No device matches "ghost"');
    expect(acted.sort()).toEqual(['pc1', 'pc2']);
    expect(items(outcome).map(({ target, ok, error }) => [target, ok, error?.code])).toEqual([
      ['pc1', true, undefined],
      ['ghost', false, 'NOT_FOUND'],
      ['pc2', true, undefined],
      ['pc3', false, 'GRAPH_ERROR'],
    ]);
    expect(audit().map((entry) => [entry.args.device, entry.outcome])).toEqual(
      expect.arrayContaining([
        ['pc1', 'success'],
        ['pc2', 'success'],
        ['pc3', 'error'],
      ]),
    );
    expect(audit()).toHaveLength(3);
  });

  test('denying the one approval changes nothing', async () => {
    await expect(run(wipe, ['pc1', 'pc2'], { approve: false })).rejects.toMatchObject({ code: 'DENIED' });
    expect(acted).toEqual([]);
    expect(audit().map((entry) => [entry.args.device, entry.outcome])).toEqual([
      ['pc1', 'denied'],
      ['pc2', 'denied'],
    ]);
  });

  test('nothing to approve when no target resolves', async () => {
    const { outcome, summaries } = await run(wipe, ['ghost', 'phantom']);
    expect(summaries).toEqual([]);
    expect(items(outcome).every((item) => !item.ok)).toBe(true);
  });

  test('--dry-run previews every target without writes enabled', async () => {
    const { outcome } = await run(wipe, ['pc1', 'ghost'], { dryRun: true, profile: { allowWrites: false } });
    expect(items(outcome)).toEqual([
      {
        target: 'pc1',
        ok: true,
        result: {
          dryRun: true,
          command: 'test wipe',
          risk: 'destructive',
          preview: { action: 'Wipe pc1', targetId: 'id-1' },
        },
      },
      { target: 'ghost', ok: false, error: { code: 'NOT_FOUND', message: 'No device matches "ghost"' } },
    ]);
    expect(acted).toEqual([]);
  });

  test('writes stay gated', async () => {
    await expect(run(sync, ['pc1'], { profile: { allowWrites: false } })).rejects.toMatchObject({
      code: 'WRITES_DISABLED',
    });
  });

  test('a write runs per target with one audit entry each', async () => {
    const { outcome, summaries } = await run(sync, ['pc1', 'ghost']);
    expect(summaries).toEqual([]);
    expect(items(outcome).map((item) => item.ok)).toEqual([true, false]);
    expect(audit().map((entry) => [entry.args.device, entry.outcome])).toEqual(
      expect.arrayContaining([
        ['pc1', 'success'],
        ['ghost', 'error'],
      ]),
    );
  });

  test('in token mode one token covers the whole list, and only that list', async () => {
    const profile = { confirmMode: 'token' } as const;
    const first = await run(wipe, ['pc1', 'ghost', 'pc2'], { profile });
    if (first.outcome.kind !== 'confirm') throw new Error('Expected a confirmation');
    expect(first.outcome.preview).toEqual({
      targets: [
        { target: 'pc1', preview: { action: 'Wipe pc1', targetId: 'id-1' } },
        { target: 'pc2', preview: { action: 'Wipe pc2', targetId: 'id-2' } },
      ],
      leftOut: [{ target: 'ghost', error: { code: 'NOT_FOUND', message: 'No device matches "ghost"' } }],
    });
    const token = first.outcome.token;

    await expect(run(wipe, ['pc1', 'pc2'], { profile, confirm: token })).rejects.toMatchObject({
      code: 'CONFIRM_INVALID',
    });
    await expect(
      run(wipe, ['pc1', 'ghost', 'pc2'], { profile, confirm: token, tokens: ['--keep-data'] }),
    ).rejects.toMatchObject({ code: 'CONFIRM_INVALID' });
    expect(acted).toEqual([]);

    const done = await run(wipe, ['pc1', 'ghost', 'pc2'], { profile, confirm: token });
    expect(items(done.outcome).map((item) => item.ok)).toEqual([true, false, true]);
    expect(acted.sort()).toEqual(['pc1', 'pc2']);
  });

  test('a target left out of a token stays left out, even once it resolves', async () => {
    const profile = { confirmMode: 'token' } as const;
    const first = await run(wipe, ['pc1', 'pc9'], { profile });
    if (first.outcome.kind !== 'confirm') throw new Error('Expected a confirmation');
    DEVICES.pc9 = 'id-9';
    try {
      await expect(run(wipe, ['pc1', 'pc9'], { profile, confirm: first.outcome.token })).rejects.toMatchObject({
        code: 'CONFIRM_INVALID',
      });
    } finally {
      delete DEVICES.pc9;
    }
    expect(acted).toEqual([]);
  });

  test('two names for one object are changed once', async () => {
    DEVICES['pc1-alias'] = 'id-1';
    try {
      const { outcome, summaries } = await run(wipe, ['pc1', 'pc1-alias']);
      expect(acted).toEqual(['pc1']);
      expect(summaries[0]).toContain('1 target:');
      expect(items(outcome)[1]).toMatchObject({ target: 'pc1-alias', ok: false, error: { code: 'DUPLICATE' } });
    } finally {
      delete DEVICES['pc1-alias'];
    }
  });

  test('a token does not cover a plan that changed after it was issued', async () => {
    let detail = 'Disable 1 inbox rule';
    const contain = defineCommand({
      domain: 'test',
      name: 'contain',
      summary: 'Contain',
      args: [DEVICE_ARG],
      risk: 'destructive',
      permissions: {},
      async preview(_ctx, args) {
        return { action: `Contain ${args.device}`, targetId: idOf(args.device), steps: [{ step: 'rules', detail }] };
      },
      async run(_ctx, args) {
        acted.push(args.device);
        return {};
      },
    });
    const profile = { confirmMode: 'token' } as const;
    const first = await run(contain, ['pc1'], { profile });
    if (first.outcome.kind !== 'confirm') throw new Error('Expected a confirmation');
    detail = 'Disable 2 inbox rules';
    await expect(run(contain, ['pc1'], { profile, confirm: first.outcome.token })).rejects.toMatchObject({
      code: 'CONFIRM_INVALID',
    });

    const single = await runCommand(contain, ['pc1'], [], { allowWrites: true });
    if (single.outcome.kind !== 'confirm') throw new Error('Expected a confirmation');
    detail = 'Disable 3 inbox rules';
    await expect(
      runCommand(contain, ['pc1'], [], { allowWrites: true, confirm: single.outcome.token }),
    ).rejects.toMatchObject({ code: 'CONFIRM_INVALID' });
    expect(acted).toEqual([]);
  });
});

describe('bulk approval summary', () => {
  test('long target lists are cut readably and warnings appear once', () => {
    const approved = Array.from({ length: 30 }, (_, i) => ({
      target: `pc${i}`,
      preview: { action: `Wipe pc${i}`, warnings: ['Wiping erases every file.'] },
    }));
    const leftOut = Array.from({ length: 7 }, (_, i) => ({ target: `x${i}`, error: { message: 'Not found' } }));
    const lines = bulkApprovalSummary('intune devices wipe', 'prod', {}, approved, leftOut).split('\n');
    expect(lines[0]).toBe('30 targets:');
    expect(lines).toContain('  - Wipe pc18');
    expect(lines).not.toContain('  - Wipe pc19');
    expect(lines).toContain('  … and 11 more; add --dry-run to see every preview');
    expect(lines.filter((line) => line === 'Warning: Wiping erases every file.')).toHaveLength(1);
    expect(lines).toContain('Left out (7), nothing will change for:');
    expect(lines).toContain('  … and 3 more');
    expect(lines.length).toBeLessThan(40);
  });

  test('shared arguments, and the preview of targets without an action sentence, are shown', () => {
    const summary = bulkApprovalSummary(
      'graph patch',
      'prod',
      { path: undefined, body: '{"accountEnabled":false}', beta: true, force: false },
      [{ target: '/users/a@x.com', preview: { method: 'PATCH', url: 'https://graph/v1.0/users/a@x.com' } }],
      [],
    );
    expect(summary).toContain('  - /users/a@x.com\n    Method: PATCH');
    expect(summary).toContain('For every target:\n  Body: {"accountEnabled":false}\n  Beta: yes');
    expect(summary).not.toContain('Force');
  });
});
