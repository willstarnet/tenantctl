import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { configDir, ensureConfigDir, writePrivateFile } from './config.ts';
import { CliError } from './errors.ts';
import type { ArgSpec } from './types.ts';

/** How long a confirmation token from a preview stays valid. */
export const CONFIRM_TTL_MS = 10 * 60 * 1000;

export interface ConfirmBinding {
  command: string;
  profile: string;
  tenant?: string;
  args: Record<string, unknown>;
  /** Id of the object the preview resolved (`targetId`), so a token cannot act on a different object later. */
  target?: string;
  /** Digest of the preview's plan (`steps`), so a token cannot run steps the agent was never shown. */
  plan?: string;
  /**
   * `--targets`: every target as given, in order, whether its preview succeeded (a target left out stays left out),
   * the id it resolved and its plan digest, so the token covers exactly this list, these objects and these plans.
   */
  targets?: readonly { target: string; ok: boolean; id?: string; plan?: string }[];
}

/** The `targetId` a destructive preview reports, so approval binds to the exact object it showed. */
export function previewTarget(shown: unknown): string | undefined {
  if (typeof shown !== 'object' || shown === null || !('targetId' in shown)) return undefined;
  return typeof shown.targetId === 'string' ? shown.targetId : undefined;
}

/**
 * Digest of a multi-step plan preview (`steps: [{ step, detail }]`, see `workflows/plan.ts`): a plan that gained,
 * lost or changed a step between the token and `--confirm` no longer matches. Undefined for previews without steps.
 */
export function planDigest(shown: unknown): string | undefined {
  if (typeof shown !== 'object' || shown === null || !('steps' in shown) || !Array.isArray(shown.steps)) {
    return undefined;
  }
  const steps = shown.steps.map((s: unknown) =>
    typeof s === 'object' && s !== null
      ? { step: (s as Record<string, unknown>).step, detail: (s as Record<string, unknown>).detail }
      : s,
  );
  return createHash('sha256').update(canonical(steps)).digest('base64url').slice(0, 22);
}

/**
 * Refuse to act when the object `run` resolved is not the one the person approved (deleted and recreated, renamed,
 * or another match for the same name since the preview). No-op when nothing was approved or no target was bound.
 */
export function requireApprovedTarget(approved: unknown, id: string, what: string): void {
  const expected = previewTarget(approved);
  if (expected !== undefined && expected !== id) {
    throw new CliError('DENIED', `The ${what} changed after it was approved (approved ${expected}, now ${id})`, {
      hint: 'Nothing was changed. Run the command again and review the new preview.',
    });
  }
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entry]) => entry !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${canonical(entry)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function confirmKey(): Buffer {
  const path = join(configDir(), 'confirm.key');
  if (existsSync(path)) return Buffer.from(readFileSync(path, 'utf8').trim(), 'hex');
  const key = randomBytes(32);
  writePrivateFile(path, key.toString('hex'));
  return key;
}

function sign(expires: number, binding: ConfirmBinding): string {
  return createHmac('sha256', confirmKey())
    .update(`${expires}.${canonical(binding)}`)
    .digest('base64url')
    .slice(0, 22);
}

/**
 * A destructive command runs only with a token minted by its own preview, bound to the exact command, args,
 * profile and tenant. Changing any argument (a different device, say) invalidates it.
 */
export function issueConfirmToken(binding: ConfirmBinding, now = Date.now()): { token: string; expiresAt: string } {
  const expires = Math.floor((now + CONFIRM_TTL_MS) / 1000);
  return { token: `${expires}.${sign(expires, binding)}`, expiresAt: new Date(expires * 1000).toISOString() };
}

export function verifyConfirmToken(token: string, binding: ConfirmBinding, now = Date.now()): void {
  const [expiresRaw, signature] = token.split('.');
  const expires = Number(expiresRaw);
  if (!signature || !Number.isInteger(expires)) {
    throw new CliError('CONFIRM_INVALID', 'Malformed confirmation token', {
      hint: 'Run the command without --confirm to get a fresh preview and token.',
    });
  }
  if (expires * 1000 < now) {
    throw new CliError('CONFIRM_INVALID', 'Confirmation token expired', {
      hint: 'Run the command without --confirm to get a fresh preview and token.',
    });
  }
  const expected = Buffer.from(sign(expires, binding));
  const actual = Buffer.from(signature);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
    throw new CliError('CONFIRM_INVALID', 'Confirmation token does not match this command, arguments and targets', {
      hint: 'Tokens bind the exact command, arguments, targets and profile. Re-run without --confirm to preview.',
    });
  }
}

/** Args with secret values replaced, for audit logs and rerun hints. */
export function redactArgs(specs: readonly ArgSpec[], args: Record<string, unknown>): Record<string, unknown> {
  const out = { ...args };
  for (const spec of specs) if (spec.secret && out[spec.name] !== undefined) out[spec.name] = '[redacted]';
  return out;
}

export interface AuditEntry {
  command: string;
  profile: string;
  tenant?: string;
  actor?: string;
  risk: string;
  args: Record<string, unknown>;
  outcome: 'success' | 'error' | 'confirmation_issued' | 'denied';
  error?: string;
}

export function auditLogPath(): string {
  return join(configDir(), 'audit.jsonl');
}

/** Append-only local record of every write attempt. Failure to log never blocks the command. */
export function appendAudit(entry: AuditEntry): void {
  try {
    ensureConfigDir();
    const path = auditLogPath();
    appendFileSync(path, `${JSON.stringify({ time: new Date().toISOString(), ...entry })}\n`, { mode: 0o600 });
    if (process.platform !== 'win32') chmodSync(path, 0o600);
  } catch {
    // Read-only home directories (containers) still get to run commands.
  }
}
