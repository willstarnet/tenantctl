import { seg } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { requireApprovedTarget } from '../../core/safety.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, isSettledError, settle, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import { generatePassword } from '../entra/users.ts';
import {
  clearForwardingStep,
  commands as exchangeCommands,
  getInboxRules,
  getMailboxForwarding,
  listTenantDomains,
  type ShapedInboxRule,
} from '../exchange/index.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';
import { type PlanStep, planAction, planVerdict, runPlan, shownSteps } from './plan.ts';

const SOURCES = [...entraCommands, ...exchangeCommands];
const USER_SELECT = 'id,displayName,userPrincipalName,mail,accountEnabled,onPremisesSyncEnabled';

interface ContainTarget {
  id: string;
  displayName: string;
  userPrincipalName: string;
  accountEnabled?: boolean;
  onPremisesSyncEnabled?: boolean | null;
}

interface ContainArgs {
  user: string;
  keepEnabled: boolean;
  skipPassword: boolean;
}

/** Filled in while the plan runs: the generated password exists only once the reset step actually executes. */
interface Secrets {
  password?: string;
}

const identity = (user: ContainTarget) => ({
  id: user.id,
  displayName: user.displayName,
  userPrincipalName: user.userPrincipalName,
});

/**
 * Containment built from the account's current state: steps that would change nothing (already disabled, no
 * forwarding, no suspicious rule) are left out, and what could not be read becomes a warning instead of a step.
 */
async function planContainment(ctx: Context, args: ContainArgs, secrets: Secrets) {
  const user = (await resolveUser(ctx, args.user, USER_SELECT)) as ContainTarget;
  const upn = user.userPrincipalName;
  const state = await settle({
    rules: listTenantDomains(ctx)
      .catch(() => null)
      .then<ShapedInboxRule[]>((domains) => getInboxRules(ctx, user.id, domains)),
    forwarding: getMailboxForwarding(ctx, upn),
  });
  const userPath = `/users/${seg(user.id)}`;
  const steps: PlanStep[] = [];
  const warnings: string[] = [];
  const unchecked = new Map<string, string>();

  if (!args.keepEnabled && user.accountEnabled !== false) {
    steps.push({
      step: 'disable-account',
      detail: `Block sign-in for ${upn}`,
      run: () => ctx.graph.patch(userPath, { accountEnabled: false }),
    });
  }
  if (!args.skipPassword) {
    steps.push({
      step: 'reset-password',
      detail: 'Replace the password with a generated one (shown once); a new one must be chosen at next sign-in',
      run: async () => {
        const password = generatePassword();
        await ctx.graph.patch(userPath, { passwordProfile: { password, forceChangePasswordNextSignIn: true } });
        secrets.password = password;
      },
    });
  }
  steps.push({
    step: 'revoke-sessions',
    detail: 'Sign out of every app and device (refresh tokens and browser sessions)',
    run: () => ctx.graph.post(`${userPath}/revokeSignInSessions`),
  });

  if (isSettledError(state.forwarding)) {
    unchecked.set('clear-forwarding', `mailbox forwarding unreadable (${state.forwarding.error.message})`);
    warnings.push(
      `Could not check mailbox forwarding (${state.forwarding.error.message}); check it with ` +
        `tenantctl exchange forwarding ${shellQuote(upn)}`,
    );
  } else {
    const target = state.forwarding.forwardingSmtpAddress ?? state.forwarding.forwardingAddress;
    if (target)
      steps.push({
        step: 'clear-forwarding',
        detail: `Stop mailbox forwarding to ${target}`,
        exo: [clearForwardingStep(upn)],
      });
  }

  if (isSettledError(state.rules)) {
    unchecked.set('disable-inbox-rules', `inbox rules unreadable (${state.rules.error.message})`);
    warnings.push(
      `Could not read inbox rules (${state.rules.error.message}); check them with ` +
        `tenantctl exchange rules list ${shellQuote(upn)}`,
    );
  } else {
    const flagged = state.rules.filter((r) => r.enabled && (r.suspicious || r.forwardsExternally));
    if (flagged.length) {
      steps.push({
        step: 'disable-inbox-rules',
        detail:
          `Turn off ${flagged.length} inbox rule${flagged.length === 1 ? '' : 's'} (kept as evidence): ` +
          flagged.map((r) => `"${r.name ?? r.id}" (${r.reason ?? 'forwards outside the organization'})`).join('; '),
        run: async () => {
          const outcomes = await Promise.allSettled(
            flagged.map((r) =>
              ctx.graph.patch(`${userPath}/mailFolders/inbox/messageRules/${seg(r.id)}`, { isEnabled: false }),
            ),
          );
          const failed = flagged.flatMap((r, i) => {
            const outcome = outcomes[i];
            if (outcome?.status !== 'rejected') return [];
            const reason = outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason);
            return [`"${r.name ?? r.id}": ${reason}`];
          });
          if (failed.length) throw new Error(`Could not turn off ${failed.join('; ')}`);
        },
      });
    }
  }

  if (user.onPremisesSyncEnabled) {
    warnings.push(
      'Synced from on-premises Active Directory: disabling and password reset must happen in AD (or need ' +
        'password writeback), or those steps fail and the next sync undoes them.',
    );
  }
  return { user, steps, warnings, unchecked };
}

const USER_ARG = {
  name: 'user',
  type: 'string',
  required: true,
  positional: true,
  description: 'User UPN, email, display name or object id.',
} as const;

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'contain',
    name: 'user',
    summary:
      'Lock out a compromised account in one approved plan: disable, reset password, revoke sessions, stop mail theft',
    description:
      "Use when `tenantctl investigate user` (or the user) says the account is in an attacker's hands. The preview " +
      'lists only the steps that change something: block sign-in, reset the password to a generated one (returned ' +
      'once as temporaryPassword), revoke every session, clear mailbox-level forwarding, and turn off inbox rules ' +
      'that forward outside the organization or hide mail (kept, not deleted, as evidence). One approval covers ' +
      'the whole plan; each step runs even if an earlier one failed, and `steps` reports each outcome so you know ' +
      'what to finish by hand. --keep-enabled keeps sign-in allowed (e.g. the user must reset their own password); ' +
      '--skip-password keeps the password (e.g. synced users whose password is reset in AD). Steps that changed ' +
      'since the approval are not run. Afterwards: re-enable with `tenantctl entra users enable` once the user has ' +
      'a new password and their MFA methods are checked.',
    examples: ['tenantctl contain user jane@contoso.com', 'tenantctl contain user jane@contoso.com --keep-enabled'],
    args: [
      USER_ARG,
      { name: 'keepEnabled', type: 'boolean', description: 'Do not block sign-in.' },
      { name: 'skipPassword', type: 'boolean', description: 'Do not reset the password.' },
    ],
    risk: 'destructive',
    permissions: permissionsOf(
      SOURCES,
      [
        'entra users disable',
        'entra users reset-password',
        'entra users revoke-sessions',
        'exchange rules list',
        'exchange rules disable',
        'exchange forwarding',
        'exchange forwarding clear',
      ],
      ['User Administrator', 'Exchange Administrator'],
    ),
    async preview(ctx, args) {
      const plan = await planContainment(ctx, args, {});
      return {
        targetId: plan.user.id,
        user: { ...identity(plan.user), accountEnabled: plan.user.accountEnabled ?? null },
        action: planAction('Contain', plan.user.userPrincipalName, plan.steps),
        steps: shownSteps(plan.steps),
        warnings: plan.warnings,
      };
    },
    async run(ctx, args, approved) {
      const secrets: Secrets = {};
      const plan = await planContainment(ctx, args, secrets);
      requireApprovedTarget(approved, plan.user.id, 'user');
      const results = await runPlan(ctx, plan.steps, approved, plan.unchecked);
      const upn = plan.user.userPrincipalName;
      return compact({
        user: identity(plan.user),
        verdict: planVerdict('Contained', upn, results),
        steps: results,
        temporaryPassword: secrets.password,
        warnings: plan.warnings.length ? plan.warnings : undefined,
        note: secrets.password
          ? 'temporaryPassword is shown once: give it to the user over a channel the attacker cannot read.'
          : undefined,
        next: [
          `tenantctl investigate user ${shellQuote(upn)}`,
          `tenantctl entra users auth-methods ${shellQuote(upn)}`,
        ],
      });
    },
  }),
];
