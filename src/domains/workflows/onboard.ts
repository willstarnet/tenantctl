import { CliError } from '../../core/errors.ts';
import { seg } from '../../core/graph.ts';
import { resolveUser } from '../../core/resolve.ts';
import { type AnyCommand, type Context, defineCommand } from '../../core/types.ts';
import { compact, shellQuote } from '../../core/util.ts';
import { commands as entraCommands } from '../entra/index.ts';
import {
  applyClone,
  checkUpn,
  checkUsageLocation,
  createUser,
  defaultMailNickname,
  describeClone,
  loadCloneSource,
  loadSkus,
  planClone,
  skippedOf,
  trySetManager,
} from '../entra/users.ts';
import { permissionsOf } from '../troubleshoot/findings.ts';

/** Entra replication can briefly answer 404 for a user created a moment ago. */
const NEW_USER_RETRY_MS = 5000;

interface OnboardArgs {
  like: string;
  name: string;
  upn: string;
  manager?: string;
  usageLocation?: string;
}

const who = (u: { id: string; displayName: string; userPrincipalName: string }) => ({
  id: u.id,
  displayName: u.displayName,
  userPrincipalName: u.userPrincipalName,
});

async function planOnboard(ctx: Context, args: OnboardArgs) {
  checkUpn(args.upn);
  const [existing, source, manager, skus] = await Promise.all([
    ctx.graph.tryGet<{ id: string }>(`/users/${seg(args.upn)}`, { query: { $select: 'id' } }),
    loadCloneSource(ctx, args.like),
    args.manager ? resolveUser(ctx, args.manager) : undefined,
    loadSkus(ctx),
  ]);
  if (existing) {
    throw new CliError('USAGE', `${args.upn} already exists`, {
      hint: `To copy access to the existing user: tenantctl entra users clone-access --from ${shellQuote(args.like)} --to ${shellQuote(args.upn)} --dry-run`,
    });
  }
  // Licensing needs a usage location; the person being copied is the best default.
  const usageLocation = args.usageLocation
    ? checkUsageLocation(args.usageLocation)
    : (source.user.usageLocation ?? null);
  const plan = planClone(
    source,
    { label: args.upn, groupIds: new Set(), roleTemplateIds: new Set(), skuIds: new Set(), usageLocation },
    skus,
    { groups: true, licenses: true },
  );
  return { source, manager, usageLocation, plan };
}

export const commands: AnyCommand[] = [
  defineCommand({
    domain: 'onboard',
    name: 'user',
    summary: 'Create a user with the same groups and licenses as an existing colleague',
    description:
      'Creates the account (enabled, password generated and returned once as temporaryPassword, change required at ' +
      "first sign-in), then copies --like's direct group memberships and directly assigned licenses exactly as " +
      "`entra users clone-access` does, and sets --manager. The usage location defaults to the --like user's. " +
      'Dynamic groups, on-premises, Exchange-managed and role-assignable groups and admin roles are never copied; ' +
      'they are listed under skipped/notCopied. Run with --dry-run first to see the full plan. A group or license ' +
      'that fails is reported per item; the user stays created.',
    examples: [
      'tenantctl onboard user --like jane@contoso.com --name "Bob Ray" --upn bob@contoso.com --dry-run',
      'tenantctl onboard user --like "Jane Doe" --name "Bob Ray" --upn bob@contoso.com --manager jane@contoso.com',
    ],
    args: [
      { name: 'like', type: 'string', required: true, description: 'Existing user whose access to copy.' },
      { name: 'name', type: 'string', required: true, description: 'Full name of the new user, e.g. "Bob Ray".' },
      {
        name: 'upn',
        type: 'string',
        required: true,
        description: 'Sign-in name of the new user, e.g. bob@contoso.com.',
      },
      { name: 'manager', type: 'string', description: 'Manager (UPN, email, name or id).' },
      {
        name: 'usageLocation',
        type: 'string',
        description: "Two-letter country code (default: the --like user's).",
      },
    ],
    risk: 'write',
    permissions: permissionsOf(
      entraCommands,
      ['entra users create', 'entra users update', 'entra users clone-access'],
      ['User Administrator', 'Groups Administrator', 'License Administrator'],
    ),
    async preview(ctx, args) {
      const { source, manager, usageLocation, plan } = await planOnboard(ctx, args);
      const clone = describeClone(plan, who(source.user), undefined);
      return compact({
        ...clone,
        action:
          `Create ${args.upn} like ${source.user.userPrincipalName}, add ${plan.groups?.add.length ?? 0} group ` +
          `membership(s) and ${plan.licenses?.add.length ?? 0} license(s)`,
        create: compact({
          displayName: args.name,
          userPrincipalName: args.upn,
          mailNickname: defaultMailNickname(args.upn),
          usageLocation: usageLocation ?? null,
          usageLocationFrom: args.usageLocation ? undefined : usageLocation ? 'like' : undefined,
          password: '(generated when run; returned once)',
          forceChangePasswordNextSignIn: true,
        }),
        manager: manager ? who(manager) : undefined,
      });
    },
    async run(ctx, args) {
      const { source, manager, usageLocation, plan } = await planOnboard(ctx, args);
      const { created, password } = await createUser(ctx, {
        displayName: args.name,
        upn: args.upn,
        forceChange: true,
        usageLocation: usageLocation ?? undefined,
      });
      // The account exists from here on: whatever fails next is reported next to the password, never thrown, or the
      // only copy of the password would be lost with the error.
      const [managerResult, applied] = await Promise.all([
        manager ? trySetManager(ctx, created, manager) : undefined,
        applyClone(ctx, created.id, plan, NEW_USER_RETRY_MS).catch((error: unknown) => ({
          error: `Copying groups and licenses failed: ${error instanceof Error ? error.message : String(error)}`,
          hint: `Run \`tenantctl entra users clone-access --from ${shellQuote(source.user.userPrincipalName)} --to ${shellQuote(created.userPrincipalName)}\` to finish.`,
        })),
      ]);
      return compact({
        user: { ...who(created), usageLocation },
        temporaryPassword: password,
        forceChangePasswordNextSignIn: true,
        like: who(source.user),
        manager: managerResult,
        ...applied,
        skipped: skippedOf(plan),
        notCopied: plan.notCopied.roles.length ? plan.notCopied : undefined,
        warnings: plan.warnings.length ? plan.warnings : undefined,
        next: `tenantctl compare users ${shellQuote(source.user.userPrincipalName)} ${shellQuote(created.userPrincipalName)}`,
      });
    },
  }),
];
