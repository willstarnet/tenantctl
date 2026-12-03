import type { ExoStep } from '../../core/exo.ts';
import type { Context } from '../../core/types.ts';

/**
 * Multi-step write workflows (contain, offboard) are previewed as one plan, approved once, and then run step by
 * step. A failing step does not stop the rest: a half-contained account is still better than an untouched one,
 * and the per-step results tell the admin exactly what to finish by hand.
 */
export interface PlanStep {
  /** Stable key (`disable-account`); binds the run to the step that was approved. */
  step: string;
  /** What this step will do to this tenant, in plain words; shown in the preview and the approval. */
  detail: string;
  /** Exchange cmdlets; every one is attempted, and the step fails if any of them does. */
  exo?: ExoStep[];
  /** Graph work. Throw to fail the step. */
  run?: () => Promise<unknown>;
  /** Not run when this earlier step failed, e.g. removing licences before the mailbox became shared. */
  needs?: { step: string; reason: string };
}

export interface StepResult {
  step: string;
  ok: boolean;
  error?: string;
  note?: string;
}

export interface ShownStep {
  step: string;
  detail: string;
}

export function shownSteps(plan: PlanStep[]): ShownStep[] {
  return plan.map(({ step, detail }) => ({ step, detail }));
}

/** One sentence naming every step, so the approval dialog shows the whole plan even when it trims the list. */
export function planAction(verb: string, subject: string, plan: PlanStep[]): string {
  return `${verb} ${subject}: ${plan.map((p) => p.step.replaceAll('-', ' ')).join(', ')}.`;
}

function approvedSteps(approved: unknown): ShownStep[] | undefined {
  if (typeof approved !== 'object' || approved === null || !('steps' in approved)) return undefined;
  return Array.isArray(approved.steps) ? (approved.steps as ShownStep[]) : undefined;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Steps a plan builder could not evaluate this time (the state they depend on could not be read), by step key, with
 * why. An approved step that is missing from the rebuilt plan for this reason was not done and must not be
 * reported as done.
 */
export type UncheckedSteps = ReadonlyMap<string, string>;

/**
 * Run `plan` (rebuilt from current state) limited to what was approved: a step that has since become a no-op is
 * reported done, a step whose detail changed (another rule, another group appeared) is not run, and a step whose
 * state could not be read again (`unchecked`) is reported failed, so nothing happens that the person did not see and
 * nothing is reported done that was not. Without an approved preview (direct calls), every step runs.
 */
export async function runPlan(
  ctx: Context,
  plan: PlanStep[],
  approved?: unknown,
  unchecked: UncheckedSteps = new Map(),
): Promise<StepResult[]> {
  const shown = approvedSteps(approved);
  const results = new Map<string, StepResult>();
  const order = (shown ?? plan).map((s) => s.step);
  const todo: PlanStep[] = [];
  for (const wanted of shown ?? plan) {
    const current = plan.find((p) => p.step === wanted.step);
    const reason = unchecked.get(wanted.step);
    if (!current && reason) {
      results.set(wanted.step, { step: wanted.step, ok: false, error: `Could not re-check: ${reason}; not run.` });
    } else if (!current) results.set(wanted.step, { step: wanted.step, ok: true, note: 'Nothing left to do' });
    else if (current.detail !== wanted.detail) {
      results.set(wanted.step, {
        step: wanted.step,
        ok: false,
        error: `Changed after approval (now: ${current.detail}); not run. Run the command again to review it.`,
      });
    } else todo.push(current);
  }

  for (const step of todo) {
    const dependency = step.needs && results.get(step.needs.step);
    if (step.needs && dependency && !dependency.ok) {
      results.set(step.step, {
        step: step.step,
        ok: false,
        error: `Not run because ${step.needs.step} failed: ${step.needs.reason}`,
      });
      continue;
    }
    try {
      if (step.exo) await runExo(ctx, step.exo);
      await step.run?.();
      results.set(step.step, { step: step.step, ok: true });
    } catch (error) {
      results.set(step.step, { step: step.step, ok: false, error: message(error) });
    }
  }
  return order.map((step) => results.get(step) as StepResult);
}

/** Attempt every cmdlet (one failing distribution list must not keep the user in the others), then report all failures. */
async function runExo(ctx: Context, steps: ExoStep[]): Promise<void> {
  const outcomes = await ctx.exo.run(steps.map((exo) => ({ ...exo, continueOnError: true })));
  const errors = steps.flatMap((exo, i) => {
    const outcome = outcomes[i];
    if (outcome?.ok) return [];
    const target = exo.params?.Identity ? ` ${String(exo.params.Identity)}` : '';
    return [`${exo.cmdlet}${target}: ${outcome?.error ?? 'did not run'}`];
  });
  if (errors.length) throw new Error(errors.join('; '));
}

/** One sentence for the end of a run: all done, or which steps the admin still has to finish. */
export function planVerdict(done: string, subject: string, results: StepResult[]): string {
  const failed = results.filter((r) => !r.ok);
  if (!failed.length) return `${done} ${subject}: all ${results.length} steps done.`;
  return (
    `${done} ${subject} partly: ${results.length - failed.length} of ${results.length} steps done; ` +
    `failed: ${failed.map((r) => r.step).join(', ')}.`
  );
}
