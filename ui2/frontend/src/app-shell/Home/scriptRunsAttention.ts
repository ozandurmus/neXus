import { getScriptsAnswerRaw } from "../../auth/adminApi";

/**
 * The Home attention source added for design note rule 22 (docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md section 3):
 * the latest finished run of each enabled script and whether the script runner is there (`GET /api/v2/scripts`, the read the
 * Operations > Automation > Script execution screen makes; contract docs/design/SCRIPT_EXECUTION_CONTRACT.md sections 3.3, 3.4, 3.6).
 * This file types only the fields the row uses and checks them at runtime: a body that lacks one, or that carries a word outside
 * the closed lists, is unreadable (an UNKNOWN row on Home), never a zero and never "no failures".
 */

/** The outcome tokens of a finished run the list answers with (`ScriptRunDispatchService`); null = no run finished. */
const OUTCOMES: readonly string[] = ["SUCCESS", "FAILURE", "TIMED_OUT"];

export type FailedOutcome = "FAILURE" | "TIMED_OUT";

export interface FailedScriptRun {
  /** The name as the server sent it (masked for the masked persona); never the script id. */
  readonly name: string;
  readonly outcome: FailedOutcome;
  /** Finish time of that latest finished run (ISO-8601, parsed). */
  readonly at: string;
}

export interface ScriptRunsAttention {
  /** Enabled scripts whose latest FINISHED run failed or timed out, newest evidence first. */
  readonly failed: readonly FailedScriptRun[];
  /** Enabled scripts that have a schedule (the ones the runner is expected to start on its own). */
  readonly scheduledEnabled: number;
  /** Enabled scripts with no finished run: not failures, and never "ok"; named in the source note only. */
  readonly enabledNoFinishedRun: number;
  /** Disabled scripts: never counted, named in the source note. */
  readonly disabled: number;
  /** The top-level `runner_available` of the answer. */
  readonly runnerAvailable: boolean;
}

const validTime = (v: unknown): v is string => typeof v === "string" && v !== "" && !Number.isNaN(new Date(v).getTime());

/**
 * The summary of a script list answer, or null when the body is not a readable list answer (no `scripts` array or no boolean
 * `runner_available`; an item without `script_id` or `enabled`, with an outcome word outside the closed list, an outcome without a
 * readable time (or the reverse), an enabled item whose `schedule` is neither null nor a non-empty string, or a failure without a
 * name): the source then reads as failed.
 */
export function parseScriptRunsAttention(body: unknown): ScriptRunsAttention | null {
  const b = body as Record<string, unknown> | null | undefined;
  if (!b || typeof b !== "object" || Array.isArray(b)) return null;
  if (!Array.isArray(b.scripts) || typeof b.runner_available !== "boolean") return null;
  const failed: FailedScriptRun[] = [];
  let scheduledEnabled = 0, enabledNoFinishedRun = 0, disabled = 0;
  for (const raw of b.scripts) {
    const s = raw as Record<string, unknown> | null;
    if (!s || typeof s !== "object" || Array.isArray(s)) return null;
    if (typeof s.script_id !== "string" || s.script_id === "" || typeof s.enabled !== "boolean") return null;
    const outcome = s.last_run_outcome ?? null;
    const at = s.last_run_at ?? null;
    if (outcome !== null && !(typeof outcome === "string" && OUTCOMES.includes(outcome))) return null;
    // A finished run carries both its outcome and its finish time; one without the other is not a readable run.
    if ((outcome === null) !== (at === null)) return null;
    if (at !== null && !validTime(at)) return null;
    if (!s.enabled) { disabled += 1; continue; }
    const schedule = s.schedule;
    if (schedule !== null && !(typeof schedule === "string" && schedule.trim() !== "")) return null;
    if (schedule !== null) scheduledEnabled += 1;
    if (outcome === null) enabledNoFinishedRun += 1;
    else if (outcome === "FAILURE" || outcome === "TIMED_OUT") {
      if (typeof s.name !== "string" || s.name.trim() === "") return null;
      failed.push({ name: s.name, outcome, at: at as string });
    }
  }
  failed.sort((a, c) => new Date(c.at).getTime() - new Date(a.at).getTime() || a.name.localeCompare(c.name));
  return { failed, scheduledEnabled, enabledNoFinishedRun, disabled, runnerAvailable: b.runner_available };
}

/** The read, as the Home screen issues it (only for a session entitled to Operations). */
export const readScriptRunsForOverview = (): Promise<unknown> => getScriptsAnswerRaw();
