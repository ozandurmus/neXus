import type { CpFailoverRun } from "../../../auth/adminApi";
import { formatStamp } from "../../../ui-kit/time";

/**
 * The stored times of a failover run, in words (FAILOVER_EXECUTION_CP_CONTRACT.md, amendment 2026-12-13). Every value is the
 * server's record: "released" is when the run was handed to its job (not when a device command was sent), "ended" is when it
 * became DONE or STOPPED, and "took" is the server's whole seconds from release to end (it includes the queue wait). The
 * browser's clock is never read; a missing stamp is "not recorded" (or "not released yet" / "not ended yet" while the run is
 * still open), never zero and never now.
 */
export const RUN_TERMINAL_STATES: ReadonlyArray<string> = ["DONE", "STOPPED"];

type RunTimesFields = Pick<CpFailoverRun, "state" | "startedAt" | "finishedAt" | "durationSeconds">;

const isTerminal = (run: RunTimesFields) => RUN_TERMINAL_STATES.includes(run.state);

/** Whole seconds as `45 s`, `3 min 12 s` or `1 h 2 min`; null for anything that is not a non-negative number. */
export function formatRunSeconds(seconds: number | null | undefined): string | null {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return null;
  const whole = Math.floor(seconds);
  if (whole < 60) return `${whole} s`;
  if (whole < 3600) return `${Math.floor(whole / 60)} min ${whole % 60} s`;
  return `${Math.floor(whole / 3600)} h ${Math.floor((whole % 3600) / 60)} min`;
}

export const releasedWord = (run: RunTimesFields): string =>
  run.startedAt ? formatStamp(run.startedAt) : isTerminal(run) ? "not recorded" : "not released yet";

export const endedWord = (run: RunTimesFields): string =>
  run.finishedAt ? formatStamp(run.finishedAt) : isTerminal(run) ? "not recorded" : "not ended yet";

export const tookWord = (run: RunTimesFields): string =>
  formatRunSeconds(run.durationSeconds) ?? (isTerminal(run) ? "not recorded" : "not ended yet");

/** The run view's line. */
export const runTimesLine = (run: RunTimesFields): string => `Released ${releasedWord(run)} · ended ${endedWord(run)} · took ${tookWord(run)}`;

/** The History row's compact form (the row already shows the scheduled time). */
export const runTimesCompact = (run: RunTimesFields): string => `ended ${endedWord(run)} · took ${tookWord(run)}`;

/** CSV cells: empty means not recorded. */
export const releasedCell = (run: RunTimesFields): string => run.startedAt ?? "";
export const finishedCell = (run: RunTimesFields): string => run.finishedAt ?? "";
export const durationCell = (run: RunTimesFields): string =>
  typeof run.durationSeconds === "number" && Number.isFinite(run.durationSeconds) && run.durationSeconds >= 0 ? String(Math.floor(run.durationSeconds)) : "";
