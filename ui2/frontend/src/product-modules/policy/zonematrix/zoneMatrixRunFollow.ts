import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { runFailureWords } from "./zoneMatrixRunFailureWords";
import { ageText, type ZoneSummaryHandle } from "./zoneMatrixSummaryUi";
import type { SummaryPolicy, SummaryRun, ZoneMatrixSummaryResponse } from "./zoneMatrixApi";

/**
 * Zone matrix Coverage tab: follows an evaluation run (backlog zone_matrix_step_4b2__coverage_run_follow, contract 5.1).
 *
 * While a policy's latest run is RUNNING the stored summary is re-read every `FOLLOW_INTERVAL_MS`. The constants are a
 * refresh cadence of this one screen, not an operational setting. The following never overlaps two reads (the next timer is
 * set only after the previous read settled), stops on a failed read, on unmount (the tab is unmounted while another tab is
 * active), while the page is hidden, and after `FOLLOW_MAX_MS` per started run. It never says a run finished or failed
 * because the following stopped.
 */
export const FOLLOW_INTERVAL_MS = 5000;
/** The longest a single started run is followed: 15 minutes. */
export const FOLLOW_MAX_MS = 15 * 60 * 1000;

export const FOLLOW_CAPPED_TEXT = "Stopped refreshing after 15 minutes. Reload to see the latest state.";
export const FOLLOW_LINE_TEXT = `Refreshing every ${FOLLOW_INTERVAL_MS / 1000} s while a run is in progress.`;

export interface RunningRun {
  readonly policyId: string;
  readonly policyName: string;
  readonly run: SummaryRun;
}

export interface FinishedNotice {
  readonly policyId: string;
  readonly runId: string;
  readonly terminal: "COMPLETE" | "FAILED";
  readonly text: string;
}

export function runningRuns(data: ZoneMatrixSummaryResponse | null): readonly RunningRun[] {
  if (data === null) return [];
  const out: RunningRun[] = [];
  for (const p of data.policies) {
    if (p.latest_run?.state === "RUNNING") out.push({ policyId: p.policy_id, policyName: p.policy_name, run: p.latest_run });
  }
  return out;
}

/** Age in seconds between two stored timestamps (the read's own time and the evidence time); null when either is unreadable. */
function secondsBetween(laterIso: string | null | undefined, earlierIso: string | null | undefined): number | null {
  if (!laterIso || !earlierIso) return null;
  const later = Date.parse(laterIso);
  const earlier = Date.parse(earlierIso);
  if (!Number.isFinite(later) || !Number.isFinite(earlier)) return null;
  return (later - earlier) / 1000;
}

/** "Run X is in progress (started 3 min ago)" for a run this operator did not start; an unreadable start prints UNKNOWN, never 0. */
export function inProgressText(item: RunningRun, evaluatedAt: string | null | undefined): string {
  const age = secondsBetween(evaluatedAt, item.run.started_at);
  return age === null || age < 0
    ? `Run ${item.run.run_id} is in progress (start time UNKNOWN): ${item.policyName}.`
    : `Run ${item.run.run_id} is in progress (started ${ageText(age)} ago): ${item.policyName}.`;
}

/** The words for a followed run that turned terminal, or null while it is still RUNNING or not found. */
export function finishedNotice(policy: SummaryPolicy, runId: string, evaluatedAt: string | null | undefined): FinishedNotice | null {
  const latest = policy.latest_run;
  const complete = policy.latest_complete_run;
  if (complete !== null && complete.run_id === runId && complete.state === "COMPLETE") {
    return { policyId: policy.policy_id, runId, terminal: "COMPLETE", text: `Run ${runId} finished COMPLETE; the stored findings were updated.` };
  }
  if (latest === null || latest.run_id !== runId) return null;
  if (latest.state === "COMPLETE") {
    return { policyId: policy.policy_id, runId, terminal: "COMPLETE", text: `Run ${runId} finished COMPLETE; the stored findings were updated.` };
  }
  if (latest.state !== "FAILED") return null;
  const words = runFailureWords(latest.failure_reason);
  const why = words !== null
    ? `${words.sentence} (${words.token})`
    : latest.failure_reason ? latest.failure_reason : "failure reason UNKNOWN";
  const previous = complete === null
    ? "no complete run exists"
    : `the stored findings still show the previous complete run (age ${ageText(secondsBetween(evaluatedAt, complete.finished_at))})`;
  return { policyId: policy.policy_id, runId, terminal: "FAILED", text: `Run ${runId} FAILED: ${why}; ${previous}.` };
}

export interface RunFollow {
  /** At least one run is RUNNING and the following is active (not stopped by an error or the cap). */
  readonly following: boolean;
  /** The 15-minute cap stopped the following of the runs now shown RUNNING. */
  readonly capped: boolean;
  /** Runs shown RUNNING that this operator did not start in this screen. */
  readonly foreignRunning: readonly RunningRun[];
  readonly finished: readonly FinishedNotice[];
  /** Registers a run this operator started, so its end is announced even when the first re-read already shows it finished. */
  readonly watchRun: (policyId: string, runId: string) => void;
  readonly clearFinished: (policyId: string) => void;
}

export function useRunFollow(summary: ZoneSummaryHandle): RunFollow {
  const { data, error, loading, reload } = summary;
  const running = useMemo(() => runningRuns(data), [data]);
  const key = useMemo(() => running.map((r) => r.run.run_id).sort().join("|"), [running]);
  const startedAt = useRef(new Map<string, number>());
  const watched = useRef(new Map<string, string>());
  const [own, setOwn] = useState<ReadonlySet<string>>(() => new Set());
  const [finished, setFinished] = useState<readonly FinishedNotice[]>([]);
  const [cappedKey, setCappedKey] = useState<string | null>(null);
  const [visible, setVisible] = useState(() => typeof document === "undefined" || document.visibilityState !== "hidden");

  const capped = key !== "" && cappedKey === key;
  const wanted = running.length > 0 && error === null && !capped;

  // The start of following per run: the first time this screen saw it RUNNING (or started it).
  useEffect(() => {
    const now = Date.now();
    for (const r of running) {
      if (!startedAt.current.has(r.run.run_id)) startedAt.current.set(r.run.run_id, now);
      watched.current.set(r.policyId, r.run.run_id);
    }
  }, [running]);

  // A watched run that is terminal in the latest read is announced once and no longer watched.
  useEffect(() => {
    if (data === null) return;
    const notices: FinishedNotice[] = [];
    for (const policy of data.policies) {
      const runId = watched.current.get(policy.policy_id);
      if (runId === undefined) continue;
      const notice = finishedNotice(policy, runId, data.evaluated_at);
      if (notice !== null) {
        notices.push(notice);
        watched.current.delete(policy.policy_id);
      }
    }
    if (notices.length > 0) {
      setFinished((prev) => [...prev.filter((p) => !notices.some((n) => n.policyId === p.policyId)), ...notices]);
    }
  }, [data]);

  const latest = useRef({ wanted, loading, reload });
  latest.current = { wanted, loading, reload };

  useEffect(() => {
    if (typeof document === "undefined") return undefined;
    const onChange = () => {
      const nowVisible = document.visibilityState !== "hidden";
      setVisible(nowVisible);
      const cur = latest.current;
      if (nowVisible && cur.wanted && !cur.loading) cur.reload();
    };
    document.addEventListener("visibilitychange", onChange);
    return () => document.removeEventListener("visibilitychange", onChange);
  }, []);

  // One timer at a time, set only while no read is in flight; it is cleared whenever a read starts, an error shows, the
  // page is hidden or the tab unmounts.
  useEffect(() => {
    if (!wanted || !visible || loading) return undefined;
    const timer = setTimeout(() => {
      const now = Date.now();
      const live = running.some((r) => now - (startedAt.current.get(r.run.run_id) ?? now) < FOLLOW_MAX_MS);
      if (live) reload();
      else setCappedKey(key);
    }, FOLLOW_INTERVAL_MS);
    return () => clearTimeout(timer);
  }, [wanted, visible, loading, running, key, reload]);

  const watchRun = useCallback((policyId: string, runId: string) => {
    watched.current.set(policyId, runId);
    startedAt.current.set(runId, Date.now());
    setOwn((prev) => new Set(prev).add(runId));
    setCappedKey(null);
  }, []);
  const clearFinished = useCallback((policyId: string) => {
    setFinished((prev) => prev.filter((p) => p.policyId !== policyId));
  }, []);

  const foreignRunning = useMemo(() => running.filter((r) => !own.has(r.run.run_id)), [running, own]);
  return { following: wanted, capped, foreignRunning, finished, watchRun, clearFinished };
}
