import { useCallback, useEffect, useRef, useState } from "react";

import { getScriptRun, listScriptRuns, type ScriptRunSummary } from "../../auth/adminApi";
import { describeApiError, isRunInProgress } from "./ScriptFormHelpers";

/** The refresh cadence of the run history while a run is in progress: one screen's rhythm, not an operational setting. */
export const FOLLOW_INTERVAL_MS = 3000;

/** The longest a script open is followed: the contract's longest run timeout (3600 s) plus slack. */
export const FOLLOW_MAX_MS = 70 * 60 * 1000;

/** After a followed run turns final, the detail is read at most this many more times for the run-end notification. */
export const FOLLOW_NOTIFICATION_EXTRA_READS = 3;

export const FOLLOW_CAP_SENTENCE = "Stopped refreshing after 70 minutes. Reload to see the latest state.";

/** What a run history read said about its own cut. */
export interface ScriptRunsPage {
  readonly limit: number | null;
  readonly truncated: boolean;
}

interface FollowInput {
  readonly scriptId: string;
  readonly runs: readonly ScriptRunSummary[];
  readonly selectedRunId: string | null;
  readonly selectedRunDetail: ScriptRunSummary | null;
  /** The run history cut the screen asked for (1-499); null reads the server's default. A re-read keeps it. */
  readonly limit?: number | null;
  readonly applyRuns: (runs: readonly ScriptRunSummary[], page: ScriptRunsPage) => void;
  readonly applyDetail: (detail: ScriptRunSummary) => void;
  readonly failRuns: (message: string) => void;
  readonly failDetail: (message: string) => void;
  /** Called once per followed run, the first time it is seen in a final state. */
  readonly onRunFinished: (run: ScriptRunSummary) => void;
}

export interface ScriptRunFollow {
  /** True while a refresh timer is wanted (a run is in progress, or a notification record is still awaited). */
  readonly following: boolean;
  /** True while a run is in progress (as opposed to only waiting for the run-end notification record). */
  readonly runInProgress: boolean;
  /** A read failed: following stopped and the states on screen may be out of date. */
  readonly halted: boolean;
  /** The 70-minute window ended. */
  readonly capped: boolean;
  /** A new run was started by the operator: the 70-minute window starts again. */
  readonly restart: () => void;
  /** A manual read starts: any follow read in flight is dropped and a stopped follow may resume. */
  readonly manualRead: () => void;
}

/**
 * Follows the run history of one script while a run is not finished. One read round at a time (the next timer is set
 * after the previous round settled), none while the page is hidden, one at once when it is visible again, stops on a
 * failed read and after {@link FOLLOW_MAX_MS}. A re-read never blanks anything: the caller replaces its rows when the
 * answer arrives. Every state shown is the one the server sent.
 */
export function useScriptRunFollow(input: FollowInput): ScriptRunFollow {
  const { scriptId, runs, selectedRunDetail } = input;
  const [halted, setHalted] = useState(false);
  const [capped, setCapped] = useState(false);
  const [watch, setWatch] = useState<Readonly<Record<string, number>>>({});
  const [tick, setTick] = useState(0);
  const [visible, setVisible] = useState(() => typeof document === "undefined" || document.visibilityState !== "hidden");

  const startRef = useRef(Date.now());
  const epochRef = useRef(0);
  const busyRef = useRef(false);
  const immediateRef = useRef(false);
  const visibleRef = useRef(visible);
  const followedRef = useRef(new Set<string>());
  const announcedRef = useRef(new Set<string>());
  const latest = useRef({ input, watch });
  useEffect(() => {
    latest.current = { input, watch };
  });

  // A script was opened (or another one): nothing of the previous one is followed any more.
  useEffect(() => {
    epochRef.current += 1;
    startRef.current = Date.now();
    followedRef.current = new Set();
    announcedRef.current = new Set();
    setWatch({});
    setHalted(false);
    setCapped(false);
  }, [scriptId]);

  const restart = useCallback(() => {
    epochRef.current += 1;
    startRef.current = Date.now();
    setHalted(false);
    setCapped(false);
  }, []);

  const manualRead = useCallback(() => {
    epochRef.current += 1;
    setHalted(false);
  }, []);

  useEffect(() => {
    if (typeof document === "undefined") return undefined;
    const onVisibility = () => {
      const nowVisible = document.visibilityState !== "hidden";
      if (nowVisible && !visibleRef.current) immediateRef.current = true;
      visibleRef.current = nowVisible;
      setVisible(nowVisible);
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  // A followed run that turned final: say so once, and wait a few reads for its notification record.
  useEffect(() => {
    const all = selectedRunDetail ? [...runs, selectedRunDetail] : runs;
    const finished: ScriptRunSummary[] = [];
    for (const run of all) {
      if (isRunInProgress(run)) {
        followedRef.current.add(run.run_id);
      } else if (followedRef.current.has(run.run_id) && !announcedRef.current.has(run.run_id)) {
        announcedRef.current.add(run.run_id);
        finished.push(run);
      }
    }
    if (finished.length === 0) return;
    const awaiting = finished.filter((run) => !run.notification);
    if (awaiting.length > 0) {
      setWatch((prev) => {
        const next = { ...prev };
        for (const run of awaiting) next[run.run_id] = FOLLOW_NOTIFICATION_EXTRA_READS;
        return next;
      });
    }
    for (const run of finished) latest.current.input.onRunFinished(run);
  }, [runs, selectedRunDetail]);

  const runInProgress = runs.some(isRunInProgress) || (selectedRunDetail !== null && isRunInProgress(selectedRunDetail));
  const awaitingNotification = Object.keys(watch).length > 0;
  const following = !halted && !capped && (runInProgress || awaitingNotification);

  const round = useCallback(async () => {
    if (Date.now() - startRef.current >= FOLLOW_MAX_MS) {
      setCapped(true);
      return;
    }
    if (busyRef.current) return;
    busyRef.current = true;
    const epoch = epochRef.current;
    const snapshot = latest.current;
    const cur = snapshot.input;
    try {
      let freshRuns: readonly ScriptRunSummary[];
      let freshPage: ScriptRunsPage;
      try {
        const answer = await listScriptRuns(cur.scriptId, cur.limit ?? undefined);
        freshRuns = answer.runs;
        freshPage = { limit: answer.limit, truncated: answer.truncated };
      } catch (err) {
        if (epoch === epochRef.current) {
          cur.failRuns(describeApiError(err));
          setHalted(true);
        }
        return;
      }
      if (epoch !== epochRef.current) return;
      cur.applyRuns(freshRuns, freshPage);

      let freshDetail: ScriptRunSummary | null = null;
      const detail = cur.selectedRunDetail;
      if (
        cur.selectedRunId !== null &&
        detail !== null &&
        detail.run_id === cur.selectedRunId &&
        (isRunInProgress(detail) || snapshot.watch[detail.run_id] !== undefined)
      ) {
        try {
          freshDetail = await getScriptRun(cur.selectedRunId);
        } catch (err) {
          if (epoch === epochRef.current) {
            cur.failDetail(describeApiError(err));
            setHalted(true);
          }
          return;
        }
        if (epoch !== epochRef.current) return;
        cur.applyDetail(freshDetail);
      }

      // One more read spent for every run that was already awaited for its notification record when this round began
      // (a run that turned final in this very round keeps its full count).
      setWatch((prev) => {
        const next: Record<string, number> = {};
        for (const [runId, left] of Object.entries(prev)) {
          if (snapshot.watch[runId] === undefined) {
            next[runId] = left;
            continue;
          }
          const row = freshDetail?.run_id === runId ? freshDetail : freshRuns.find((r) => r.run_id === runId);
          if (row && !row.notification && left > 1) next[runId] = left - 1;
        }
        return next;
      });
    } finally {
      busyRef.current = false;
      setTick((t) => t + 1);
    }
  }, []);

  useEffect(() => {
    const immediate = immediateRef.current;
    immediateRef.current = false;
    if (!following || !visible) return undefined;
    const timer = setTimeout(() => void round(), immediate ? 0 : FOLLOW_INTERVAL_MS);
    return () => clearTimeout(timer);
  }, [following, visible, tick, round, scriptId]);

  return { following, runInProgress, halted, capped, restart, manualRead };
}
