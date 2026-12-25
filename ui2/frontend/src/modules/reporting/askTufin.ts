/**
 * The second step of source reach (PO 2026-12-24): the destinations whose firewall nothing on file names are asked in
 * Tufin through the ordinary access path run, one request list after the other. It always ends: whatever Tufin does,
 * the caller gets the ids of the runs it started and, in words, why not everything was asked. The answers themselves
 * are read by the server from the stored runs.
 */
import {
  cancelAccessRun, createAccessQuery, getAccessList, getAccessRun, startAccessRun, type AccessRun,
} from "./accessPathApi";

export interface TufinProgress {
  readonly done: number;
  readonly total: number;
}

export interface TufinAsked {
  /** Every run started, also an unfinished one: its answered accesses count. */
  readonly runIds: readonly string[];
  /** Why the asking ended early or a run failed; null when every run ended well. */
  readonly stopped: string | null;
}

export interface AskTufinOptions {
  readonly onProgress?: (progress: TufinProgress) => void;
  /** True once the operator pressed Stop or left the screen. */
  readonly cancelled?: () => boolean;
  readonly sleep?: (ms: number) => Promise<void>;
}

export const TUFIN_POLL_MS = 2000;
/** Polls without any change (five minutes) after which the screen stops waiting; the run itself goes on. */
export const TUFIN_STALL_POLLS = 150;
const POLL_ERRORS = 5;

const lineCount = (request: string) => request.split("\n").filter(line => line.trim() !== "").length;

function refusal(error: unknown): string {
  const e = error as { status?: number; body?: { message?: unknown } } | undefined;
  if (e?.status === 403) return "This session may not ask Tufin.";
  return typeof e?.body?.message === "string" ? e.body.message : "Tufin could not be asked.";
}

export async function askTufin(requests: readonly string[], options: AskTufinOptions = {}): Promise<TufinAsked> {
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)));
  const cancelled = options.cancelled ?? (() => false);
  const total = requests.reduce((sum, request) => sum + lineCount(request), 0);
  const runIds: string[] = [];
  let asked = 0;
  let failed: string | null = null;
  const report = (done: number) => options.onProgress?.({ done, total });
  const end = (stopped: string | null): TufinAsked => ({ runIds, stopped });

  if (total === 0) return end(null);
  try {
    const list = await getAccessList();
    if (!list.enabled) return end("The Tufin connection is off.");
    if (!list.canRun) return end("This session may not ask Tufin.");
  } catch (error) {
    return end(refusal(error));
  }
  report(0);
  for (const request of requests) {
    if (cancelled()) return end("Asking Tufin was stopped.");
    let run: AccessRun;
    try {
      const { query } = await createAccessQuery({ name: "Source reach", lines: request, save: false });
      run = (await startAccessRun(query.queryId)).run;
    } catch (error) {
      return end(refusal(error));
    }
    runIds.push(run.runId);
    let stall = 0;
    let errors = 0;
    while (run.state === "QUEUED" || run.state === "RUNNING") {
      await sleep(TUFIN_POLL_MS);
      if (cancelled()) {
        await cancelAccessRun(run.runId).catch(() => undefined);
        return end("Asking Tufin was stopped.");
      }
      try {
        const next = (await getAccessRun(run.runId)).run;
        stall = next.state === run.state && next.pairsDone === run.pairsDone ? stall + 1 : 0;
        run = next;
        errors = 0;
        report(asked + run.pairsDone);
      } catch (error) {
        if (++errors >= POLL_ERRORS) return end(refusal(error));
      }
      if (stall >= TUFIN_STALL_POLLS) return end("Tufin stopped answering; the run goes on under Tufin query.");
    }
    if (run.state !== "DONE") failed = `A Tufin run ended ${run.state}${run.failureCode ? ` (${run.failureCode})` : ""}.`;
    asked += lineCount(request);
    report(asked);
  }
  return end(failed);
}
