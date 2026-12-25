/**
 * The pages of the insight list behind the first one. The server lets only a few heavy policy requests run at once and answers
 * `503 POLICY_BUSY` to the others, so the pages are read one after another, a busy page is asked for again after a wait, and every
 * page that was read is kept. A list with pages still missing is never presented as complete: the counts here say "at least".
 */
import type { InsightType, PolicyInsight, PolicyInsightsPage } from "../../auth/adminApi";
import { formatCount } from "../../ui-kit/format";
import { isPolicyBusy } from "./PolicyRuleViewer";

/** The bulkhead's Retry-After is 5 seconds; after the retries the run stops and the screen offers to load the rest. Tests shorten the wait. */
export const insightPaging = { busyWaitMs: 5000, busyRetries: 3 };

export type Wait = (ms: number, signal: AbortSignal) => Promise<void>;

const timerWait: Wait = (ms, signal) => new Promise(resolve => {
  const done = () => { clearTimeout(timer); signal.removeEventListener("abort", done); resolve(); };
  const timer = setTimeout(done, ms);
  signal.addEventListener("abort", done);
});

/** One package's unfiltered report (for one threshold and revision) and the pages of it read so far. */
export interface InsightSeed {
  readonly key: string;
  readonly policy: string;
  readonly days: number;
  readonly total: number;
  readonly pageCount: number;
  readonly pages: Map<number, PolicyInsight[]>;
}

export function insightSeed(key: string, policy: string, days: number, base: PolicyInsightsPage): InsightSeed {
  const first = base.insights ?? [];
  const total = base.total ?? first.length;
  const pageSize = base.pageSize ?? 200;
  const pageCount = total <= first.length || pageSize <= 0 ? 1 : Math.ceil(total / pageSize);
  return { key, policy, days, total, pageCount, pages: new Map([[0, first]]) };
}

export const missingInsightPages = (seed: InsightSeed): number[] =>
  Array.from({ length: seed.pageCount }, (_, i) => i).filter(i => !seed.pages.has(i));

/** The rows of every page read so far, in page order, one per insightId. */
export function mergedInsights(seed: InsightSeed): PolicyInsight[] {
  const seen = new Set<string>();
  const merged: PolicyInsight[] = [];
  for (const [, rows] of [...seed.pages].sort(([a], [b]) => a - b)) {
    for (const row of rows) {
      if (!seen.has(row.insightId)) { seen.add(row.insightId); merged.push(row); }
    }
  }
  return merged;
}

/** One read, asked again while the server says it is busy; any other failure, the last busy answer or an abort is thrown. */
export async function readWhenNotBusy<T>(read: () => Promise<T>, signal: AbortSignal, wait: Wait = timerWait): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (failure) {
      if (!isPolicyBusy(failure) || attempt >= insightPaging.busyRetries || signal.aborted) throw failure;
      await wait(insightPaging.busyWaitMs, signal);
      if (signal.aborted) throw failure;
    }
  }
}

/**
 * Reads the missing pages into the seed, one at a time. A page that stays busy ends the run (the server has no room); a page that fails
 * otherwise is left missing and the others are still read. Returns at once, without a further request, once the signal is aborted.
 */
export async function loadInsightPages(seed: InsightSeed, read: (page: number) => Promise<PolicyInsightsPage>, signal: AbortSignal,
  onPage: () => void, wait: Wait = timerWait): Promise<void> {
  for (const page of missingInsightPages(seed)) {
    if (signal.aborted) return;
    try {
      const result = await readWhenNotBusy(() => read(page), signal, wait);
      if (signal.aborted) return;
      if (Array.isArray(result?.insights)) { seed.pages.set(page, result.insights); onPage(); }
    } catch (failure) {
      if (signal.aborted || isPolicyBusy(failure)) return;
    }
  }
}

/** The server's own number of findings of these types over the whole package (every grade); null when the answer carries none. */
export const serverTypeCount = (byType: Readonly<Record<string, number>> | undefined, types: readonly InsightType[]): number | null =>
  byType ? types.reduce((sum, type) => sum + (byType[type] ?? 0), 0) : null;

/** True when the loaded rows hold every finding of these types, so a number counted from them is exact. */
export function typesLoaded(rows: readonly PolicyInsight[], byType: Readonly<Record<string, number>> | undefined, types: readonly InsightType[]): boolean {
  const server = serverTypeCount(byType, types);
  return server !== null && rows.filter(row => types.includes(row.insightType)).length === server;
}

/** A number counted from a list with pages missing: a lower bound, and never a zero. */
export const atLeast = (count: number): string => count > 0 ? `at least ${formatCount(count)}` : "UNKNOWN";
