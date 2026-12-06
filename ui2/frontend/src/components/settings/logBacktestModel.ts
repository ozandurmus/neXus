import type { BacktestDist, BacktestVendor, LogBacktestAnswer } from "./logBacktestApi";
import { BACKTEST_MAX_DAYS } from "./logBacktestApi";

/** The words of the Replay check card: pure, so the table and the tests read the same sentences. */
export const UNKNOWN_WORD = "UNKNOWN";

export const VENDOR_LABELS: Readonly<Record<string, string>> = {
  CHECK_POINT: "Check Point",
  PALO_ALTO: "Palo Alto",
  OTHER: "Other sources",
};

export function vendorLabel(vendor: string): string {
  return VENDOR_LABELS[vendor] ?? vendor;
}

/** A whole number of days from 1 to the server's limit, or null when the text is not one. */
export function parseDays(text: string): number | null {
  const t = text.trim();
  if (!/^[0-9]{1,3}$/.test(t)) return null;
  const n = Number(t);
  return n >= 1 && n <= BACKTEST_MAX_DAYS ? n : null;
}

/** "median 2 · p90 5 · max 9 (of 70)", or UNKNOWN when no value was counted: never "0". */
export function distText(d: BacktestDist | null | undefined, unit: string): string {
  if (!d || d.n === 0 || d.median === null || d.p90 === null || d.max === null) return `${UNKNOWN_WORD} (no ${unit} counted)`;
  return `median ${d.median} · p90 ${d.p90} · max ${d.max} (of ${d.n} ${unit}${d.n === 1 ? "" : "s"})`;
}

/** True when the stored findings were computed on other evidence than the stored counts now give. */
export function hasDifference(v: BacktestVendor): boolean {
  const c = v.comparison;
  return !!c && (c.REPLAY_ONLY > 0 || c.STORED_ONLY > 0);
}

export const DIFFERENT_EVIDENCE_SENTENCE =
  "The stored findings were computed on different evidence than the stored counts now give. This is a fact about the evidence, not an error of the replay.";

export function truncationSentence(a: LogBacktestAnswer): string | null {
  if (!a.truncated) return null;
  const why = a.truncated_reason === "DEVICE_CAP"
    ? `the device cap was reached (${a.devices_skipped_by_cap ?? UNKNOWN_WORD} devices were not replayed)`
    : "the time budget ran out";
  const done = a.device_days_evaluated ?? UNKNOWN_WORD;
  const all = a.device_days_total ?? UNKNOWN_WORD;
  return `Truncated: ${why}. ${done} of ${all} device-days were replayed; days that were not fully replayed show ${UNKNOWN_WORD}, not 0.`;
}

export function budgetVerdict(a: LogBacktestAnswer): { readonly word: string; readonly tone: "warn" | "neutral" | "unknown" } {
  const w = a.budget?.within_budget;
  if (w === true) return { word: "within the provisional budget", tone: "neutral" };
  if (w === false) return { word: "over the provisional budget", tone: "warn" };
  return { word: `${UNKNOWN_WORD}: not every day, week and layer A window was evaluated, and nothing seen is over the budget`, tone: "unknown" };
}

/** At most `limit` items, then "+N more" (a capped list says so). */
export function capped(items: readonly string[], limit: number): string {
  if (items.length <= limit) return items.join(", ");
  return `${items.slice(0, limit).join(", ")} +${items.length - limit} more`;
}
