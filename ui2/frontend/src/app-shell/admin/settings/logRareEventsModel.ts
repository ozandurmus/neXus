import type { LogRareAnswer, LogRareState, LogRareTemplate, LogRareTrend } from "../../../auth/adminApi";
import type { Tone } from "../../../ui-kit/tone";

/**
 * The reading of the fleet rare-events answer (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). Pure functions, no fetch:
 * every sentence says what it counts, and a state that cannot judge is never worded as "nothing rare".
 */

const STATE_WORDS: Record<LogRareState, string> = {
  P2_OFF: "Layer B is switched off and nothing is stored, so there is nothing to show. The P2 switch cannot be turned on during the P1 shadow period.",
  NO_FROZEN_CATALOG: "No template catalog is frozen, so no template is matched and nothing can be called rare. Freeze a catalog under Template catalog.",
  NOT_ENOUGH_COVERAGE: "Not enough coverage to judge which templates are rare. This is UNKNOWN, not \"nothing rare\".",
  OK: "",
};

/** The one sentence under the state; empty for OK. */
export function stateWord(state: LogRareState): string {
  return STATE_WORDS[state] ?? `UNKNOWN: ${state}`;
}

export function stateTone(state: LogRareState): Tone {
  return state === "OK" ? "ok" : state === "P2_OFF" ? "neutral" : "unknown";
}

const TREND_WORDS: Record<LogRareTrend, string> = {
  NEW: "first seen in the fleet inside this window",
  RISING: "the last half of the window carried at least 3/2 of the lines of the first half",
  FALLING: "the last half of the window carried at most 2/3 of the lines of the first half",
  FLAT: "between rising and falling",
  UNKNOWN: "fewer than 3 days with counted lines, no trend can be told",
};

export function trendWord(trend: LogRareTrend): string {
  return TREND_WORDS[trend] ?? "UNKNOWN";
}

export function trendTone(trend: LogRareTrend): Tone {
  return trend === "NEW" || trend === "RISING" ? "warn" : trend === "UNKNOWN" ? "unknown" : "neutral";
}

/** "3 of 20 devices": what the device count counts. */
export function devicesLine(t: Pick<LogRareTemplate, "devices" | "cohort_devices">): string {
  return `${t.devices} of ${t.cohort_devices} devices`;
}

export function scoreWord(score: number | null): string {
  return score === null ? "no finding" : score.toFixed(1);
}

/** The first day the fleet saw the template, or why it is not known. */
export function firstSeenWord(t: Pick<LogRareTemplate, "fleet_first_seen" | "fleet_first_seen_basis" | "first_counted_day">): string {
  if (t.fleet_first_seen) return t.fleet_first_seen;
  return t.first_counted_day ? `UNKNOWN (first counted ${t.first_counted_day})` : "UNKNOWN";
}

/** The age of the evidence: catalog version and the newest indexed day. */
export function evidenceAge(a: Pick<LogRareAnswer, "catalog_version" | "newest_indexed_day">): string {
  const catalog = a.catalog_version ? `catalog ${a.catalog_version}` : "no frozen catalog";
  return a.newest_indexed_day ? `${catalog}; newest indexed day ${a.newest_indexed_day}` : `${catalog}; no indexed day in the window`;
}

/** "+N more" when the list is capped; empty otherwise. */
export function moreWord(a: Pick<LogRareAnswer, "more" | "more_text">): string {
  return a.more > 0 ? (a.more_text ?? `+${a.more} more`) : "";
}
