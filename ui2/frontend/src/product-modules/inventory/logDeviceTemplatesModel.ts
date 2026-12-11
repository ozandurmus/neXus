import type { LogDeviceTemplate, LogDeviceTemplatesAnswer } from "../../auth/adminApi";
import type { Tone } from "../../ui-kit/tone";
import { evidenceAge } from "../../shared-domain/logRareEventsModel";

/**
 * The reading of one device's own template list, "Templates seen" (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.3: an
 * evidence row that does not become a finding stays countable and visible). Pure functions, no fetch: every sentence says what
 * it counts, and a list that could not be read or judged is UNKNOWN, never "no templates".
 */

/** True when the answer is a list that could not be read at all (UNKNOWN, never an empty list). */
export function notMeasured(a: Pick<LogDeviceTemplatesAnswer, "device_state">): boolean {
  return a.device_state === "NOT_MEASURED";
}

export const NOT_MEASURED_SENTENCE = "Templates seen: UNKNOWN. The templates of this device could not be read; this is not an empty list.";

export function stateTone(a: Pick<LogDeviceTemplatesAnswer, "device_state">): Tone {
  return a.device_state === "OK" ? "ok" : a.device_state === "NO_TEMPLATES_IN_WINDOW" || a.device_state === "P2_OFF" ? "neutral" : "unknown";
}

/** What one row's counts count: lines of this device and the days they were seen on. */
export function countsLine(t: Pick<LogDeviceTemplate, "lines" | "days_seen">, windowDays: number): string {
  return `${t.lines} line${t.lines === 1 ? "" : "s"} on ${t.days_seen} of ${windowDays} day${windowDays === 1 ? "" : "s"}`;
}

/** The device-local stamp "2026-12-10T03:05:00" as "2026-12-10 03:05"; a missing stamp is UNKNOWN. */
export function stamp(t: string | null): string {
  return t ? `${t.slice(0, 10)} ${t.slice(11, 16)}` : "UNKNOWN";
}

export function seenLine(t: Pick<LogDeviceTemplate, "first_seen" | "last_seen">): string {
  return `first ${stamp(t.first_seen)} · last ${stamp(t.last_seen)} (device-local)`;
}

/** The fleet view's rare flag in words; an unjudged source is UNKNOWN, never "not rare". */
export function rareWord(t: Pick<LogDeviceTemplate, "rare" | "fleet_devices" | "cohort_devices">): string {
  if (t.rare === null) return "rarity UNKNOWN (not enough coverage)";
  const others = Math.max((t.fleet_devices ?? 1) - 1, 0);
  return `${t.rare ? "rare" : "not rare"} (${others} other device${others === 1 ? "" : "s"} of ${t.cohort_devices ?? "?"} carried it)`;
}

/** Whether a layer B finding of this device cites the template, by id only. */
export function evidenceWord(t: Pick<LogDeviceTemplate, "evidence" | "evidence_finding_id">): string {
  if (t.evidence === null) return "finding state UNKNOWN";
  return t.evidence ? `finding ${t.evidence_finding_id ?? "(id not read)"}` : "no finding cites it";
}

/** The age of the evidence: catalog version and the newest indexed day; absent on a list that could not be read. */
export function ageLine(a: Pick<LogDeviceTemplatesAnswer, "catalog_version" | "newest_indexed_day" | "window" | "time_basis">): string {
  return `Evidence: ${evidenceAge({ catalog_version: a.catalog_version ?? null, newest_indexed_day: a.newest_indexed_day ?? null })}; window ${a.window.from} to ${a.window.to} (${a.time_basis.toLowerCase().replace("_", "-")} days).`;
}

/** "+N more" when the list is capped; empty otherwise. */
export function moreWord(a: Pick<LogDeviceTemplatesAnswer, "more" | "more_text">): string {
  return a.more !== null && a.more > 0 ? (a.more_text ?? `+${a.more} more`) : "";
}
