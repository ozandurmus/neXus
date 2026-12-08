import { DEFAULT_EXPIRING_HORIZON_DAYS, horizonDaysWords } from "../../auth/policyScheduleSettingsApi";

/**
 * One-click time-object filters of the Policy rules table (frontend only). Each preset is one clause of the rule query grammar the server
 * already answers (`time`, `schedule`, `expiring`, `recurring`), read through the rule's schedule status with three-valued truth: a rule
 * whose schedule is UNKNOWN matches neither a clause nor its negation, so no preset ever lists it.
 */
export type SchedulePreset = "" | "bound" | "active" | "upcoming" | "expired" | "expiring" | "recurring";

export const SCHEDULE_PRESETS: readonly SchedulePreset[] = ["", "bound", "active", "upcoming", "expired", "expiring", "recurring"];

const CLAUSES: Readonly<Record<SchedulePreset, string>> = {
  "": "",
  bound: "time='bound'",
  active: "schedule='active'",
  upcoming: "schedule='upcoming'",
  expired: "schedule='expired'",
  expiring: "expiring=true",
  recurring: "recurring=true",
};

/** The menu labels, in menu order; "expiring" names the horizon the rules page was answered with (14 days until a page says otherwise). */
export const schedulePresetLabels = (horizonDays: number = DEFAULT_EXPIRING_HORIZON_DAYS): Readonly<Record<SchedulePreset, string>> => ({
  "": "All rules",
  bound: "Time-limited",
  active: "Active now",
  upcoming: "Not yet active",
  expired: "Expired",
  expiring: `Expiring within ${horizonDaysWords(horizonDays)}`,
  recurring: "Recurring",
});
export const SCHEDULE_PRESET_LABELS: Readonly<Record<SchedulePreset, string>> = schedulePresetLabels();

/** One sentence per preset: what the filter lists. */
export const schedulePresetSentences = (horizonDays: number = DEFAULT_EXPIRING_HORIZON_DAYS): Readonly<Record<SchedulePreset, string>> => ({
  "": "Every rule, whatever its time objects.",
  bound: "Rules that carry a time object limiting when they apply.",
  active: "Rules whose time object allows them to apply now.",
  upcoming: "Rules whose time window has not started yet.",
  expired: "Rules whose time window has ended.",
  expiring: `Rules whose time window ends within ${horizonDaysWords(horizonDays)}.`,
  recurring: "Rules that apply on a recurring window.",
});
export const SCHEDULE_PRESET_SENTENCES: Readonly<Record<SchedulePreset, string>> = schedulePresetSentences();

/** The fixed sentence shown while a preset is active: UNKNOWN is never listed. */
export const SCHEDULE_UNKNOWN_SENTENCE = "Rules whose schedule could not be read are not listed by any time filter.";

/** The one query clause of a preset; empty for "All rules". */
export const scheduleClause = (preset: SchedulePreset): string => CLAUSES[preset] ?? "";

/** The typed query with the preset's clause ANDed to it, parenthesised exactly as the usage presets do; the typed query unchanged for "". */
export function withScheduleClause(query: string, preset: SchedulePreset): string {
  const clause = scheduleClause(preset);
  if (!clause) return query;
  return query.trim() ? `(${query.trim()}) AND ${clause}` : clause;
}

/** Cisco ASA and FortiGate time objects are not mapped yet (the contract is still a draft): the server answers UNKNOWN for every rule. */
const SCHEDULE_NOT_READ_VENDORS: Readonly<Record<string, string>> = { ASA: "Cisco ASA", FGT: "FortiGate" };

/** The vendor's name when its time objects are not mapped (Cisco ASA, FortiGate); undefined for Check Point, Palo Alto and anything else. */
export const scheduleNotReadVendorName = (vendor?: string): string | undefined => vendor ? SCHEDULE_NOT_READ_VENDORS[vendor] : undefined;

export const scheduleNotReadSentence = (vendorName: string): string => `Time objects are not mapped for ${vendorName} yet, so time filters cannot match`;
