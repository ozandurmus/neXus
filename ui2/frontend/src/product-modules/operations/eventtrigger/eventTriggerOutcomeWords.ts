import type { EventTriggerStatusOutcomeWindow } from "../../../modules/platform-shared/api";

/**
 * One plain sentence for each closed outcome word of the direct syslog receiver (`DirectSyslogReceiver.ReceiveOutcome`) and the
 * verdict of one source over the stored hourly counters of the lookback (`POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md` 4.7
 * and 7.1; PO record 2026-12-02 section 2). Words and counts only: no frame, address or free text is ever shown here. Each sentence is
 * a predicate that reads after "most were", so it names what happened to the frame.
 */
export const OUTCOME_WORD_SENTENCES: Readonly<Record<string, string>> = {
  ACCEPTED: "recorded as a policy or configuration change event",
  DUPLICATE: "duplicates: seen before in the last 24 hours and recorded once",
  OVERSIZE: "over the 8192-byte frame cap",
  UNKNOWN_SOURCE: "from a sender that is not enrolled",
  RATE_LIMITED_SOURCE: "dropped by the per-source rate cap",
  RATE_LIMITED_GLOBAL: "dropped by the global rate cap",
  QUEUE_FULL: "dropped because the intake queue was full",
  FLOOD_FUSE: "dropped because the flood fuse had tripped",
  CONNECTION_LIMIT: "refused by the connection limit",
  FRAMING_ERROR: "cut by broken TCP framing",
  UNPARSABLE: "not readable as a syslog line",
  NOT_ALLOWLISTED: "not an accepted policy or configuration change message (traffic, threat and other logs are dropped)",
  NOT_EVALUABLE: "an accepted operation whose event could not be evaluated",
  VENDOR_MISMATCH: "of another vendor or source kind than the one enrolled",
  RECORD_FAILED: "refused by the store when the event was recorded",
  PUBLISH_MESSAGE: "publish messages of a management session (noted; they start no collection)",
  CHANGE_MESSAGE: "change messages of a management session (noted; they start no collection)",
};

export const UNKNOWN_OUTCOME_SENTENCE = "unknown outcome word";

/** The sentence of one word; a word this page does not know is "unknown outcome word WORD", never dropped. */
export function describeOutcomeWord(word: string): string {
  return Object.prototype.hasOwnProperty.call(OUTCOME_WORD_SENTENCES, word)
    ? OUTCOME_WORD_SENTENCES[word]
    : `${UNKNOWN_OUTCOME_SENTENCE} ${word}`;
}

/** The outcome words that make a source degraded by a dropped or lost frame; an identity problem alone is `VENDOR_MISMATCH` / `NOT_EVALUABLE`. */
const LOSS_WORDS: readonly string[] = [
  "FLOOD_FUSE", "RATE_LIMITED_SOURCE", "RATE_LIMITED_GLOBAL", "QUEUE_FULL", "CONNECTION_LIMIT", "OVERSIZE", "FRAMING_ERROR", "RECORD_FAILED",
];

/** The most outcome chips one source row shows; the rest is "+N more". */
export const OUTCOME_CHIPS_SHOWN = 6;

export const NOT_MEASURED_VERDICT = "Not measured";

export type OutcomeShape = "RECORDED" | "FRAMES_NO_EVENT" | "NO_FRAMES" | "NOT_MEASURED";

export interface OutcomeChip {
  readonly word: string;
  readonly count: number;
  readonly text: string;
  /** The sentence of the word, for the title. */
  readonly title: string;
}

export interface OutcomeWindowMeta {
  readonly shape: OutcomeShape;
  /** One sentence built from closed words only. */
  readonly verdict: string;
  /** Why the verdict is "Not measured"; `null` for every measured shape. */
  readonly notMeasuredReason: string | null;
  readonly chips: readonly OutcomeChip[];
  readonly more: number;
  readonly days: number | null;
  readonly newestHourCounted: string | null;
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function dayWord(days: number): string {
  return `${days} ${days === 1 ? "day" : "days"}`;
}

const NOT_MEASURED: OutcomeWindowMeta = {
  shape: "NOT_MEASURED",
  verdict: NOT_MEASURED_VERDICT,
  notMeasuredReason: "The stored counters could not be read for this source.",
  chips: [],
  more: 0,
  days: null,
  newestHourCounted: null,
};

/**
 * The verdict of one source over the stored counters of its lookback. A null or malformed window is "Not measured", never zeros; a
 * window with no stored flush heartbeat (`measured` false) is "Not measured" as well, because nothing was recorded.
 */
export function describeOutcomeWindow(
  outcomes: EventTriggerStatusOutcomeWindow | null | undefined,
  fallbackDays?: number | null,
): OutcomeWindowMeta {
  if (outcomes == null || typeof outcomes !== "object" || typeof outcomes.measured !== "boolean"
    || outcomes.counts == null || typeof outcomes.counts !== "object" || Array.isArray(outcomes.counts)) {
    return NOT_MEASURED;
  }
  const days = isCount(outcomes.days) && outcomes.days >= 1 ? outcomes.days : (isCount(fallbackDays) && fallbackDays >= 1 ? fallbackDays : null);
  const newest = typeof outcomes.newestHourCounted === "string" ? outcomes.newestHourCounted : null;
  if (!outcomes.measured) {
    return {
      ...NOT_MEASURED,
      notMeasuredReason: days === null
        ? "No receiver flush was stored in the lookback, so nothing was counted."
        : `No receiver flush was stored in the last ${dayWord(days)}, so nothing was counted.`,
      days,
    };
  }
  const entries = Object.entries(outcomes.counts)
    .filter((entry): entry is [string, number] => isCount(entry[1]) && entry[1] > 0)
    .sort(([wa, a], [wb, b]) => b - a || wa.localeCompare(wb));
  const chips: OutcomeChip[] = entries.slice(0, OUTCOME_CHIPS_SHOWN).map(([word, count]) => ({
    word, count, text: `${word}: ${count.toLocaleString("en-US")}`, title: describeOutcomeWord(word),
  }));
  const more = Math.max(0, entries.length - OUTCOME_CHIPS_SHOWN);
  const accepted = isCount(outcomes.counts.ACCEPTED) ? outcomes.counts.ACCEPTED : 0;
  const others = entries.filter(([word]) => word !== "ACCEPTED");
  const otherTotal = others.reduce((sum, [, count]) => sum + count, 0);
  const base = { notMeasuredReason: null, chips, more, days, newestHourCounted: newest } as const;
  if (accepted > 0) {
    return { ...base, shape: "RECORDED", verdict: `${accepted.toLocaleString("en-US")} ${accepted === 1 ? "event" : "events"} recorded` };
  }
  if (others.length > 0) {
    const [word, count] = others[0];
    const lead = count * 2 > otherTotal ? "most were" : "the largest group was";
    return { ...base, shape: "FRAMES_NO_EVENT", verdict: `Frames arrived but none became an event: ${lead} ${describeOutcomeWord(word)}` };
  }
  return {
    ...base,
    shape: "NO_FRAMES",
    verdict: `No frame from this source was counted in the last ${days === null ? "lookback" : dayWord(days)} (the exporter is not sending, or sends from an address that is not enrolled; unenrolled senders are counted in the traffic card)`,
  };
}

/** True when the window shows an identity problem and no dropped or lost frame: the degraded sentence then names identity alone. */
export function isIdentityOnlyWindow(outcomes: EventTriggerStatusOutcomeWindow | null | undefined): boolean {
  if (outcomes == null || typeof outcomes.counts !== "object" || outcomes.counts == null) {
    return false;
  }
  const count = (word: string) => (isCount(outcomes.counts[word]) ? outcomes.counts[word] : 0);
  return count("VENDOR_MISMATCH") + count("NOT_EVALUABLE") > 0 && LOSS_WORDS.every((word) => count(word) === 0);
}
