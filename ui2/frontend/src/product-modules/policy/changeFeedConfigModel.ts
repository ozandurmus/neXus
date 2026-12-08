import type { ChangeFeedAutomaticRead, ChangeFeedEvent, ChangeFeedReadRow } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { PRODUCT_NAME } from "../../brand/product";

/**
 * The words of the change feed's device-configuration source and its "last successful read per device" block
 * (PO priority 4, firewall change tracking). Pure: the time is passed in, nothing is read from the clock here.
 *
 * Two rules the words keep: a configuration change is only ever "detected between two collections" (the time is
 * when the product read it, not when it was changed, and no actor is stored), and an unread or stale device is
 * named, never shown as "no changes" -- UNKNOWN stays UNKNOWN.
 */

/** The source id the server reports for stored configuration deviation. */
export const CONFIG_SOURCE = "config_deviation";

/** What the server uses when it does not send the threshold (the daily configuration refresh runs at 00:00). */
export const STALE_AFTER_HOURS_DEFAULT = 48;

/** Devices listed before "+N more"; the server caps the same list, this is the client's own bound. */
export const READ_ROWS_SHOWN = 12;

export const DETECTED_BETWEEN_COLLECTIONS =
  `Detected between two collections: the time is when ${PRODUCT_NAME} read the configuration, not when it was changed, and no actor is stored. `
  + "Section names and entry counts only; no configuration value is shown.";

/** A stored section line (`section X added`, `section Z: entries 12 -> 14`) is already words; this only names its direction. */
export function sectionLineWord(op: ChangeFeedEvent["diff"][number]["op"]): "added" | "removed" | "changed" {
  return op === "+" ? "added" : op === "-" ? "removed" : "changed";
}

/** An age of evidence in words: "just now", "12 min ago", "5 h ago", "3 days ago". A time in the future is UNKNOWN, not zero. */
export function ageWords(iso: string | null, nowMs: number): string {
  if (!iso) return "UNKNOWN";
  const then = Date.parse(iso);
  if (Number.isNaN(then) || then > nowMs + 60_000) return "UNKNOWN";
  const minutes = Math.max(0, Math.floor((nowMs - then) / 60_000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 72) return `${hours} h ago`;
  return `${Math.floor(hours / 24)} days ago`;
}

/** The staleness threshold as it is said in the sentence: "2 days" for 48 h, "36 h" otherwise. */
export function thresholdWords(hours: number): string {
  return hours >= 24 && hours % 24 === 0 ? `${hours / 24} day${hours === 24 ? "" : "s"}` : `${hours} h`;
}

/** True when the newest read is older than the threshold. A missing or unreadable time is not "fresh". */
export function isStale(newestReadAt: string | null, nowMs: number, staleAfterHours: number): boolean {
  if (!newestReadAt) return false;
  const then = Date.parse(newestReadAt);
  if (Number.isNaN(then)) return false;
  return nowMs - then > staleAfterHours * 3600_000;
}

export type ReadTone = "neutral" | "warn" | "bad" | "unknown";

export interface ReadWords {
  /** The state in words: "read 3 h ago", "last collection failed; newest good read 2 days ago", "never read". */
  readonly text: string;
  /** Set when changes since the newest read may be missing; says why, with the threshold. */
  readonly flag: string | null;
  readonly tone: ReadTone;
}

/** One device's last successful read in words, with the stale flag. The age is the age of the evidence (its read time). */
export function readWords(row: Pick<ChangeFeedReadRow, "state" | "newest_read_at">, nowMs: number, staleAfterHours: number = STALE_AFTER_HOURS_DEFAULT): ReadWords {
  const limit = thresholdWords(staleAfterHours);
  if (row.state === "NEVER_READ" || !row.newest_read_at) {
    return { text: "never read", flag: "changes may be missing: no configuration read is stored for this device", tone: "unknown" };
  }
  const age = ageWords(row.newest_read_at, nowMs);
  const stale = isStale(row.newest_read_at, nowMs, staleAfterHours);
  const flag = stale ? `changes since may be missing: the newest read is older than ${limit}` : age === "UNKNOWN" ? "the age of the newest read is UNKNOWN" : null;
  if (row.state === "LAST_READ_FAILED") {
    return { text: `last collection failed; newest good read ${age}`, flag, tone: "bad" };
  }
  if (row.state !== "READ") return { text: `read state ${row.state}; newest read ${age}`, flag, tone: "unknown" };
  return { text: `read ${age}`, flag, tone: stale ? "warn" : age === "UNKNOWN" ? "unknown" : "neutral" };
}

/**
 * The counts line over every device the block covers, each saying what it counts. "Stale" counts devices whose newest
 * read is older than the threshold; it can overlap with the failed ones.
 */
export function countsLine(counts: { readonly read: number; readonly last_read_failed: number; readonly never_read: number; readonly stale: number } | null, total: number, staleAfterHours: number): string {
  if (!counts) return `${total} device${total === 1 ? "" : "s"}; the per-device read state is UNKNOWN`;
  return `${total} device${total === 1 ? "" : "s"}: ${counts.read} with a good last read, ${counts.last_read_failed} with a failed last collection, `
    + `${counts.never_read} never read; ${counts.stale} with a newest read older than ${thresholdWords(staleAfterHours)}`;
}

/** What the block can and cannot say about failed reads, when the server could not look. */
export function failedReadsNote(failedReads: string | undefined): string | null {
  if (failedReads === "UNAVAILABLE") return "Whether a collection failed is UNKNOWN: the job records were unavailable, so failed collections are not shown.";
  if (failedReads === "CAPPED") return "The job records were capped: a failed collection may be missing from this list.";
  return null;
}

/** Raw machine words the feed text may carry, in operator words (the raw token stays in the data, never on screen). */
const TOKEN_WORDS: Readonly<Record<string, string>> = {
  NOT_READY: "not ready", READY: "ready", COMPLETED: "completed", FAILED: "failed", DEVICE_LOCAL: "device clock",
  CHANGED_ONLY: "changed only", FULL: "full",
};
export function plainTokens(text: string): string {
  return text.replace(/\b(NOT_READY|READY|COMPLETED|FAILED|DEVICE_LOCAL|CHANGED_ONLY|FULL)\b/g, (t) => TOKEN_WORDS[t] ?? t)
    .replace(/\bjob type [a-z0-9_]+\s*·?\s*/g, "").replace(/\bdiscovery_run target\b/g, "discovery run");
}

/** A collection that stored only part of the snapshot carries an internal reason line; operators get a sentence, the line stays behind a disclosure. */
export const PARTIAL_READ_WORDS = "Partial read: the management server returned an incomplete page.";
export function isPartialSnapshot(text: string | null | undefined): boolean {
  return Boolean(text && text.includes("PARTIAL_SNAPSHOT"));
}

/** The "+N more" line past the shown rows. */
export function moreWords(more: number): string | null {
  return more > 0 ? `+${more} more` : null;
}

/** The deep link of a policy event: the rule in Policy > Changes when the event carries a rule id, else the policy. */
export function policyLink(links: Pick<ChangeFeedEvent["links"], "policy_id" | "rule_id">): { readonly href: string; readonly word: string } | null {
  const policy = usable(links.policy_id);
  if (!policy) return null;
  const rule = usable(links.rule_id);
  if (rule) return { href: `?screen=policy&policy_id=${encodeURIComponent(policy)}&rule=${encodeURIComponent(rule)}`, word: "Rule history" };
  return { href: `?screen=policy&policy_id=${encodeURIComponent(policy)}`, word: "Policy history" };
}

/** The server stringifies a missing id as "null" on one path; that is no id. */
function usable(id: string | null | undefined): string | null {
  return id && id !== "null" ? id : null;
}

/** The words of one scheduled read family (PO priority 4: when is the next automatic read, and is its schedule on). */
export interface AutomaticReadWords {
  /** On, Off, Locked or Unknown. */
  readonly state: string;
  readonly tone: "neutral" | "warn" | "unknown";
  /** The sentence after the label: a window only when the schedule will run; otherwise why nothing is promised. */
  readonly text: string;
  /** What the policy read does at that window ("Check Point FULL, Palo Alto FULL"), only when the schedule will run. */
  readonly reads: string | null;
}

const MODE_VENDORS = [["check_point", "Check Point"], ["palo_alto", "Palo Alto"]] as const;

/**
 * One item in words. A time is written only for a family that is ON and will run; off or locked says nothing is read on a
 * schedule, and an unreadable switch says its state is unknown (never a time, never "On"). Pure: no clock is read.
 */
export function automaticReadWords(item: Pick<ChangeFeedAutomaticRead, "state" | "will_run" | "next_window_at" | "next_window_reads">): AutomaticReadWords {
  if (item.state === "OFF") return { state: "Off", tone: "warn", text: "switched off: nothing is read on a schedule", reads: null };
  if (item.state === "LOCKED") return { state: "Locked", tone: "warn", text: "switched off by the deployment: nothing is read on a schedule", reads: null };
  if (item.state !== "ON" || item.will_run !== true) return { state: "Unknown", tone: "unknown", text: "schedule state unknown", reads: null };
  const reads = MODE_VENDORS.flatMap(([key, name]) => (item.next_window_reads?.[key] ? [`${name} ${item.next_window_reads[key]}`] : []));
  return {
    state: "On", tone: "neutral",
    text: item.next_window_at ? `next window ${formatStamp(item.next_window_at)}` : "next window UNKNOWN",
    reads: reads.length > 0 ? `next window reads: ${reads.join(", ")}` : null,
  };
}
