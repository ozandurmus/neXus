import type { ChangeFeedAutomaticRead } from "../auth/adminApi";
import { formatStamp } from "../ui-kit/time";

/**
 * The words of one scheduled read family, shared by the Changes screen and the Home attention list (rule 24), so both say the same
 * thing about a switched-off schedule. Lives here because `app-shell/` may not import `product-modules/` (module boundary fence).
 */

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
