import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { ruleLabelParts } from "./ruleLabel";
import { isZeroHit, zeroHitLastHitWords, zeroHitSentence } from "./policyZeroHitWords";

/**
 * The queue columns of Part R section 2.2: hit count and last hit (Expired and Broad), install-on (Expired) and comment preview
 * (Disabled), read from the counter the server stores with the insight. Values are the manager's own, unchanged; a missing
 * value is said in words ("no counter returned", UNKNOWN), never printed as a blank or a zero.
 */
type Counter = Readonly<Record<string, unknown>>;

export const NO_COUNTER_RETURNED = "no counter returned";
export const INSTALL_ON_UNKNOWN = "UNKNOWN";

export interface QueueHitFacts {
  /** The count as the manager reported it, or "no counter returned". */
  readonly hits: string;
  /** The last-hit date, "no last-hit date returned" when the counter came without one, "no counter returned" when there was no counter;
   * a zero-hit counter says since when the policy's counters count. */
  readonly lastHit: string;
  readonly returned: boolean;
  /** The sentence of a zero-hit rule with no last-hit date; null for every other counter. */
  readonly zeroHit: string | null;
  readonly source: string;
  readonly collected: string;
}

export function queueHitFacts(counter: Counter | undefined, oldestFirstHit?: string): QueueHitFacts {
  const c = counter ?? {};
  const returned = typeof c.hits === "number";
  const zero = isZeroHit(c.hits, c.lastHit);
  const lastHit = typeof c.lastHit === "string" && c.lastHit ? formatStamp(c.lastHit) : zero ? zeroHitLastHitWords(oldestFirstHit) : returned ? "no last-hit date returned" : NO_COUNTER_RETURNED;
  return {
    hits: returned ? formatCount(c.hits as number) : NO_COUNTER_RETURNED,
    lastHit,
    returned,
    zeroHit: zero ? zeroHitSentence(oldestFirstHit) : null,
    source: c.hitSource === "mds" ? "Management server counter" : c.hitSource === "device" ? "Firewall counters, summed over the targets" : "Source not recorded",
    collected: typeof c.hitsCollectedAt === "string" && c.hitsCollectedAt ? formatStamp(c.hitsCollectedAt) : "collection time not recorded",
  };
}

/** The install-on names of an I9 counter, or the one word UNKNOWN when it is absent, empty or holds no readable name. */
export function installOnNames(counter: Counter | undefined): string[] {
  const raw = counter?.installOn;
  if (!Array.isArray(raw) || raw.length === 0) return [INSTALL_ON_UNKNOWN];
  return raw.map(entry => {
    if (typeof entry === "string") return entry || INSTALL_ON_UNKNOWN;
    if (entry && typeof entry === "object" && typeof (entry as { name?: unknown }).name === "string" && (entry as { name: string }).name) return (entry as { name: string }).name;
    return INSTALL_ON_UNKNOWN;
  });
}

export interface CommentPreview {
  /** The comment as the screen prints it, or null when the rule has none. */
  readonly short: string | null;
  /** The full stored text for the tooltip. */
  readonly full: string | null;
}

/** The comment of a Disabled row: shortened by the one rule label rules, the whole stored text in the tooltip. */
export function commentPreview(counter: Counter | undefined): CommentPreview {
  const text = typeof counter?.commentPreview === "string" ? counter.commentPreview.trim() : "";
  if (!text) return { short: null, full: null };
  const parts = ruleLabelParts(null, null, text);
  return { short: parts.short, full: parts.full };
}
