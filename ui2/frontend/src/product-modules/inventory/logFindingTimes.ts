import type { LogFinding } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";

/**
 * The time line of a log finding card (design section 9; the stored columns `first_raised_at`, `updated_at`, `review_at`).
 *
 *  - "First raised" is the time the engine first wrote the finding row; the row is one per device, marker, key token and
 *    device-local day, so evidence of another day is a new finding with its own first-raised time.
 *  - "Last updated" is the time the stored finding row was last written: by the engine rewriting the evidence, or by an
 *    acknowledgement or a reopen. It is not the time of the newest log line and it is not a statement that anything was
 *    re-checked since.
 *  - The review part is printed only when the review state is not OPEN and a review time is stored. A reopen clears the
 *    review time, so a re-raised finding shows no review part; nothing is invented for a state without a time.
 *
 * A missing or unparseable value reads UNKNOWN or as it came (`formatStamp`) and never hides the other parts. Times in the
 * wrong order are printed as stored, with a note; they are never corrected.
 */
export const FINDING_TIMES_HINT =
  "First raised: when the finding was first stored. Last updated: when the stored finding was last written (the engine's evidence write, an acknowledgement or a reopen) - not the time of the newest log line. A review time is shown only while the finding is not open.";

const REVIEW_WORD: Readonly<Record<string, string>> = { ACKNOWLEDGED: "acknowledged", SUPPRESSED: "suppressed", CLOSED: "closed" };

function ms(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  return Number.isNaN(t) ? null : t;
}

export function findingTimeLine(f: LogFinding): string | null {
  if (!f) return null;
  const first = ms(f.first_raised_at);
  const updated = ms(f.updated_at);
  const reviewWord = f.review_state !== "OPEN" ? REVIEW_WORD[f.review_state] : undefined;
  const showReview = reviewWord !== undefined && !!f.review_at;
  const review = showReview ? ms(f.review_at) : null;
  let line = `First raised ${formatStamp(f.first_raised_at)} · last updated ${formatStamp(f.updated_at)}`;
  if (showReview) line += ` · ${reviewWord} ${formatStamp(f.review_at)}`;
  const outOfOrder = (first !== null && updated !== null && first > updated) || (first !== null && review !== null && review < first);
  return outOfOrder ? `${line} (times out of order)` : line;
}
