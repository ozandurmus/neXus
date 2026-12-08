import type { Tone } from "../../../ui-kit/tone";
import type { ReviewLabel, ReviewShare, ReviewStratum, TargetStatus } from "./logReviewSampleApi";

/** The words and small readings of the review sample card: pure, no fetch, no clock. UNKNOWN is shown as UNKNOWN. */

export const STRATUM_WORDS: Readonly<Record<ReviewStratum, string>> = {
  TOP_DECILE: "Top score decile",
  RANDOM: "Uniform at random",
  BOTTOM_HALF: "Bottom half",
};

export const LABEL_HELP: Readonly<Record<ReviewLabel, string>> = {
  ACTIONABLE: "An operator should have seen it",
  INFORMATIVE: "True, no action",
  NOISE: "Not worth an operator's time",
  CANNOT_TELL: "The evidence does not say",
};

export const LABEL_TONE: Readonly<Record<ReviewLabel, Tone>> = {
  ACTIONABLE: "ok",
  INFORMATIVE: "neutral",
  NOISE: "warn",
  CANNOT_TELL: "unknown",
};

export const TARGET_TONE: Readonly<Record<TargetStatus, Tone>> = { MET: "ok", NOT_MET: "bad", NOT_EVALUABLE: "unknown" };

export const TARGET_REASON_WORDS: Readonly<Record<string, string>> = {
  FEWER_THAN_2_LABELLERS: "fewer than two labellers have labelled",
  NO_CRITICAL_ITEM: "the sample holds no CRITICAL item",
  NO_ATTENTION_ITEM: "the sample holds no ATTENTION item",
  NO_READABLE_LABEL: "every label there is CANNOT_TELL, or none is given yet",
  NO_ITEM_LABELLED_BY_BOTH: "no item has been labelled by both labellers",
};

/** A share as a percentage, or UNKNOWN (never 0 or 100 %) when the server says it has no denominator. */
export function shareWord(share: ReviewShare): string {
  if (share.state === "UNKNOWN" || share.value === null) return "UNKNOWN";
  const pct = Math.round(share.value * 1000) / 10;
  return `${pct}% (${share.numerator} of ${share.denominator})`;
}

export function targetReasonWord(reason: string | null): string | null {
  if (!reason) return null;
  return TARGET_REASON_WORDS[reason] ?? reason;
}

/** "Labeller 2" for `LABELLER_2`; the server names labellers by ref only. */
export function labellerWord(ref: string, isYou: boolean): string {
  const n = ref.replace(/^LABELLER_/, "");
  return isYou ? `You (labeller ${n})` : `Labeller ${n}`;
}

/** The period of a sample as one line. */
export function periodWord(from: string, to: string): string {
  return `${from} to ${to} (device-local days)`;
}

/** The first item the caller has not labelled yet, after `afterId` when given; null when all are labelled. */
export function nextUnlabelled(items: readonly { readonly finding_id: string; readonly i_labelled: boolean }[], afterId: string | null): string | null {
  const start = afterId ? items.findIndex((i) => i.finding_id === afterId) + 1 : 0;
  for (let k = 0; k < items.length; k++) {
    const item = items[(start + k) % items.length];
    if (!item.i_labelled) return item.finding_id;
  }
  return null;
}
