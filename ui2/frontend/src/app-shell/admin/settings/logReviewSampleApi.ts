import { apiCall } from "../../../auth/adminApi";
import type { LogFinding, LogScenarioCard } from "../../../auth/adminApi";

/**
 * The review sample of the log detection shadow period (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6):
 * the client of `/api/v2/log-findings/review-samples`. The field names are the server's own. A label is one of four words and
 * nothing else is sent; the labeller is the signed-in actor, so no name travels. The targets are PROVISIONAL.
 */
export const LABEL_WORDS = ["ACTIONABLE", "INFORMATIVE", "NOISE", "CANNOT_TELL"] as const;
export type ReviewLabel = (typeof LABEL_WORDS)[number];
export type ReviewStratum = "TOP_DECILE" | "RANDOM" | "BOTTOM_HALF";
export type TargetStatus = "MET" | "NOT_MET" | "NOT_EVALUABLE";

export interface ReviewSampleSummary {
  readonly sample_id: string;
  readonly period_from: string;
  readonly period_to: string;
  readonly seed: number;
  readonly ordering_rule: string;
  /** What the ordering key is, in words (a layer A finding has no score). */
  readonly ordering_rule_note: string;
  readonly pool_size: number;
  readonly pool_counts: string;
  readonly item_count: number;
  readonly asked: Readonly<Record<ReviewStratum, number>>;
  /** Items per stratum; absent on the list. */
  readonly drawn?: Readonly<Record<ReviewStratum, number>>;
  /** Which stratum could not be filled, in words; null when all three were. */
  readonly shortfall_note: string | null;
  readonly created_by_actor_fingerprint: string;
  readonly created_at: string;
}

export interface ReviewSampleListAnswer {
  readonly samples: readonly ReviewSampleSummary[];
  readonly counts: string;
  readonly may_draw: boolean;
  readonly may_label: boolean;
}

/** The masked finding summary of an item (the keys of the findings list); null when the finding is no longer stored. */
export type ReviewFindingSummary = Pick<LogFinding, "finding_id" | "device_id" | "source_key" | "layer" | "rule_id" | "kind" | "marker_id"
  | "window_day" | "severity" | "score" | "provenance">;

export interface ReviewSampleItem {
  readonly finding_id: string;
  readonly stratum: ReviewStratum;
  readonly rank_in_stratum: number;
  readonly key_value: number;
  readonly finding: ReviewFindingSummary | null;
  /** `STORED` or `NOT_STORED` (the retention pass removed it). */
  readonly finding_state: string;
  readonly labelled_by_count: number;
  readonly labelled_by: readonly string[];
  readonly i_labelled: boolean;
  readonly my_label: ReviewLabel | null;
  /** The other labeller's label; null until the caller has labelled this item. */
  readonly other_label: ReviewLabel | null;
}

export interface ReviewLabeller {
  readonly ref: string;
  readonly is_you: boolean;
  readonly labelled: number;
  readonly of: number;
  /** "12 of 100 labelled". */
  readonly progress: string;
}

export interface ReviewSampleAnswer {
  readonly sample: ReviewSampleSummary;
  readonly labellers: readonly ReviewLabeller[];
  readonly items: readonly ReviewSampleItem[];
  readonly counts: string;
  readonly may_draw: boolean;
  readonly may_label: boolean;
}

/** A share; `value` is null and `state` UNKNOWN when its denominator is 0. */
export interface ReviewShare {
  readonly value: number | null;
  readonly state: "KNOWN" | "UNKNOWN";
  readonly numerator: number;
  readonly denominator: number;
  /** What the figure counts. */
  readonly counts: string;
}

export interface ReviewSeverityShare {
  readonly severity: string;
  readonly items: number;
  readonly labelled: number;
  readonly per_label: Readonly<Record<ReviewLabel, number>>;
  readonly actionable_share: ReviewShare;
  readonly useful_share: ReviewShare;
}

export interface ReviewGroupResult {
  readonly ref: string;
  readonly labelled: number;
  readonly per_label: Readonly<Record<ReviewLabel, number>>;
  readonly precision_proxy: ReviewShare;
  readonly by_severity: readonly ReviewSeverityShare[];
}

export interface ReviewAgreement extends ReviewShare {
  readonly items_both_labelled: number;
  readonly same_word: number;
  readonly reason: string | null;
}

export interface ReviewTarget {
  readonly id: string;
  readonly target: string;
  readonly provisional: boolean;
  readonly threshold: number;
  readonly status: TargetStatus;
  readonly reason: string | null;
  readonly observed: ReviewShare;
}

export interface ReviewSampleResultAnswer {
  readonly items: number;
  readonly labellers: number;
  readonly status: string;
  readonly counts: string;
  readonly labelling_state: "NOT_STARTED" | "IN_PROGRESS" | "COMPLETE";
  readonly per_labeller: readonly ReviewGroupResult[];
  readonly together: ReviewGroupResult;
  readonly agreement: ReviewAgreement;
  readonly targets: readonly ReviewTarget[];
  readonly sample: ReviewSampleSummary;
  readonly your_ref: string | null;
  readonly independence_note: string;
}

/** The detail route's answer: the finding and the scenario cards of its device-day, masked for aiview. */
export interface ReviewFindingDetail {
  readonly finding: LogFinding;
  readonly cards?: readonly LogScenarioCard[];
  readonly cards_complete?: boolean;
}

const BASE = "/api/v2/log-findings/review-samples";

export const listReviewSamples = () => apiCall<ReviewSampleListAnswer>(BASE, "GET");
export const getReviewSample = (sampleId: string) => apiCall<ReviewSampleAnswer>(`${BASE}/${encodeURIComponent(sampleId)}`, "GET");
export const getReviewSampleResult = (sampleId: string) => apiCall<ReviewSampleResultAnswer>(`${BASE}/${encodeURIComponent(sampleId)}/result`, "GET");
export const getReviewFinding = (findingId: string) => apiCall<ReviewFindingDetail>(`/api/v2/log-findings/${encodeURIComponent(findingId)}`, "GET");

/** Draws a sample; with no period the server takes the 28 days that end yesterday. */
export const drawReviewSample = (body: { readonly period_from?: string; readonly period_to?: string; readonly seed?: number }) =>
  apiCall<{ readonly sample: ReviewSampleSummary }>(BASE, "POST", body);

/** Your own label of one item: a finding id and one of four words, nothing else. */
export const labelReviewItem = (sampleId: string, findingId: string, label: ReviewLabel) =>
  apiCall<{ readonly finding_id: string; readonly label: ReviewLabel; readonly outcome: string }>(
    `${BASE}/${encodeURIComponent(sampleId)}/label`, "PUT", { finding_id: findingId, label });
