/**
 * Policy Insights S6 client: the trend of one package over its stored collections
 * (`GET /api/v2/policy/policies/{id}/insight-counts`, the S4 read; docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md,
 * FROZEN, section 10 "S6 -- trend of one package"). Kept out of adminApi.ts on purpose. Read-only; the server sends counts, closed words
 * and collection times only (masked for the aiview role by the same projection).
 */
import { call } from "../../auth/adminApi";

/** The six card queues, in card order (the Insights tab's action queues). */
export type TrendQueue = "expired" | "disabled" | "shadowed" | "unused" | "broad" | "reorder";
export const TREND_QUEUES: readonly TrendQueue[] = ["expired", "disabled", "shadowed", "unused", "broad", "reorder"];

/** Why a count is unknown (never zero). */
export type TrendUnknownReason = "NOT_EVALUABLE_FOR_PACKAGE" | "NO_COUNTER_RETURNED" | "COUNT_NOT_STORED";
export type TrendNotCountedReason = "COLLECTION_INCOMPLETE" | "ENGINE_FAILED";
export type TrendCountStatus = "CURRENT" | "OLDER_COLLECTION" | "LAST_COLLECTION_INCOMPLETE" | "COUNT_FAILED" | "NOT_COUNTED_YET" | "NOT_COVERED";

export interface TrendThresholds { readonly unusedDays: number; readonly expiringHorizonDays: number }

export interface TrendQueueCount {
  readonly findingQueue: TrendQueue;
  /** Insights in this queue as counted at that collection; null = UNKNOWN (see `unknownReason`), never zero. */
  readonly count: number | null;
  readonly unknownReason: TrendUnknownReason | null;
}

export interface TrendSeriesBreak {
  readonly breakReason: "THRESHOLDS_CHANGED";
  readonly before: TrendThresholds;
  readonly after: TrendThresholds;
}

/** One header of the same collection counted under other thresholds: thresholds and state only, never merged into the point. */
export interface TrendOtherThresholds extends TrendThresholds {
  readonly countState: "COUNTED" | "NOT_COUNTED";
  readonly notCountedReason: TrendNotCountedReason | null;
}

export interface TrendPoint extends TrendThresholds {
  /** The collection time: the only evidence time. */
  readonly snapshotCollectedAt: string;
  readonly countState: "COUNTED" | "NOT_COUNTED";
  /** The reason word of a gap (a NOT_COUNTED collection). */
  readonly notCountedReason: TrendNotCountedReason | null;
  readonly underCurrentSettings: boolean;
  readonly seriesIndex: number;
  readonly seriesBreak: TrendSeriesBreak | null;
  /** Empty for a gap. */
  readonly queues: readonly TrendQueueCount[];
  readonly countedUnderOtherThresholds: readonly TrendOtherThresholds[];
}

export interface TrendSeries extends TrendThresholds {
  readonly seriesIndex: number;
  readonly startReason: "FIRST_COLLECTION" | "THRESHOLDS_CHANGED";
  readonly startsAt: string;
  readonly endsAt: string;
  readonly points: number;
}

export interface PackageTrend {
  readonly trendNote: string;
  readonly pointCount: number;
  readonly seriesCount: number;
  /** Oldest first. */
  readonly points: readonly TrendPoint[];
  readonly series: readonly TrendSeries[];
  /** Earlier collections beyond this page (at least this many when `earlierCapped`). */
  readonly earlierCollections: number;
  readonly earlierCapped: boolean;
  /** Headers counted under an earlier definition version of the counting rules: never joined into the points. */
  readonly earlierDefinitionVersionHeaders: number;
}

export interface InsightCountsAnswer {
  readonly policyId: string;
  readonly vendor: string | null;
  readonly supported: boolean;
  readonly countStatus: TrendCountStatus;
  readonly insightCountsNote?: string;
  readonly collectedAt?: string | null;
  readonly unusedDays?: number;
  readonly expiringHorizonDays?: number;
  readonly moreEarlier?: boolean;
  /** The `before` cursor of the next (earlier) page. */
  readonly nextBefore?: string | null;
  readonly trend?: PackageTrend;
}

/** One page of the stored counts (the newest page, or the page before `before`); the page size is the server's default. */
export const getPackageTrend = (policyId: string, before?: string | null) =>
  call<InsightCountsAnswer>(`/api/v2/policy/policies/${encodeURIComponent(policyId)}/insight-counts${before ? `?before=${encodeURIComponent(before)}` : ""}`, "GET");
