import { call as apiCall } from "../../auth/apiClient";

/**
 * The rule object usage ledger's settings: the upload limits (rows and decompressed bytes per file) and the two retention windows
 * (observed value sets, removed rules and members) and the three evidence thresholds (unattributable-row tolerance, value-set cap,
 * minimum days of I14); PO rule 2026-12-02 "configurable, not constant". Client of `/api/v2/policy/rule-usage-ledger-settings`; the field names are the server's own. The route is global
 * (not per policy), so its path carries no policy id.
 */
const PATH = "/api/v2/policy/rule-usage-ledger-settings";

export interface LedgerLimitsDefaults {
  readonly max_rows: number; readonly max_bytes: number; readonly max_compressed_bytes: number;
  /** Default of the observed value-set window (90 days). */
  readonly value_set_retention_days: number;
  /** Default of the removed rule and member window (400 days). */
  readonly removal_retention_days: number;
  /** Defaults of the evidence thresholds (0 = any unattributable row, 200 ranges, 30 days); absent from a server that predates them. */
  readonly unattributable_tolerance_bp?: number; readonly value_set_max_entries?: number; readonly min_value_set_days?: number;
}
export interface LedgerLimitsBounds {
  readonly min_rows: number; readonly max_rows: number; readonly min_bytes: number; readonly max_bytes: number;
  readonly min_value_set_retention_days: number; readonly max_value_set_retention_days: number;
  readonly min_removal_retention_days: number; readonly max_removal_retention_days: number;
  readonly min_unattributable_tolerance_bp?: number; readonly max_unattributable_tolerance_bp?: number;
  readonly min_value_set_max_entries?: number; readonly max_value_set_max_entries?: number;
  readonly min_min_value_set_days?: number; readonly max_min_value_set_days?: number;
}

export interface LedgerSettings {
  readonly max_rows: number;
  readonly max_bytes: number;
  /** A quarter of `max_bytes`; derived by the server, never set. */
  readonly max_compressed_bytes: number;
  /** The two fixed per-file caps (distinct rule/value combinations, distinct gateway values): read-only, listed in `fixed`; absent from an older server. */
  readonly max_aggregates?: number; readonly max_gateway_values?: number;
  readonly fixed?: Readonly<Record<string, boolean>>;
  /** `DEFAULT` while both stored limits equal the defaults, else `SETTING`. */
  readonly source: "DEFAULT" | "SETTING";
  /** Days an observed value set is kept (tuple-derived traffic metadata; at most 90, the PO's ceiling). */
  readonly value_set_retention_days: number;
  /** Days the usage, coverage and registry rows of a removed rule or member are kept after removal. */
  readonly removal_retention_days: number;
  /** `DEFAULT` while both stored windows equal the defaults, else `SETTING`. */
  readonly retention_source: "DEFAULT" | "SETTING";
  /** The share of an upload's rows no rule could be attributed to, above which its gateways read DEGRADED: basis points = hundredths of a percent. */
  readonly unattributable_tolerance_bp?: number;
  /** The most ranges one rule, cell and day keeps in an observed value set; over it the cell is too diverse. */
  readonly value_set_max_entries?: number;
  /** The covered days of observed values Observed narrower (I14) needs before it proposes. */
  readonly min_value_set_days?: number;
  /** `DEFAULT` while all three evidence thresholds equal the defaults, else `SETTING`. */
  readonly evidence_source?: "DEFAULT" | "SETTING";
  readonly defaults: LedgerLimitsDefaults;
  readonly bounds: LedgerLimitsBounds;
  readonly updated_at: string | null;
  /** Whether the caller may change the limits (security_admin, not the masked persona). */
  readonly can_set: boolean;
  /** Present when the row limit is above the default: a plain sentence about the wall-time budget. A warning never refuses. */
  readonly warning?: string;
  /** Present on a write that lowered a retention window: the next hourly pass deletes older rows and that cannot be undone. A warning never refuses. */
  readonly retention_warning?: string;
  /** Present while the minimum days exceed the retention window, and on a write that raised the tolerance or lowered the cap: a plain sentence. */
  readonly evidence_warning?: string;
  /** Present on a write: whether anything changed (the same values are a no-op). */
  readonly changed?: boolean;
}

export const getLedgerSettings = () => apiCall<LedgerSettings>(PATH, "GET");

/** The keys a write may carry: any subset of the two limits, the two retention windows and the three evidence thresholds. */
export interface LedgerSettingsChange {
  readonly max_rows?: number; readonly max_bytes?: number;
  readonly value_set_retention_days?: number; readonly removal_retention_days?: number;
  readonly unattributable_tolerance_bp?: number; readonly value_set_max_entries?: number; readonly min_value_set_days?: number;
}

/** Sets any subset of the limits, the retention windows and the evidence thresholds; a key that is left out keeps its stored value. */
export const putLedgerSettings = (change: LedgerSettingsChange) => apiCall<LedgerSettings>(PATH, "PUT", change);

/** The server's refusal words (`CODE: sentence`), or the given fallback when the failure carries none. */
export function ledgerSettingsFailure(error: unknown, fallback: string): string {
  const body = (error as { body?: { error?: unknown } } | null)?.body;
  const text = typeof body?.error === "string" ? body.error : "";
  return text.includes(": ") ? text.slice(text.indexOf(": ") + 2) : text || fallback;
}
