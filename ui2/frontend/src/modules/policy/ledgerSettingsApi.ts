import { call as apiCall } from "../../auth/apiClient";

/**
 * The rule object usage ledger's upload limit settings (rows and decompressed bytes per file; PO rule 2026-12-02 "configurable,
 * not constant"). Client of `/api/v2/policy/rule-usage-ledger-settings`; the field names are the server's own. The route is global
 * (not per policy), so its path carries no policy id.
 */
const PATH = "/api/v2/policy/rule-usage-ledger-settings";

export interface LedgerLimitsDefaults { readonly max_rows: number; readonly max_bytes: number; readonly max_compressed_bytes: number }
export interface LedgerLimitsBounds { readonly min_rows: number; readonly max_rows: number; readonly min_bytes: number; readonly max_bytes: number }

export interface LedgerSettings {
  readonly max_rows: number;
  readonly max_bytes: number;
  /** A quarter of `max_bytes`; derived by the server, never set. */
  readonly max_compressed_bytes: number;
  /** `DEFAULT` while both stored values equal the defaults, else `SETTING`. */
  readonly source: "DEFAULT" | "SETTING";
  readonly defaults: LedgerLimitsDefaults;
  readonly bounds: LedgerLimitsBounds;
  readonly updated_at: string | null;
  /** Whether the caller may change the limits (security_admin, not the masked persona). */
  readonly can_set: boolean;
  /** Present when the row limit is above the default: a plain sentence about the wall-time budget. A warning never refuses. */
  readonly warning?: string;
  /** Present on a write: whether anything changed (the same values are a no-op). */
  readonly changed?: boolean;
}

export const getLedgerSettings = () => apiCall<LedgerSettings>(PATH, "GET");

/** Sets either or both limits; a key that is left out keeps its stored value. */
export const putLedgerSettings = (limits: { readonly max_rows?: number; readonly max_bytes?: number }) =>
  apiCall<LedgerSettings>(PATH, "PUT", limits);

/** The server's refusal words (`CODE: sentence`), or the given fallback when the failure carries none. */
export function ledgerSettingsFailure(error: unknown, fallback: string): string {
  const body = (error as { body?: { error?: unknown } } | null)?.body;
  const text = typeof body?.error === "string" ? body.error : "";
  return text.includes(": ") ? text.slice(text.indexOf(": ") + 2) : text || fallback;
}
