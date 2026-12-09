/**
 * Script Execution settings client (V338, V369): how many days a run's captured output is kept, the scheduler catch-up
 * window and the timeout a new script starts with.
 * `GET /api/v2/scripts/settings` is readable by whoever reads scripts; `PUT` is security_admin only (script_write).
 * Kept out of `api.ts` on purpose (ui2/MODULE_MAP.yaml: the operations client is not grown for one setting).
 */
import { call } from "../../auth/apiClient";

export interface ScriptSettings {
  /** The days a run's output is kept, as the server applies them now. */
  readonly output_retention_days: number;
  /** The contract default (SCRIPT_EXECUTION_CONTRACT.md section 4 item 3). */
  readonly default_output_retention_days: number;
  readonly min_output_retention_days: number;
  readonly max_output_retention_days: number;
  /** False when the server could not read the stored value and shows the default. */
  readonly stored: boolean;
  readonly updated_at: string | null;
  /**
   * The scheduler catch-up window in seconds (contract section 3.4): a missed scheduled run younger than this is still
   * started, an older one is dropped, never replayed. Optional: a server older than V369 does not report it.
   */
  readonly catch_up_window_seconds?: number;
  readonly default_catch_up_window_seconds?: number;
  readonly min_catch_up_window_seconds?: number;
  /** The contract value: an operator can only shorten the window, never exceed this. */
  readonly max_catch_up_window_seconds?: number;
  /** The timeout in seconds a new script starts with (contract section 2). */
  readonly default_timeout_seconds?: number;
  readonly shipped_default_timeout_seconds?: number;
  readonly min_default_timeout_seconds?: number;
  readonly max_default_timeout_seconds?: number;
  /** Present on a PUT answer: false when the value equalled the stored one and nothing was written. */
  readonly changed?: boolean;
}

export function getScriptSettings(): Promise<ScriptSettings> {
  return call<ScriptSettings>("/api/v2/scripts/settings", "GET");
}

/** The keys a PUT may carry: any subset, at least one; the server validates the whole body. */
export interface ScriptSettingsPatch {
  readonly output_retention_days?: number;
  readonly catch_up_window_seconds?: number;
  readonly default_timeout_seconds?: number;
}

export function setScriptSettings(patch: ScriptSettingsPatch): Promise<ScriptSettings> {
  return call<ScriptSettings>("/api/v2/scripts/settings", "PUT", patch);
}

export function setScriptOutputRetentionDays(days: number): Promise<ScriptSettings> {
  return setScriptSettings({ output_retention_days: days });
}

/** True for a whole number inside the range the server allows; the server decides again. */
export function isAllowedRetentionDays(value: number, min: number, max: number): boolean {
  return Number.isInteger(value) && value >= min && value <= max;
}

/** The same check for the run timing values (seconds). */
export const isAllowedSeconds = isAllowedRetentionDays;

/** The two run timing values as the server reports them, or `null` when this server does not report them. */
export function runTiming(settings: ScriptSettings): {
  readonly catchUp: number;
  readonly catchUpDefault: number;
  readonly catchUpMin: number;
  readonly catchUpMax: number;
  readonly timeout: number;
  readonly timeoutDefault: number;
  readonly timeoutMin: number;
  readonly timeoutMax: number;
} | null {
  const n = (v: number | undefined): v is number => typeof v === "number" && Number.isFinite(v);
  if (
    !n(settings.catch_up_window_seconds) ||
    !n(settings.default_timeout_seconds)
  ) {
    return null;
  }
  return {
    catchUp: settings.catch_up_window_seconds,
    catchUpDefault: n(settings.default_catch_up_window_seconds) ? settings.default_catch_up_window_seconds : 3600,
    catchUpMin: n(settings.min_catch_up_window_seconds) ? settings.min_catch_up_window_seconds : 60,
    catchUpMax: n(settings.max_catch_up_window_seconds) ? settings.max_catch_up_window_seconds : 3600,
    timeout: settings.default_timeout_seconds,
    timeoutDefault: n(settings.shipped_default_timeout_seconds) ? settings.shipped_default_timeout_seconds : 300,
    timeoutMin: n(settings.min_default_timeout_seconds) ? settings.min_default_timeout_seconds : 30,
    timeoutMax: n(settings.max_default_timeout_seconds) ? settings.max_default_timeout_seconds : 3600,
  };
}
