/**
 * Script Execution settings client (V310): how many days a run's captured output is kept.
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
  /** Present on a PUT answer: false when the value equalled the stored one and nothing was written. */
  readonly changed?: boolean;
}

export function getScriptSettings(): Promise<ScriptSettings> {
  return call<ScriptSettings>("/api/v2/scripts/settings", "GET");
}

export function setScriptOutputRetentionDays(days: number): Promise<ScriptSettings> {
  return call<ScriptSettings>("/api/v2/scripts/settings", "PUT", { output_retention_days: days });
}

/** True for a whole number inside the range the server allows; the server decides again. */
export function isAllowedRetentionDays(value: number, min: number, max: number): boolean {
  return Number.isInteger(value) && value >= min && value <= max;
}
