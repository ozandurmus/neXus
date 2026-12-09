import { call, type LogRareEnvelope } from "./adminApi";

// ---- Fleet log findings (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 3.4 and 9; `GET /api/v2/log-templates/fleet-findings`).
// The same new template on several devices of one vendor in one window, as one finding. Ids, vocabulary-form templates,
// counts and closed words only, never a log line; device names are pseudonyms for the aiview persona (the server masks them).

export interface LogFleetTrendDay {
  readonly day: string;
  readonly lines: number;
  readonly devices: number;
}

export interface LogFleetModelCount {
  readonly model: string;
  readonly devices: number;
}

export interface LogFleetDevice {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly model: string;
  readonly first_day: string;
}

export interface LogFleetFinding {
  readonly template_id: string;
  readonly template_text: string | null;
  readonly source_key: string;
  readonly vendor: string;
  readonly provenance: string;
  readonly template_class: string;
  readonly severity_weight: number;
  /** n: distinct devices of the vendor that first counted the template in the window. */
  readonly devices: number;
  /** N: devices of the source with enough indexed days (the rare view's cohort figure). */
  readonly cohort_devices: number;
  readonly first_day: string;
  readonly last_day: string;
  readonly lines: number | null;
  readonly trend: readonly LogFleetTrendDay[];
  readonly max_score: number | null;
  readonly models: readonly LogFleetModelCount[];
  readonly device_list: readonly LogFleetDevice[];
  readonly devices_total: number;
  readonly devices_more: number;
  readonly devices_more_text: string | null;
}

export interface LogFleetThreshold {
  readonly state: "PROVISIONAL";
  readonly min_devices: number;
  /** Where the number comes from: the contract default or a security_admin setting (V340). */
  readonly source?: "DEFAULT" | "OPERATOR";
  /** The first-seen spread in days in force (the setting; 1 is today's 24 hours). */
  readonly spread_days?: number;
  readonly window_hours: number;
  readonly scope: string;
  readonly decision: string;
  readonly revisit: string;
  readonly label: string;
  readonly window_note: string;
}

export interface LogFleetFindingsAnswer extends LogRareEnvelope {
  readonly thresholdState: "PROVISIONAL";
  readonly threshold: LogFleetThreshold;
  readonly total: number;
  readonly shown: number;
  readonly more: number;
  readonly more_text: string | null;
  readonly unknown_devices: number | null;
  readonly unknown_text: string | null;
  readonly learning_devices: number | null;
  readonly learning_text: string | null;
  readonly coverage_notes: readonly string[];
  readonly fleet_findings: readonly LogFleetFinding[];
}

export const getLogFleetFindings = (source = "", limit = 50) =>
  call<LogFleetFindingsAnswer>(
    `/api/v2/log-templates/fleet-findings?limit=${limit}${source ? `&source=${encodeURIComponent(source)}` : ""}`, "GET");
