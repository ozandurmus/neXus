/**
 * Compliance: this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { call } from "../../auth/apiClient";

export interface ComplianceOverview {
  readonly total_firewalls: number;
  readonly evaluated_firewalls: number;
  readonly assured_compliance_pct: number;
  readonly evidence_coverage_pct: number;
  readonly observed_compliance_pct: number;
  readonly critical_deficiencies: number;
  readonly data_gaps: number;
  /** pass + fail + unavailable over every control on every evaluated firewall; NOT_APPLICABLE is not a check. */
  readonly control_checks?: number;
  /** Devices shown with their previous evaluation while the background re-evaluates a changed configuration or rule set. */
  readonly pending_reevaluation?: number;
  /** Newest and oldest stored evaluation time (ISO); null when none is stored. */
  readonly newest_evaluated_at?: string | null;
  readonly oldest_evaluated_at?: string | null;
  /** Checks without evidence by closed reason (COMMAND_NOT_APPROVED, NO_STORED_CONFIGURATION, NOT_DECIDABLE_FROM_CONFIGURATION). */
  readonly data_gap_breakdown?: Readonly<Record<string, number>>;
  readonly frameworks: readonly {
    readonly framework: string;
    readonly score_pct: number;
    readonly total_controls: number;
    readonly pass_count: number;
    readonly fail_count: number;
    readonly data_unavailable_count: number;
  }[];
}

export interface ComplianceFrameworkMapping {
  readonly framework: string;
  readonly reference?: string;
  readonly clauseId?: string;
  readonly version?: string;
  readonly frameworkVersion?: string;
  readonly profile?: string;
  readonly mappingStrength?: string;
  readonly relationship?: string;
}

export interface ComplianceControlItem {
  readonly control_id: string;
  readonly title: string;
  readonly description: string | null;
  readonly family?: string | null;
  readonly severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  readonly category: string;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly status: "PASS" | "FAIL" | "DATA_UNAVAILABLE";
  readonly compliance_pct: number;
  readonly target_device_count: number;
  readonly pass_count: number;
  readonly fail_count: number;
  readonly data_unavailable_count: number;
  readonly missing_reason?: string;
  readonly affected_devices: readonly string[];
  /** Vendors whose devices this check was evaluated on (two vendors' checks can share a title). */
  readonly vendors?: readonly string[];
}

export interface ComplianceControlsResponse {
  readonly total_controls: number;
  readonly controls: readonly ComplianceControlItem[];
}

export interface ComplianceGuidance {
  readonly summary: string;
  readonly steps: readonly string[];
  readonly cli?: string | null;
  readonly references: readonly string[];
  readonly caution?: string | null;
}

export interface DeviceComplianceItem {
  readonly controlId: string;
  readonly title: string;
  readonly severity: string;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly verdict: string;
  readonly reasonCode: string;
  readonly displayStatus: string;
  readonly missingEvidenceId?: string;
  readonly requiredGateEntry?: string;
  readonly message?: string;
  readonly observedValue?: string | null;
  readonly rationale?: string | null;
  readonly guidance?: ComplianceGuidance | null;
}

export interface DeviceComplianceResult {
  readonly device_id: string;
  readonly hostname: string;
  readonly vendor: string;
  readonly totalAssigned: number;
  readonly passCount: number;
  readonly failCount: number;
  readonly dataUnavailableCount: number;
  readonly observedCompliance: number;
  readonly evidenceCoverage: number;
  readonly assuredCompliance: number;
  readonly items: readonly DeviceComplianceItem[];
}

export function getComplianceOverview(): Promise<ComplianceOverview> {
  return call<ComplianceOverview>("/compliance/overview", "GET");
}

/** One firewall's roll-up from the stored evaluations; zero failures with zero evidence is DATA_UNAVAILABLE, never PASS. */
export interface ComplianceFirewallRow {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly vendor: string;
  readonly status: "PASS" | "FAIL" | "DATA_UNAVAILABLE";
  readonly pass_count: number;
  readonly fail_count: number;
  readonly data_unavailable_count: number;
  readonly critical_fail_count: number;
  readonly evidenced_checks: number;
  readonly total_checks: number;
  readonly evaluated_at: string | null;
}

export interface ComplianceFirewallsResponse {
  readonly total_firewalls: number;
  readonly passing_firewalls: number;
  readonly failing_firewalls: number;
  readonly data_unavailable_firewalls: number;
  readonly firewalls: readonly ComplianceFirewallRow[];
}

export function getComplianceFirewalls(): Promise<ComplianceFirewallsResponse> {
  return call<ComplianceFirewallsResponse>("/api/v2/compliance/firewalls", "GET");
}

export function getComplianceControls(): Promise<ComplianceControlsResponse> {
  return call<ComplianceControlsResponse>("/compliance/controls", "GET");
}

export interface ComplianceControlDetail {
  readonly control_id: string;
  readonly title: string;
  readonly severity: string;
  readonly status: string;
  readonly rationale: string | null;
  readonly frameworks: readonly ComplianceFrameworkMapping[];
  readonly expected: readonly { vendor: string; text: string }[];
  readonly devices: readonly { device_id: string; hostname: string | null; vendor: string; status: string; observed_value: string | null; message: string | null; guidance?: ComplianceGuidance | null }[];
}

export function getComplianceControlDetail(id: string): Promise<ComplianceControlDetail> {
  return call<ComplianceControlDetail>(`/api/v2/compliance/controls/${encodeURIComponent(id)}`, "GET");
}

export function getDeviceCompliance(deviceId: string): Promise<DeviceComplianceResult> {
  return call<DeviceComplianceResult>(`/devices/${encodeURIComponent(deviceId)}/compliance`, "GET");
}

export function triggerComplianceEvaluation(deviceId?: string): Promise<ComplianceOverview> {
  return call<ComplianceOverview>("/compliance/evaluate", "POST", deviceId ? { device_id: deviceId } : {});
}
