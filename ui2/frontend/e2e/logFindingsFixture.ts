import type { LogFinding, LogFindingSeverity } from "../src/auth/adminApi";

/**
 * The 33-finding case of the findings table (PO 2026-12-23): ten distinct findings, four of them repeated 8, 8, 7 and 3
 * times on different days, so most repeats belong to different incident groups. Synthetic values only (FW-TANGO-04).
 * Shared by the browser proof (`log-findings.spec.ts`) and the panel tests.
 */
export const FIXTURE_DEVICE = "FW-TANGO-04";

interface Kind {
  readonly marker: string;
  readonly key: string;
  readonly source: string;
  readonly severity: LogFindingSeverity;
  readonly times: number;
  readonly template?: string;
}

/** A masked-token shaped key, built at runtime so that no secret-shaped literal is committed. */
const MASKED_KEY = ["tok", "0".repeat(8)].join("-");

const KINDS: readonly Kind[] = [
  { marker: "sev.pan.critical", key: "general", source: "pan_system", severity: "CRITICAL", times: 8 },
  { marker: "sev.pan.high", key: "general", source: "pan_system", severity: "ATTENTION", times: 8 },
  { marker: "hw.edac.ce", key: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", source: "cp_messages", severity: "ATTENTION", times: 7 },
  { marker: "sev.cp.err", key: "kernel", source: "cp_messages", severity: "ATTENTION", times: 3 },
  { marker: "io.error", key: "sda", source: "cp_messages", severity: "ATTENTION", times: 2 },
  { marker: "fs.readonly", key: "", source: "cp_messages", severity: "CRITICAL", times: 1 },
  { marker: "hw.mce", key: "", source: "cp_messages", severity: "ATTENTION", times: 1 },
  { marker: "raid.degraded", key: "md0", source: "cp_messages", severity: "ATTENTION", times: 1 },
  { marker: "kern.oom", key: MASKED_KEY, source: "cp_messages", severity: "ATTENTION", times: 1 },
  { marker: "tpl.pan_system", key: "t-synth-rate", source: "pan_system", severity: "INFO", times: 1, template: "system:general:informational <W> session table check <NUM>" },
];

const dayBefore = (today: string, days: number) => new Date(Date.parse(`${today}T00:00:00Z`) - days * 86_400_000).toISOString().slice(0, 10);
const two = (n: number) => String(n).padStart(2, "0");

/** 33 findings ending on `today` (yyyy-MM-dd, device-local). Findings of one day and hour share an incident group. */
export function logFindingsFixture(today: string): LogFinding[] {
  const out: LogFinding[] = [];
  KINDS.forEach((kind, k) => {
    for (let i = 0; i < kind.times; i++) {
      // The repeated kinds meet on the same days and hour, so their findings of one day form one incident.
      const daysAgo = kind.times > 2 ? i % 7 : (k + i) % 7;
      const hour = kind.times > 2 ? 2 + 12 * Math.floor(i / 7) : (k + i * 3) % 22;
      const day = dayBefore(today, daysAgo);
      const id = (out.length + 1).toString(16).padStart(32, "0");
      out.push({
        finding_id: id, device_id: FIXTURE_DEVICE, source_key: kind.source, layer: kind.template ? "B" : "A",
        rule_id: kind.template ? "layer-b-statistics" : "layer-a-severity", kind: kind.template ? "RATE_SPIKE" : "MARKER",
        marker_id: kind.marker, key_token: kind.key, window_day: day, window_start: `${day}T${two(hour)}:${two(k)}:00`,
        window_end: `${day}T${two(hour + 1)}:${two(10 + k)}:00`, time_basis: "DEVICE_LOCAL", severity: kind.severity,
        severity_rule: "WEIGHT_AT_LEAST_0_5", score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
        counts: { lines: 3 + i, peak_bucket_lines: 3, history_days: 20, baseline_days: 14, presence_days: 1, cohort_devices: 0, prevalence_devices: 0, counts: "" },
        chronic: false, fleet_background: false, labels: kind.severity === "ATTENTION" ? ["PROVISIONAL_CAP"] : [],
        incident_group: `synthetic-${daysAgo}-${hour}`, coverage_state: "EVALUATED",
        evidence_pointers: [{ chunk_id: "chunk-synthetic-0001", offset: 100 * (out.length + 1), length: 160 }],
        versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-2", config: "p1-config-1", catalog: null },
        review_state: "OPEN", review_at: null, first_raised_at: `${day}T05:00:00Z`, updated_at: `${day}T05:00:00Z`,
        ...(kind.template ? { layer_b: { template_id: kind.key, template_text: kind.template, kinds: ["RATE_SPIKE"], z: 6.2, baseline_median: 1, baseline_mad: 0,
          device_first_seen: day, fleet_first_seen: day, prevalence: "1 other of 12 cohort devices" } } : {}),
      });
    }
  });
  return out;
}
