import { describe, expect, it } from "vitest";

import type { LogFinding, LogFindingsAnswer, LogRareAnswer, LogRareTemplate, LogScenarioCard } from "../src/auth/adminApi";
import type { LogFleetFinding, LogFleetFindingsAnswer } from "../src/auth/logFleetFindingsApi";
import {
  deviceExportTitle, deviceFindingsCsv, deviceFindingsFileName, exportTitle, fleetFindingsCsv, fleetFindingsFileName, rareEventsCsv, rareEventsFileName,
} from "../src/shared-domain/logFindingsCsv";

/** Pure CSV of the Rare log events and Fleet log findings screens. Synthetic data only: opaque ids and vocabulary forms. */

const T1 = `t${"1".padStart(31, "0")}`;
const P1 = `p${"2".padStart(31, "0")}`;

/** A minimal RFC 4180 reader so the tests read cells, not substrings. */
function parse(csv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < csv.length; i++) {
    const c = csv[i];
    if (quoted) {
      if (c === '"' && csv[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') quoted = false; else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(cell); cell = ""; } else if (c === "\r") { /* line end */ } else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; } else cell += c;
  }
  return rows;
}

const asObjects = (csv: string) => {
  const [head, ...rows] = parse(csv);
  return rows.map((r) => Object.fromEntries(head.map((h, i) => [h, r[i]])));
};

const rare = (over: Partial<LogRareTemplate>): LogRareTemplate => ({
  template_id: T1, template_text: "kernel: <*> link is down", source_key: "cp_messages", provenance: "PROVISIONAL", severity_weight: 0.3,
  template_class: "UNCLASSED", devices: 2, cohort_devices: 20, fleet_first_seen: "2026-10-01", fleet_first_seen_basis: "CATALOG",
  first_counted_day: "2026-11-13", lines: 14, trend: "RISING", max_score: 41.5, ...over,
});

const rareAnswer = (over: Partial<LogRareAnswer> = {}): LogRareAnswer => ({
  state: "OK", p2_enabled: true, catalog_version: "cat-3",
  window: { days: 7, from: "2026-11-13", to: "2026-11-19", basis: "closed device-local days; today is not indexed yet" },
  time_basis: "DEVICE_LOCAL", coverage: [], cohort_devices: 20, indexed_days: 7, newest_indexed_day: "2026-11-19", counts: "counts",
  summary: "2 rare templates", total: 2, shown: 2, more: 0, more_text: null,
  templates: [rare({}), rare({ template_id: P1, template_text: "update service failed code <NUM>", fleet_first_seen: null, fleet_first_seen_basis: "UNKNOWN", trend: "UNKNOWN", max_score: null, devices: 1 })],
  ...over,
});

const fleet = (over: Partial<LogFleetFinding>): LogFleetFinding => ({
  template_id: T1, template_text: "update service <*> failed", source_key: "pan_system", vendor: "palo_alto", provenance: "PROVISIONAL",
  template_class: "UNCLASSED", severity_weight: 0.3, devices: 3, cohort_devices: 20, first_day: "2026-11-18", last_day: "2026-11-19", lines: 12,
  trend: [], max_score: 41.5, models: [], device_list: [], devices_total: 3, devices_more: 0, devices_more_text: null, ...over,
});

const fleetAnswer = (over: Partial<LogFleetFindingsAnswer> = {}): LogFleetFindingsAnswer => ({
  ...rareAnswer(), thresholdState: "PROVISIONAL",
  threshold: { state: "PROVISIONAL", min_devices: 3, window_hours: 24, scope: "one vendor", decision: "PO 2026-12-01", revisit: "2026-12-09", label: "label", window_note: "note" },
  total: 1, shown: 1, more: 0, more_text: null, unknown_devices: 0, unknown_text: null, learning_devices: 0, learning_text: null, coverage_notes: [],
  fleet_findings: [fleet({})], ...over,
}) as LogFleetFindingsAnswer;

describe("rareEventsCsv", () => {
  it("has one header row and one data row per template, each repeating the envelope", () => {
    const rows = parse(rareEventsCsv(rareAnswer(), { masked: false }));
    expect(rows).toHaveLength(3);
    expect(rows[0]).toEqual([
      "state", "window_from", "window_to", "time_basis", "catalog_version", "newest_indexed_day", "rows_shown", "rows_total", "view",
      "template_id", "template_text", "source", "s_weight", "class", "provenance", "devices", "cohort_devices", "first_seen_in_fleet",
      "first_seen_basis", "lines", "trend", "highest_score",
    ]);
    const [a, b] = asObjects(rareEventsCsv(rareAnswer(), { masked: false }));
    for (const r of [a, b]) {
      expect(r).toMatchObject({
        state: "OK", window_from: "2026-11-13", window_to: "2026-11-19", time_basis: "DEVICE_LOCAL", catalog_version: "cat-3",
        newest_indexed_day: "2026-11-19", rows_shown: "2", rows_total: "2", view: "unmasked",
      });
    }
    expect(a).toMatchObject({ template_id: T1, template_text: "kernel: <*> link is down", s_weight: "0.3", devices: "2", cohort_devices: "20", lines: "14", trend: "RISING", highest_score: "41.5", first_seen_in_fleet: "2026-10-01", first_seen_basis: "CATALOG" });
    expect(b.template_id).toBe(P1);
  });

  it("writes a value the answer does not carry as UNKNOWN, and a null score as no finding", () => {
    const answer = rareAnswer({
      catalog_version: null, newest_indexed_day: null,
      templates: [rare({ template_text: null, fleet_first_seen: null, lines: null as unknown as number, max_score: null })],
    });
    const [r] = asObjects(rareEventsCsv(answer, { masked: false }));
    expect(r).toMatchObject({ template_text: "UNKNOWN", first_seen_in_fleet: "UNKNOWN", lines: "UNKNOWN", highest_score: "no finding", catalog_version: "UNKNOWN", newest_indexed_day: "UNKNOWN" });
  });

  it("neutralises a formula-leading text and quotes a comma, a quote and a newline", () => {
    const answer = rareAnswer({
      templates: [
        rare({ template_text: "=cmd|' /C calc'!A0" }), rare({ template_id: "b", template_text: "+1 failed" }),
        rare({ template_id: "c", template_text: 'a, "b"\nc' }),
      ],
      total: 3, shown: 3,
    });
    const csv = rareEventsCsv(answer, { masked: false });
    const rows = asObjects(csv);
    expect(rows[0].template_text.startsWith("'=")).toBe(true);
    expect(rows[1].template_text).toBe("'+1 failed");
    expect(rows[2].template_text).toBe('a, "b"\nc');
    expect(csv).toContain('"a, ""b""\nc"');
  });

  it("carries the cut in the file: rows_shown and rows_total of the answer when more than shown exist", () => {
    const [r] = asObjects(rareEventsCsv(rareAnswer({ total: 5, shown: 2, more: 3 }), { masked: false }));
    expect(r).toMatchObject({ rows_shown: "2", rows_total: "5" });
  });

  it("says which view it was taken from and does not alter the text the server sent", () => {
    const answer = rareAnswer({ templates: [rare({ template_text: "link down on FW-TANGO-04 192.0.2.7" })], total: 1, shown: 1 });
    const [m] = asObjects(rareEventsCsv(answer, { masked: true }));
    const [u] = asObjects(rareEventsCsv(answer, { masked: false }));
    expect(m.view).toBe("masked");
    expect(u.view).toBe("unmasked");
    expect(m.template_text).toBe("link down on FW-TANGO-04 192.0.2.7");
  });
});

describe("fleetFindingsCsv", () => {
  it("has the fleet columns, the repeated envelope and the PROVISIONAL threshold on every row", () => {
    const answer = fleetAnswer({ fleet_findings: [fleet({}), fleet({ template_id: P1, template_text: null, lines: null, max_score: null })], total: 2, shown: 2 });
    const rows = parse(fleetFindingsCsv(answer, { masked: true }));
    expect(rows[0].slice(9)).toEqual([
      "template_id", "template_text", "vendor", "source", "s_weight", "class", "provenance", "devices", "cohort_devices", "first_day",
      "last_day", "lines", "highest_score", "threshold_state", "threshold_min_devices", "threshold_window_hours",
    ]);
    const [a, b] = asObjects(fleetFindingsCsv(answer, { masked: true }));
    expect(a).toMatchObject({
      state: "OK", window_from: "2026-11-13", rows_shown: "2", rows_total: "2", view: "masked", template_id: T1, vendor: "palo_alto",
      devices: "3", cohort_devices: "20", first_day: "2026-11-18", last_day: "2026-11-19", lines: "12", highest_score: "41.5",
      threshold_state: "PROVISIONAL", threshold_min_devices: "3", threshold_window_hours: "24",
    });
    expect(b).toMatchObject({ template_text: "UNKNOWN", lines: "UNKNOWN", highest_score: "no finding", threshold_state: "PROVISIONAL", view: "masked" });
  });

  it("carries shown and total when the list is capped and neutralises a formula-leading text", () => {
    const answer = fleetAnswer({ total: 9, shown: 1, more: 8, fleet_findings: [fleet({ template_text: "@SUM(1)" })] });
    const [r] = asObjects(fleetFindingsCsv(answer, { masked: false }));
    expect(r).toMatchObject({ rows_shown: "1", rows_total: "9", view: "unmasked" });
    expect(r.template_text).toBe("'@SUM(1)");
  });
});

describe("file names and the button title", () => {
  it("names the rare file by its window and source, the fleet file by the UTC export day, with no device name", () => {
    expect(rareEventsFileName(rareAnswer(), "")).toBe("log-rare-events-2026-11-13_2026-11-19.csv");
    expect(rareEventsFileName(rareAnswer(), "cp_messages")).toBe("log-rare-events-2026-11-13_2026-11-19-cp_messages.csv");
    expect(fleetFindingsFileName(new Date("2026-12-05T23:59:59Z"), "")).toBe("log-fleet-findings-2026-12-05.csv");
    expect(fleetFindingsFileName(new Date("2026-12-05T23:59:59Z"), "pan_system")).toBe("log-fleet-findings-2026-12-05-pan_system.csv");
    expect(fleetFindingsFileName(new Date("2026-12-05T10:00:00Z"), "../x y")).toBe("log-fleet-findings-2026-12-05-xy.csv");
  });

  it("names the cut in the title only when the list is capped", () => {
    expect(exportTitle({ shown: 2, total: 5, more: 3 })).toBe("Exports the 2 rows shown, not the 5; narrow the window or source to see the rest");
    expect(exportTitle({ shown: 2, total: 2, more: 0 })).not.toContain("not the");
  });
});

describe("deviceFindingsCsv", () => {
  const dev = (over: Partial<LogFinding> = {}): LogFinding => ({
    finding_id: "a".repeat(32), device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
    marker_id: "hw.edac.ce", key_token: "", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00", window_end: "2026-11-24T04:54:00",
    time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
    score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
    counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
    chronic: false, fleet_background: false, labels: [], incident_group: "g", coverage_state: "EVALUATED", evidence_pointers: [],
    versions: { masking_rule_set: "v", marker_list: "m", config: "c", catalog: null }, review_state: "OPEN", review_at: null,
    first_raised_at: null, updated_at: "2026-11-24T05:00:00Z", ...over,
  });
  const answer = (list: LogFinding[], over: Partial<LogFindingsAnswer> = {}): LogFindingsAnswer => ({
    enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL", device_id: "FW-TANGO-04",
    days: 30, truncated: false, findings: list, ...over,
  });

  it("writes the header, the envelope and one row per finding, exactly as the server sent it", () => {
    const rows = asObjects(deviceFindingsCsv(answer([dev(), dev({ finding_id: "b".repeat(32), severity: "CRITICAL", review_state: "ACKNOWLEDGED", updated_at: "2026-11-25T01:00:00Z" })]), { masked: true, severity: "", reviewState: "" }));
    expect(rows).toHaveLength(2);
    expect(Object.keys(rows[0])).toEqual([
      "state", "window_days", "severity_filter", "review_state_filter", "window_time_basis", "newest_finding_update", "rows_shown", "list_capped", "findings_left_out", "view",
      "cards_complete",
      "finding_id", "severity", "severity_rule", "review_state", "kind", "marker", "window_start", "window_end", "time_basis", "lines",
      "baseline_days", "provenance",
      "layer", "rule_id", "rule_version", "score_s", "score_r", "score_c", "score", "template_id", "template_text", "layer_b_kinds", "z",
      "baseline_median", "baseline_mad", "prevalence", "device_first_seen", "fleet_first_seen", "peak_bucket_lines", "history_days",
      "presence_days", "prevalence_devices", "cohort_devices", "chronic", "fleet_background", "labels", "coverage_state", "evidence_state",
      "masking_rule_set_version", "marker_list_version", "config_version", "catalog_version", "normaliser_version", "first_raised_at",
      "review_at", "acknowledged_by", "acknowledged_at", "suppression_id", "suppression_expires_at", "updated_at", "card_id", "card_name",
    ]);
    expect(rows[0]).toMatchObject({ state: "OK", window_days: "30", window_time_basis: "DEVICE_LOCAL", time_basis: "DEVICE_LOCAL", severity_filter: "any", review_state_filter: "any", newest_finding_update: "2026-11-25T01:00:00Z", rows_shown: "2", list_capped: "no", findings_left_out: "0", view: "masked" });
    expect(rows[1]).toMatchObject({ finding_id: "b".repeat(32), severity: "CRITICAL", review_state: "ACKNOWLEDGED", marker: "hw.edac.ce", lines: "45", baseline_days: "0", provenance: "PROVISIONAL" });
  });

  it("keeps UNKNOWN as UNKNOWN, escapes quotes and commas, and says when the list is capped and which filters were on", () => {
    const csv = deviceFindingsCsv(answer([dev({ marker_id: 'a,"b"', severity: "UNKNOWN", updated_at: null, severity_rule: "" })], { truncated: true }), { masked: false, severity: "UNKNOWN", reviewState: "SUPPRESSED" });
    const [row] = asObjects(csv);
    expect(row).toMatchObject({ severity: "UNKNOWN", severity_rule: "UNKNOWN", marker: 'a,"b"', newest_finding_update: "UNKNOWN", list_capped: "yes", severity_filter: "UNKNOWN", review_state_filter: "SUPPRESSED", view: "unmasked" });
    expect(csv).toContain('"a,""b"""');
  });

  it("records the findings the read limit left out next to the capped fact: the server's number, 0 when complete, UNKNOWN when it could not count", () => {
    const left = (over: Partial<LogFindingsAnswer>) => asObjects(deviceFindingsCsv(answer([dev()], over), { masked: true }))[0];
    expect(left({ truncated: true, overflow_total: 12 })).toMatchObject({ list_capped: "yes", findings_left_out: "12" });
    expect(left({ truncated: false, overflow_total: 0 })).toMatchObject({ list_capped: "no", findings_left_out: "0" });
    expect(left({ truncated: true, overflow_total: null })).toMatchObject({ list_capped: "yes", findings_left_out: "UNKNOWN" });
    expect(left({ truncated: true })).toMatchObject({ findings_left_out: "UNKNOWN" });
  });

  describe("the finding record of design section 7.2", () => {
    const LB = { template_id: T1, template_text: "update service <*> failed", kinds: ["FLEET_RARE", "RATE_SPIKE"], z: -3.5, baseline_median: 4, baseline_mad: 1.5, device_first_seen: "2026-11-20", fleet_first_seen: "2026-10-01", prevalence: "2/20" };
    const card = (over: Partial<LogScenarioCard>): LogScenarioCard => ({
      card_id: "card.memory.dimm", name: "Memory DIMM errors", device_id: "FW-TANGO-04", window_day: "2026-11-24", state: "RAISED", severity: "ATTENTION",
      severity_rule: "WEIGHT_AT_LEAST_0_5", provenance: "PROVISIONAL", labels: [], evidence: [], action_text: null, finding_ids: [], review_state: "OPEN", reason: null, ...over,
    });
    const one = (f: LogFinding, over: Partial<LogFindingsAnswer> = {}) => asObjects(deviceFindingsCsv(answer([f], over), { masked: true }))[0];
    const LAYER_B_COLUMNS = ["template_id", "template_text", "layer_b_kinds", "z", "baseline_median", "baseline_mad", "prevalence", "device_first_seen", "fleet_first_seen"];

    it("writes the layer, rule, score S R C, counts, labels, coverage, evidence state and the four versions; a layer A finding has n/a for layer B", () => {
      const row = one(dev({
        rule_version: "2", score: { s: 0.8, r: 0.5, c: null, score: 41.5, note: "" }, labels: ["CHRONIC", "EXPECTED_WINDOW"], chronic: true, evidence_state: "AVAILABLE",
        counts: { lines: 45, peak_bucket_lines: 10, history_days: 21, baseline_days: 14, presence_days: 3, cohort_devices: 57, prevalence_devices: 4, counts: "" },
        versions: { masking_rule_set: "mask-1", marker_list: "markers-2", config: "cfg-3", catalog: "cat-4", normaliser: "norm-5" },
        first_raised_at: "2026-11-24T05:00:00Z", review_at: "2026-12-01T00:00:00Z",
      }));
      expect(row).toMatchObject({
        layer: "A", rule_id: "layer-a-severity", rule_version: "2", score_s: "0.8", score_r: "0.5", score_c: "UNKNOWN", score: "41.5", labels: "CHRONIC; EXPECTED_WINDOW",
        peak_bucket_lines: "10", history_days: "21", presence_days: "3", prevalence_devices: "4", cohort_devices: "57", chronic: "yes", fleet_background: "no",
        coverage_state: "EVALUATED", evidence_state: "AVAILABLE", masking_rule_set_version: "mask-1", marker_list_version: "markers-2", config_version: "cfg-3",
        catalog_version: "cat-4", normaliser_version: "norm-5", first_raised_at: "2026-11-24T05:00:00Z", review_at: "2026-12-01T00:00:00Z", updated_at: "2026-11-24T05:00:00Z",
      });
      for (const c of LAYER_B_COLUMNS) expect(row[c], c).toBe("n/a");
    });

    it("writes the layer B template and statistics, and UNKNOWN for a value a layer B finding lacks", () => {
      const row = one(dev({ layer: "B", kind: "TEMPLATE", layer_b: LB }));
      expect(row).toMatchObject({ layer: "B", template_id: T1, template_text: "update service <*> failed", layer_b_kinds: "FLEET_RARE; RATE_SPIKE", z: "-3.5", baseline_median: "4", baseline_mad: "1.5", prevalence: "2/20", device_first_seen: "2026-11-20", fleet_first_seen: "2026-10-01" });
      const noZ = one(dev({ layer: "B", layer_b: { ...LB, z: null, fleet_first_seen: null } }));
      expect(noZ).toMatchObject({ z: "UNKNOWN", fleet_first_seen: "UNKNOWN", baseline_mad: "1.5" });
      const noObject = one(dev({ layer: "B", layer_b: null }));
      for (const c of LAYER_B_COLUMNS) expect(noObject[c], c).toBe("UNKNOWN");
    });

    it("says who acknowledged a finding and when; UNKNOWN when the answer carries no acknowledgement; n/a for any other state", () => {
      const acked = one(dev({ review_state: "ACKNOWLEDGED", acknowledgement: { at: "2026-11-25T08:00:00Z", by: "user-token-7", note: "n" } }));
      expect(acked).toMatchObject({ acknowledged_by: "user-token-7", acknowledged_at: "2026-11-25T08:00:00Z", suppression_id: "n/a", suppression_expires_at: "n/a" });
      expect(one(dev({ review_state: "ACKNOWLEDGED" }))).toMatchObject({ acknowledged_by: "UNKNOWN", acknowledged_at: "UNKNOWN" });
      expect(one(dev({ review_state: "ACKNOWLEDGED", acknowledgement: { at: null, by: null, note: null } }))).toMatchObject({ acknowledged_by: "UNKNOWN", acknowledged_at: "UNKNOWN" });
      expect(one(dev({ review_state: "OPEN" }))).toMatchObject({ acknowledged_by: "n/a", acknowledged_at: "n/a" });
    });

    it("names the suppression that holds a SUPPRESSED finding and its expiry; UNKNOWN without one; n/a otherwise", () => {
      const sup = one(dev({ review_state: "SUPPRESSED", suppression: { suppression_id: "sup-9", reason: "r", expires_at: "2026-12-31T00:00:00Z", acknowledged: false } }));
      expect(sup).toMatchObject({ suppression_id: "sup-9", suppression_expires_at: "2026-12-31T00:00:00Z", acknowledged_by: "n/a", acknowledged_at: "n/a" });
      expect(one(dev({ review_state: "SUPPRESSED" }))).toMatchObject({ suppression_id: "UNKNOWN", suppression_expires_at: "UNKNOWN" });
      expect(one(dev({ review_state: "CLOSED" }))).toMatchObject({ suppression_id: "n/a", suppression_expires_at: "n/a" });
    });

    it("lists a finding under every RAISED card that used it: one, two, none, and UNKNOWN when the cards are absent or incomplete", () => {
      const id = "a".repeat(32);
      const disk = card({ card_id: "card.disk", name: "Disk errors", finding_ids: [id, "c".repeat(32)] });
      const dimm = card({ finding_ids: [id] });
      const notEvaluated = card({ card_id: "card.other", name: "Other", state: "NOT_EVALUATED", finding_ids: [id] });
      expect(one(dev(), { cards: [dimm], cards_complete: true })).toMatchObject({ card_id: "card.memory.dimm", card_name: "Memory DIMM errors", cards_complete: "yes" });
      expect(one(dev(), { cards: [dimm, disk, notEvaluated], cards_complete: true })).toMatchObject({ card_id: "card.memory.dimm; card.disk", card_name: "Memory DIMM errors; Disk errors" });
      expect(one(dev(), { cards: [card({ finding_ids: ["d".repeat(32)] })], cards_complete: true })).toMatchObject({ card_id: "none", card_name: "none" });
      expect(one(dev(), { cards: [], cards_complete: true })).toMatchObject({ card_id: "none", card_name: "none" });
      expect(one(dev())).toMatchObject({ card_id: "UNKNOWN", card_name: "UNKNOWN", cards_complete: "UNKNOWN" });
      expect(one(dev(), { cards: [card({ finding_ids: ["d".repeat(32)] })], cards_complete: false })).toMatchObject({ card_id: "UNKNOWN", card_name: "UNKNOWN", cards_complete: "no" });
      expect(one(dev(), { cards: [dimm], cards_complete: false })).toMatchObject({ card_id: "card.memory.dimm", cards_complete: "no" });
    });

    it("gives every row the same number of cells as the header", () => {
      const rows = parse(deviceFindingsCsv(answer([
        dev(), dev({ finding_id: "b".repeat(32), layer: "B", layer_b: LB, labels: [] }), dev({ finding_id: "c".repeat(32), layer: "B", layer_b: null, review_state: "ACKNOWLEDGED" }),
        dev({ finding_id: "d".repeat(32), review_state: "SUPPRESSED" }),
      ], { cards: [card({ finding_ids: ["a".repeat(32)] })], cards_complete: true }), { masked: false }));
      expect(rows).toHaveLength(5);
      for (const r of rows) expect(r).toHaveLength(rows[0].length);
      expect(rows[0]).toHaveLength(11 + 12 + 40);
    });

    it("leaves out the notes, reason text, incident group, evidence pointers and device id", () => {
      const NOTE = ["ack", "note", "zq1"].join("-");
      const REASON = ["suppression", "reason", "zq2"].join("-");
      const GROUP = ["incident", "group", "zq3"].join("-");
      const CHUNK = ["chunk", "zq4"].join("-");
      const DEVICE = ["dev", "ref", "zq5"].join("-");
      const csv = deviceFindingsCsv(answer([
        dev({ device_id: DEVICE, incident_group: GROUP, evidence_pointers: [{ chunk_id: CHUNK, offset: 123456, length: 77 }], review_state: "ACKNOWLEDGED", acknowledgement: { at: "2026-11-25T08:00:00Z", by: "user-token-7", note: NOTE } }),
        dev({ finding_id: "b".repeat(32), device_id: DEVICE, incident_group: GROUP, evidence_pointers: [{ chunk_id: CHUNK, offset: 123456, length: 77 }], review_state: "SUPPRESSED", suppression: { suppression_id: "sup-9", reason: REASON, expires_at: "2026-12-31T00:00:00Z", acknowledged: true } }),
      ], { device_id: DEVICE, cards: [card({ device_id: DEVICE, finding_ids: ["a".repeat(32)], reason: REASON })], cards_complete: true }), { masked: false });
      for (const left of [NOTE, REASON, GROUP, CHUNK, DEVICE, "123456"]) expect(csv).not.toContain(left);
      expect(csv).toContain("user-token-7");
      expect(csv).toContain("sup-9");
    });
  });

  it("is only the header for no findings, and the file name carries the export day and no device", () => {
    expect(parse(deviceFindingsCsv(answer([]), { masked: false })).length).toBe(1);
    expect(deviceFindingsFileName(new Date("2026-12-12T23:59:59Z"))).toBe("log-findings-2026-12-12.csv");
    expect(deviceFindingsFileName(new Date("2026-12-12T23:59:59Z"))).not.toMatch(/FW-|[0-9a-f]{32}/);
  });

  it("titles the export with the cut when capped", () => {
    expect(deviceExportTitle({ shown: 5, truncated: false })).toBe("Exports the 5 rows shown as CSV");
    expect(deviceExportTitle({ shown: 5, truncated: true })).toContain("first 5 findings of the selection, not all of them");
  });
});
