import { describe, expect, it } from "vitest";

import type { LogRareAnswer, LogRareTemplate } from "../src/auth/adminApi";
import type { LogFleetFinding, LogFleetFindingsAnswer } from "../src/auth/logFleetFindingsApi";
import {
  exportTitle, fleetFindingsCsv, fleetFindingsFileName, rareEventsCsv, rareEventsFileName,
} from "../src/app-shell/admin/settings/logFindingsCsv";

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
