import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import { LogFindingsPanel } from "../src/product-modules/inventory/LogFindingsPanel";
import { findingTimeLine } from "../src/product-modules/inventory/logFindingTimes";
import type { LogCoverageAnswer, LogFinding, LogFindingsAnswer } from "../src/auth/adminApi";

/** A finding's time line: first raised, last updated, reviewed. Masked synthetic state only (FW-TANGO-04). */
const DEVICE = "FW-TANGO-04";
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
afterEach(() => vi.unstubAllGlobals());

const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: DEVICE, source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
  window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "NOT_EVALUABLE",
  evidence_pointers: [{ chunk_id: "chunk-1", offset: 120, length: 160 }],
  versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
  review_state: "OPEN", review_at: null, first_raised_at: "2026-11-24T05:00:00Z", updated_at: "2026-11-25T08:30:00Z", ...over,
});

describe("findingTimeLine", () => {
  it("an OPEN finding: first raised and last updated, no review part", () => {
    expect(findingTimeLine(finding())).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3");
  });

  it("an ACKNOWLEDGED finding adds the acknowledgement time", () => {
    const line = findingTimeLine(finding({ review_state: "ACKNOWLEDGED", review_at: "2026-11-25T08:30:00Z" }));
    expect(line).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3 · acknowledged 2026-11-25 11:30 GMT+3");
  });

  it("a SUPPRESSED finding and a CLOSED one name their state", () => {
    expect(findingTimeLine(finding({ review_state: "SUPPRESSED", review_at: "2026-11-25T06:00:00Z" }))).toContain(" · suppressed 2026-11-25 09:00 GMT+3");
    expect(findingTimeLine(finding({ review_state: "CLOSED", review_at: "2026-11-25T06:00:00Z" }))).toContain(" · closed 2026-11-25 09:00 GMT+3");
  });

  it("ACKNOWLEDGED with no review time has no review part and invents none", () => {
    const line = findingTimeLine(finding({ review_state: "ACKNOWLEDGED", review_at: null }));
    expect(line).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3");
    expect(line).not.toMatch(/acknowledged/);
  });

  it("an OPEN finding never shows a review part even when a review time is stored", () => {
    expect(findingTimeLine(finding({ review_state: "OPEN", review_at: "2026-11-25T08:30:00Z" }))).not.toMatch(/acknowledged|suppressed|closed/);
  });

  it("a null first-raised time reads UNKNOWN and keeps the other parts", () => {
    const line = findingTimeLine(finding({ first_raised_at: null, review_state: "ACKNOWLEDGED", review_at: "2026-11-25T08:30:00Z" }));
    expect(line).toBe("First raised UNKNOWN · last updated 2026-11-25 11:30 GMT+3 · acknowledged 2026-11-25 11:30 GMT+3");
  });

  it("a null last-updated time reads UNKNOWN", () => {
    expect(findingTimeLine(finding({ updated_at: null }))).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated UNKNOWN");
  });

  it("an unparseable value is printed as it came and hides nothing", () => {
    const line = findingTimeLine(finding({ updated_at: "not-a-time" }));
    expect(line).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated not-a-time");
    expect(line).not.toMatch(/out of order/);
  });

  it("first raised later than last updated is printed as stored, with the out-of-order note", () => {
    const line = findingTimeLine(finding({ first_raised_at: "2026-11-26T05:00:00Z", updated_at: "2026-11-25T08:30:00Z" }));
    expect(line).toBe("First raised 2026-11-26 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3 (times out of order)");
  });

  it("a review earlier than first raised is printed as stored, with the out-of-order note", () => {
    const line = findingTimeLine(finding({ review_state: "ACKNOWLEDGED", review_at: "2026-11-23T05:00:00Z" }));
    expect(line).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3 · acknowledged 2026-11-23 08:00 GMT+3 (times out of order)");
  });
});

/** Opens every closed row of the findings table; an opened row shows its newest occurrence. */
async function openRows() {
  await screen.findAllByTestId("log-finding-row");
  for (const row of screen.getAllByTestId("log-finding-row")) {
    if (row.getAttribute("data-open") === "false") fireEvent.click(within(row).getByTestId("log-finding-what"));
  }
}
const openTechnical = () => screen.getAllByRole("button", { name: /Technical details/ }).forEach((b) => fireEvent.click(b));

describe("the finding detail", () => {
  const coverage: LogCoverageAnswer = {
    ...envelope, device_id: DEVICE, window_days: 7,
    summary: { windows_total: 1, windows_evaluated: 1, by_state: {}, counts: "recorded windows" },
    sources: [{ source_key: "cp_messages", windows_total: 1, windows_evaluated: 1, by_state: {}, counts: "recorded windows" }], windows: [],
  };

  it("shows the time line in the technical details of every opened finding, after its counts", async () => {
    const answer: LogFindingsAnswer = {
      ...envelope, device_id: DEVICE, days: 7, truncated: false,
      findings: [finding(), finding({ finding_id: "b".repeat(32), marker_id: "hw.mce", key_token: "", review_state: "ACKNOWLEDGED", review_at: "2026-11-25T08:30:00Z" })],
    };
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url.startsWith("/api/v2/log-findings/coverage")) return json(coverage);
      if (url.startsWith("/api/v2/log-findings?")) return json(answer);
      return json({}, 404);
    }));
    render(
      <ThemeProvider theme={m3Theme}>
        <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingsPanel deviceId={DEVICE} /></JobWindowContext.Provider>
      </ThemeProvider>);
    await openRows();
    openTechnical();
    const lines = screen.getAllByTestId("finding-times");
    expect(lines.length).toBe(2);
    expect(lines[0].textContent).toBe("First raised 2026-11-24 08:00 GMT+3 · last updated 2026-11-25 11:30 GMT+3");
    expect(lines[1].textContent).toContain(" · acknowledged 2026-11-25 11:30 GMT+3");
    const counts = screen.getAllByText("45 lines on 2026-11-24, 00:30 to 04:54 (device-local)")[0];
    expect(counts.compareDocumentPosition(lines[0]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
