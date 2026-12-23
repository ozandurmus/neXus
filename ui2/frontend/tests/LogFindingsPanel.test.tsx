import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import { SessionContext } from "../src/auth/SessionContext";
import { InventoryScreen } from "../src/product-modules/inventory/InventoryScreen";
import { LogFindingChip } from "../src/product-modules/inventory/LogFindingChip";
import { LogFindingsPanel, chipFromAnswers } from "../src/product-modules/inventory/LogFindingsPanel";
import { serverToday } from "../src/product-modules/inventory/logFindingsTimelineModel";
import { formatStamp } from "../src/ui-kit/time";
import { logFindingsFixture } from "../e2e/logFindingsFixture";
import { downloadText } from "../src/ui-kit/csv";
import type { LogCoverageAnswer, LogDeviceTemplate, LogDeviceTemplatesAnswer, LogFinding, LogScenarioCard, LogFindingChipData, LogFindingChipsAnswer, LogFindingsAnswer } from "../src/auth/adminApi";

/**
 * The log findings panel and chip of the detection engine's phase P1. Masked synthetic state only (FW-TANGO-04): the
 * trigger case G1 as the screen shows it, a switched-off engine, a failed read, and the shadow banner.
 */
vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));
const DEVICE = "FW-TANGO-04";
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
afterEach(() => { vi.useRealTimers(); vi.mocked(downloadText).mockClear(); vi.unstubAllGlobals(); retentionKept = undefined; deviceTemplates = undefined; deviceTemplatesUrls = []; });

const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: DEVICE, source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
  window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: ["HISTORY_UNDER_7_DAYS"], incident_group: "0123456789abcdef", coverage_state: "NOT_EVALUABLE",
  evidence_pointers: [{ chunk_id: "chunk-1", offset: 120, length: 160 }],
  versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
  review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null, ...over,
});
const findings = (list: LogFinding[], over: Partial<LogFindingsAnswer> = {}): LogFindingsAnswer => ({
  ...envelope, device_id: DEVICE, days: 7, truncated: false, findings: list, ...over,
});
const summary = (total: number, evaluated: number, by: Record<string, number> = {}) => ({ windows_total: total, windows_evaluated: evaluated, by_state: by, counts: "recorded windows" });
const coverage = (total: number, evaluated: number, by: Record<string, number> = {}): LogCoverageAnswer => ({
  ...envelope, device_id: DEVICE, window_days: 7, summary: summary(total, evaluated, by),
  sources: [{ source_key: "cp_messages", ...summary(total, evaluated, by) }, { source_key: "cp_fwk_elg", ...summary(1, 0, { UNSUPPORTED: 1 }) }], windows: [],
});

/** The `kept` sentence the stubbed retention read answers; undefined: the read fails (the default text is shown). */
let retentionKept: string | undefined;
/** The answer the stubbed "Templates seen" read gives (a number is an HTTP error status); undefined: 404. The urls it was asked for. */
let deviceTemplates: LogDeviceTemplatesAnswer | number | undefined;
let deviceTemplatesUrls: string[] = [];
function stub(f: LogFindingsAnswer | number, c: LogCoverageAnswer | number, ack?: (init?: RequestInit) => Promise<Response>) {
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    if (url.includes("/acknowledge")) return ack ? ack(init) : json({ ...envelope, finding: finding({ review_state: "ACKNOWLEDGED" }) });
    if (url.startsWith("/api/v2/log-templates")) {
      deviceTemplatesUrls.push(url);
      return deviceTemplates === undefined ? json({}, 404) : typeof deviceTemplates === "number" ? json({ error: "X" }, deviceTemplates) : json(deviceTemplates);
    }
    if (url.startsWith("/api/v2/log-findings/retention")) return retentionKept === undefined ? json({}, 404) : json({ kept: retentionKept });
    if (url.startsWith("/api/v2/log-findings/coverage")) return typeof c === "number" ? json({ error: "X" }, c) : json(c);
    if (url.startsWith("/api/v2/log-findings?")) return typeof f === "number" ? json({ error: "X" }, f) : json(f);
    if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
    void init;
    return json({}, 404);
  }));
}

const view = () => render(
  <ThemeProvider theme={m3Theme}>
    <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingsPanel deviceId={DEVICE} /></JobWindowContext.Provider>
  </ThemeProvider>);
const headline = () => screen.getByTestId("log-findings-headline");
const notRead = () => screen.getByTestId("log-findings-not-read").textContent;
/** Opens every closed row of the findings table; an opened row shows its newest occurrence. */
async function openRows() {
  await screen.findAllByTestId("log-finding-row");
  for (const row of screen.getAllByTestId("log-finding-row")) {
    if (row.getAttribute("data-open") === "false") fireEvent.click(within(row).getByTestId("log-finding-what"));
  }
}
const openTechnical = () => screen.getAllByRole("button", { name: /Technical details/ }).forEach((b) => fireEvent.click(b));
/** "What was checked" is closed by default; this opens it and returns its text. */
const openChecked = () => {
  fireEvent.click(screen.getByRole("button", { name: /What was checked/ }));
  return screen.getByTestId("log-what-was-checked").textContent ?? "";
};
/** The internal words the screen must not print (amendment 2026-12-23). */
const OLD_WORDS = /\bP1\b|\bP2\b|\blayers? [AB]\b|window cell|\bstretch|clock position|\banchors?\b|UNSUPPORTED|\bEVALUATED\b/i;

describe("LogFindingsPanel", () => {
  it("shows the trigger case: the CE burst as an ATTENTION finding with its slot token, counts, history label and coverage", async () => {
    stub(findings([finding(), finding({ finding_id: "b".repeat(32), marker_id: "hw.mce", key_token: "", evidence_pointers: [] })]), coverage(4, 4));
    view();
    await openRows();
    openTechnical();
    expect(screen.getAllByTestId("log-finding-row")).toHaveLength(2);
    expect(screen.getAllByText("Memory error corrected by the hardware (EDAC CE)").length).toBeGreaterThan(0);
    expect(screen.getAllByText("45 lines on 2026-11-24, 00:30 to 04:54 (device-local)").length).toBe(2);
    expect(screen.getAllByText("history under 7 days").length).toBe(2);
    expect(screen.getAllByText("ATTENTION").length).toBeGreaterThan(0);
    // the headline: the open findings by severity, then what was not read
    expect(headline().textContent).toBe("2 open findings in the last 7 days: 2 ATTENTION.");
    expect(headline().getAttribute("data-state")).toBe("FINDINGS");
    expect(notRead()).toBe("Not read: 1 log source not analysed yet (fwk.elg).");
    // evidence is a pointer, never text
    expect(screen.getByText(/evidence: 1 pointer \(chunk chunk-1, offset 120\)/)).toBeTruthy();
    expect(document.body.textContent).not.toMatch(/memory read error/);
  });

  it("says how many days of history a young device has in the panel header, the chip caption and the finding card", async () => {
    const young = { ...summary(2, 2, { NOT_EVALUABLE: 2 }), history_days_least: 4, history_days_counts: "days with an indexed chunk" };
    stub(findings([finding()]), { ...coverage(2, 2, { NOT_EVALUABLE: 2 }), summary: young });
    view();
    await openRows();
    expect(notRead()).toContain("Still learning what is normal (history 4 of 7 days).");
    expect(screen.getAllByText("history 1 days").length).toBeGreaterThan(0);
  });

  it("prints no history words for an older server without the key", async () => {
    stub(findings([finding({ counts: { ...finding().counts, history_days: undefined as never } })]), coverage(2, 2, { NOT_EVALUABLE: 2 }));
    view();
    await openRows();
    expect(notRead()).not.toContain("history");
    expect(screen.queryByText(/^history \d+ days$/)).toBeNull();
  });

  it("shows the scenario cards above the findings table, with the PROVISIONAL cap in words, the evidence and the finding ids", async () => {
    const card: LogScenarioCard = {
      card_id: "card.memory.dimm", name: "DIMM memory errors", device_id: DEVICE, window_day: "2026-11-24", state: "RAISED", severity: "ATTENTION",
      severity_rule: "ANY_UE", provenance: "PROVISIONAL", labels: ["PROVISIONAL_CAP"], action_text: "Corrected memory errors are concentrated on one memory slot.",
      evidence: [{ label: "CE lines (hw.edac.ce) on slot DIMM_A1", value: "45" }, { label: "UE lines (hw.edac.ue)", value: "0" }, { label: "Peer member", value: "peer: see the finding detail" }],
      finding_ids: ["a".repeat(32)], review_state: "SUPPRESSED", reason: null,
    };
    const notEvaluated: LogScenarioCard = { ...card, card_id: "card.disk", name: "Disk I/O errors or read-only filesystem", state: "NOT_EVALUATED", severity: null, severity_rule: null, labels: [], evidence: [], action_text: null, reason: "COVERAGE_GAP", review_state: "OPEN" };
    stub(findings([finding()], { cards: [card, notEvaluated] }), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    const toggle = screen.getByRole("button", { name: /Scenario cards \(2\)/ });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toggle.textContent).toContain("NOT CHECKED Disk I/O errors or read-only filesystem");
    expect(screen.queryByTestId("log-finding-card")).toBeNull();
    fireEvent.click(toggle);
    const cards = screen.getAllByTestId("log-finding-card");
    expect(cards).toHaveLength(2);
    const first = cards[0];
    expect(first.textContent).toContain("provisional: severity capped at Attention");
    expect(first.textContent).toContain("any uncorrected memory error (UE) on the day (would be Critical)");
    expect(first.textContent).toContain("UE lines (hw.edac.ue)");
    expect(first.textContent).toContain("Worst underlying finding is SUPPRESSED");
    expect(first.textContent).toContain("Findings read (1)");
    expect(first.textContent).toContain("peer: see the finding detail");
    expect(cards[1].textContent).toContain("Card not checked");
    expect(cards[1].textContent).toContain("not a statement that there is no problem");
    expect(cards[1].getAttribute("data-state")).toBe("NOT_EVALUATED");
    // above the findings table
    expect(screen.getByTestId("log-finding-cards").compareDocumentPosition(screen.getByTestId("log-findings-table")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(document.body.textContent?.toLowerCase()).not.toMatch(/\b(healthy|all clear)\b/);
  });

  it("shows the threshold line and the THRESHOLD_CHANGED label of a card derived at an operator threshold, and reads the old rule word alike", async () => {
    const base: LogScenarioCard = {
      card_id: "card.memory.dimm", name: "DIMM memory errors", device_id: DEVICE, window_day: "2026-11-24", state: "RAISED", severity: "ATTENTION",
      severity_rule: "CE_AT_LEAST_THRESHOLD_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: ["THRESHOLD_CHANGED"], action_text: null,
      evidence: [{ label: "Threshold: CE lines on one slot-label token in one device-local day that raise the card", value: "threshold 5" }],
      finding_ids: ["a".repeat(32)], review_state: "OPEN", reason: null,
    };
    const old: LogScenarioCard = {
      ...base, card_id: "card.disk", name: "Disk I/O errors or read-only filesystem", severity_rule: "IO_ERROR_AT_LEAST_3_IN_1H", labels: [],
      evidence: [{ label: "Threshold: io.error lines in one device-local hour that raise the card", value: "threshold 3" }],
    };
    stub(findings([finding()], { cards: [base, old] }), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    fireEvent.click(screen.getByRole("button", { name: /Scenario cards \(2\)/ }));
    const cards = screen.getAllByTestId("log-finding-card");
    expect(cards[0].textContent).toContain("Threshold changed: raised at an operator threshold, not the design default");
    expect(cards[0].textContent).toContain("5 or more corrected memory errors (CE) on one slot-label token in one device-local day");
    expect(cards[0].textContent).toContain("threshold 5");
    expect(cards[1].textContent).not.toContain("Threshold changed");
    expect(cards[1].textContent).toContain("3 or more disk I/O errors inside one device-local hour");
    expect(cards[1].textContent).toContain("threshold 3");
  });

  it("shows no cards block for a server without cards, and says when the card read was bounded", async () => {
    stub(findings([finding()]), coverage(4, 4));
    const first = view();
    await screen.findAllByTestId("log-finding-row");
    expect(screen.queryByTestId("log-finding-cards")).toBeNull();
    first.unmount();
    stub(findings([finding()], { cards: [], cards_complete: false }), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(screen.getByTestId("log-finding-cards-incomplete").textContent).toContain("may be missing");
  });

  it("says what is kept in one line and, for an expired finding, that the counts are kept (design 8.5)", async () => {
    stub(findings([
      finding({ evidence_state: "EXPIRED", evidence_note: "Evidence expired; the counts above are kept" }),
      finding({ finding_id: "c".repeat(32), marker_id: "hw.mce", key_token: "", evidence_pointers: [], evidence_state: "UNKNOWN" }),
    ]), coverage(4, 4));
    view();
    await openRows();
    openChecked();
    expect(screen.getByTestId("log-findings-kept").textContent).toBe("Kept: findings 180 days, event counts 30 days then daily");
    expect(screen.getByTestId("finding-evidence-expired").textContent).toBe("Evidence expired; the counts above are kept");
    // the stored counts stay on the card, and the finding whose store could not be read says UNKNOWN, never expired
    expect(screen.getAllByText("45 lines on 2026-11-24, 00:30 to 04:54 (device-local)").length).toBe(2);
    expect(screen.getAllByTestId("finding-evidence-expired").length).toBe(1);
    expect(screen.getAllByTestId("finding-evidence-unknown").length).toBe(1);
  });

  it("prints the server's kept sentence (the retention ages are settings) and the default text only when the read has none", async () => {
    retentionKept = "Kept: findings 365 days, event counts 45 days then daily";
    stub(findings([finding()]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    openChecked();
    await waitFor(() => expect(screen.getByTestId("log-findings-kept").textContent).toBe("Kept: findings 365 days, event counts 45 days then daily"));
  });

  it("orders the page: headline, timeline, findings, what was checked (closed), message patterns", async () => {
    stub(findings([finding()]), { ...coverage(1, 1), boot_anchors: [] });
    view();
    await openRows();
    const parts = [
      headline(), screen.getByTestId("log-findings-not-read"), screen.getByTestId("log-findings-timeline"),
      screen.getByTestId("log-findings-table"), screen.getByTestId("log-what-was-checked"), screen.getByTestId("device-templates"),
    ];
    for (let i = 1; i < parts.length; i++) {
      expect(parts[i - 1].compareDocumentPosition(parts[i]) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }
    expect(screen.getByRole("button", { name: /What was checked/ }).getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("log-checked-table")).toBeNull();
    expect(screen.getAllByTestId("timeline-lane").length).toBe(7);
    expect(document.getElementById(`log-finding-${"a".repeat(32)}`)?.getAttribute("data-finding")).toBe("a".repeat(32));
    const urls = (fetch as unknown as { mock: { calls: unknown[][] } }).mock.calls.map((c) => String(c[0]));
    expect(urls.filter((u) => u.startsWith("/api/v2/log-findings/coverage")).length).toBe(1);
    expect(urls.filter((u) => u.startsWith("/api/v2/log-findings?")).length).toBe(1);
  });

  it("lists the findings worst first", async () => {
    stub(findings([
      finding({ incident_group: "g1" }),
      finding({ finding_id: "b".repeat(32), marker_id: "hw.edac.ue", key_token: "", severity: "CRITICAL", incident_group: "g2" }),
    ]), coverage(4, 4));
    view();
    await openRows();
    const ids = [...document.querySelectorAll("[data-finding][id]")].map((e) => e.getAttribute("data-finding"));
    expect(ids).toEqual(["b".repeat(32), "a".repeat(32)]);
    expect(headline().textContent).toBe("2 open findings in the last 7 days: 1 CRITICAL, 1 ATTENTION.");
  });

  it("says once what each source is, whether it was read and why not, in one table with the server's sentences", async () => {
    const refused = "the free-space guard refused to store the run; the cursor did not move, so nothing is lost while the device still holds the bytes";
    const notAnalysed = "this source is not analysed yet";
    const win = (source: string, job: string, state: string, reason: string, reason_sentence?: string | null, day = "2026-11-24") =>
      ({ source_key: source, job_id: job, window_day: day, state, reason, history_days: 30, ...(reason_sentence === undefined ? {} : { reason_sentence }),
        window_start: state === "EVALUATED" ? `${day}T00:00:00` : null, window_end: state === "EVALUATED" ? `${day}T04:54:00` : null });
    const c: LogCoverageAnswer = {
      ...envelope, device_id: DEVICE, window_days: 7,
      summary: summary(6, 1, { EVALUATED: 1, NOT_COLLECTED: 2, GAP: 1, UNSUPPORTED: 2 }),
      sources: [
        { source_key: "cp_messages", ...summary(4, 1, { EVALUATED: 1, NOT_COLLECTED: 2, GAP: 1 }) },
        { source_key: "cp_fwk_elg", ...summary(2, 0, { UNSUPPORTED: 2 }) },
      ],
      windows: [
        win("cp_messages", "j1", "EVALUATED", "LAYER_A_ONLY", "evaluated; the stored reason says layer A only, with 14 days of history or more"),
        win("cp_messages", "j2", "NOT_COLLECTED", "RUN_STORAGE_REFUSED", refused),
        win("cp_messages", "j3", "NOT_COLLECTED", "RUN_SOMETHING_NEW", null),
        win("cp_messages", "j4", "GAP", "GAP_ROTATED_AWAY"),
        win("cp_fwk_elg", "j5", "UNSUPPORTED", "SOURCE_NOT_ANALYSED_IN_P1", notAnalysed),
        win("cp_fwk_elg", "j6", "UNSUPPORTED", "SOURCE_NOT_ANALYSED_IN_P1", notAnalysed, "2026-11-23"),
      ],
    };
    stub(findings([]), c);
    view();
    await screen.findByTestId("log-findings-headline");
    openChecked();
    const rows = [...screen.getByTestId("log-checked-table").querySelectorAll("tbody tr")];
    expect(rows).toHaveLength(2);
    const cells = (row: Element) => [...row.querySelectorAll("td")].map((td) => td.textContent);
    expect(cells(rows[0]).slice(0, 5)).toEqual(["messages", "Operating system messages", "Partly read", "1 of 4 read", "2026-11-24 04:54"]);
    expect([...rows[0].querySelectorAll('[data-testid="log-checked-reason"]')].map((e) => e.textContent)).toEqual([
      `${refused} (2026-11-24)`, "reason code RUN_SOMETHING_NEW (2026-11-24)", "UNKNOWN: a collection gap overlaps the window (2026-11-24)",
    ]);
    expect(cells(rows[1])).toEqual(["fwk.elg", "Firewall kernel instance log", "Not analysed yet", "0 of 2 read", "UNKNOWN", notAnalysed]);
    // the exact state words stay in the title only
    expect(rows[0].querySelectorAll("td")[2].getAttribute("title")).toBe("EVALUATED 1, NOT_COLLECTED 2, GAP 1");
    // the source that is not analysed is named in the table and the sentence above, never per day
    expect(screen.getByTestId("log-findings-timeline").textContent).not.toContain("fwk");
    expect(document.body.textContent).not.toMatch(OLD_WORDS);
  });

  it("never reads a device with unread windows as healthy", async () => {
    stub(findings([]), coverage(3, 2, { EVALUATED: 2, GAP: 1 }));
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().textContent).toBe("No findings in the logs that were read (last 7 days).");
    expect(headline().getAttribute("data-state")).toBe("UNKNOWN");
    expect(notRead()).toBe("Not read: 1 log source not analysed yet (fwk.elg); parts of messages.");
    expect(document.body.textContent).not.toMatch(/\bhealthy\b|all clear/i);
  });

  it("says a source with no read window was not read at all", async () => {
    stub(findings([]), { ...coverage(2, 0, { NOT_COLLECTED: 2 }), sources: [{ source_key: "cp_messages", ...summary(2, 0, { NOT_COLLECTED: 2 }) }] });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(notRead()).toBe("Not read: messages not read at all.");
    expect(openChecked()).toContain("UNKNOWN: the window was not collected (2 windows)");
  });

  it("says every recorded log was read only when nothing is left over", async () => {
    const c = coverage(4, 4);
    stub(findings([]), { ...c, sources: [c.sources[0]] });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().getAttribute("data-state")).toBe("NO_FINDINGS");
    expect(notRead()).toBe("All recorded logs of these days were read.");
  });

  it("claims no result when no source is analysed", async () => {
    stub(findings([]), { ...coverage(2, 0, { UNSUPPORTED: 2 }), sources: [{ source_key: "cp_fwk_elg", ...summary(2, 0, { UNSUPPORTED: 2 }) }] });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().textContent).toBe("No logs have been checked for this device in the last 7 days, so there is no result.");
    expect(headline().getAttribute("data-state")).toBe("UNKNOWN");
    expect(notRead()).toBe("Not read: 1 log source not analysed yet (fwk.elg).");
  });

  it("claims nothing when no log was recorded at all", async () => {
    stub(findings([]), { ...coverage(0, 0), sources: [] });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().textContent).toBe("No logs have been checked for this device in the last 7 days, so there is no result.");
    expect(notRead()).toBe("Not read: no log has been recorded for this device in these days.");
    expect(screen.getAllByTestId("timeline-lane").map((l) => l.getAttribute("data-status"))).toEqual(Array(7).fill("NO_RECORD"));
    expect(openChecked()).toContain("No log has been recorded for this device in these days, so nothing was checked.");
    expect(document.body.textContent).not.toMatch(OLD_WORDS);
  });

  it("is never green when a day has no collection record, even though every recorded window was read", async () => {
    const silent = coverage(4, 4, { EVALUATED: 4 });
    stub(findings([]), { ...silent, summary: { ...silent.summary, silent_days: 2, silent_day_list: ["2026-11-20", "2026-11-22"], windows_expected: 6 } });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().getAttribute("data-state")).toBe("UNKNOWN");
    expect(notRead()).toContain("2 days with no collection record");
    openChecked();
    expect(screen.getByTestId("log-findings-silent-days").textContent).toContain("2026-11-20, 2026-11-22");
  });

  it("keeps the no-findings state for a device with silent_days 0 and for an answer that does not carry the key", async () => {
    const zero = coverage(4, 4, { EVALUATED: 4 });
    stub(findings([]), { ...zero, summary: { ...zero.summary, silent_days: 0, silent_day_list: [], windows_expected: 4 } });
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().getAttribute("data-state")).toBe("NO_FINDINGS");
    expect(notRead()).not.toContain("collection record");
    openChecked();
    expect(screen.queryByTestId("log-findings-silent-days")).toBeNull();
  });

  it("explains a switched-off engine instead of showing it as healthy", async () => {
    stub(findings([], { enabled: false }), coverage(0, 0));
    view();
    await screen.findByTestId("log-findings-headline");
    expect(headline().textContent).toContain("Log detection is switched off");
    expect(headline().getAttribute("data-state")).toBe("UNKNOWN");
  });

  it("shows the shadow banner while the shadow period runs", async () => {
    stub(findings([finding()], { shadow: true, shadow_until: "2026-12-08T10:00:00Z" }), coverage(4, 4));
    view();
    const banner = await screen.findByTestId("log-findings-shadow");
    expect(banner.textContent).toContain("2026-12-08");
  });

  it("shows a failed read as UNKNOWN, not as no findings", async () => {
    stub(503, coverage(4, 4));
    view();
    await screen.findByText("Log findings: UNKNOWN");
    expect(screen.queryByTestId("log-findings-headline")).toBeNull();
  });

  it("acknowledges an open finding through the server and shows the server's refusal when it says no", async () => {
    const ack = vi.fn(() => json({ error: "LOG_FINDING_ACK_NOT_PERMITTED" }, 403));
    stub(findings([finding()]), coverage(4, 4), ack);
    view();
    await openRows();
    const button = screen.getByRole("button", { name: /^Acknowledge$/ });
    fireEvent.click(button);
    const target189 = await screen.findByRole("button", { name: "Confirm acknowledgement" });
    await waitFor(() => expect(target189).toBeEnabled());
    fireEvent.click(target189);
    await waitFor(() => expect(ack).toHaveBeenCalled());
    await screen.findByRole("alert");
    expect(screen.getByRole("alert").textContent).toContain("LOG_FINDING_ACK_NOT_PERMITTED");
    expect(screen.getByTestId("log-finding-ack-dialog"), "a refusal keeps the dialog open").toBeTruthy();
  });

  async function openDialog() {
    await openRows();
    fireEvent.click(screen.getByRole("button", { name: /^Acknowledge$/ }));
    return screen.findByRole("textbox", { name: "Acknowledgement note" }) as Promise<HTMLTextAreaElement>;
  }

  it("opens a dialog on Acknowledge and sends nothing until it is confirmed; Cancel sends nothing", async () => {
    const ack = vi.fn(() => json({ ...envelope, finding: finding({ review_state: "ACKNOWLEDGED" }) }));
    stub(findings([finding()]), coverage(4, 4), ack);
    view();
    await openDialog();
    expect(ack).not.toHaveBeenCalled();
    expect(screen.getByText(/The note is optional/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByTestId("log-finding-ack-dialog")).toBeNull());
    expect(ack).not.toHaveBeenCalled();
  });

  it("sends the trimmed note with the acknowledgement, and sends none when the note is empty or blank", async () => {
    const bodies: string[] = [];
    const ack = vi.fn((init?: RequestInit) => { bodies.push(String(init?.body)); return json({ ...envelope, finding: finding({ review_state: "ACKNOWLEDGED" }) }); });
    stub(findings([finding()]), coverage(4, 4), ack);
    view();
    const field = await openDialog();
    fireEvent.change(field, { target: { value: "  DIMM swap ordered, ticket 42  " } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm acknowledgement" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm acknowledgement" }));
    await waitFor(() => expect(ack).toHaveBeenCalledTimes(1));
    expect(JSON.parse(bodies[0])).toEqual({ note: "DIMM swap ordered, ticket 42" });
    await waitFor(() => expect(screen.queryByTestId("log-finding-ack-dialog")).toBeNull());

    const second = await openDialog();
    fireEvent.change(second, { target: { value: "   " } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm acknowledgement" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm acknowledgement" }));
    await waitFor(() => expect(ack).toHaveBeenCalledTimes(2));
    expect(JSON.parse(bodies[1])).toEqual({});
  });

  it("counts the note against the 500-character limit and stops at 500", async () => {
    stub(findings([finding()]), coverage(4, 4));
    view();
    const field = await openDialog();
    expect(screen.getByTestId("log-finding-ack-counter").textContent).toBe("0/500");
    fireEvent.change(field, { target: { value: "x".repeat(499) } });
    expect(screen.getByTestId("log-finding-ack-counter").textContent).toBe("499/500");
    fireEvent.change(field, { target: { value: "y".repeat(650) } });
    expect(screen.getByTestId("log-finding-ack-counter").textContent).toBe("500/500");
    expect(field.value.length).toBe(500);
    expect(field.maxLength).toBe(500);
  });

  it("shows who acknowledged the finding, when, and the note as text while it is ACKNOWLEDGED", async () => {
    const at = "2026-11-24T10:15:00Z";
    stub(findings([
      finding({ review_state: "ACKNOWLEDGED", acknowledgement: { at, by: "SN-0123456789", note: "known noise <b>bold</b> & more" } }),
      finding({ finding_id: "b".repeat(32), marker_id: "hw.mce", key_token: "", review_state: "ACKNOWLEDGED", acknowledgement: { at, by: "SN-ABCDEF0123", note: null } }),
      finding({ finding_id: "c".repeat(32), marker_id: "kern.oops", key_token: "", review_state: "OPEN", acknowledgement: null }),
    ]), coverage(4, 4));
    view();
    await openRows();
    const lines = screen.getAllByTestId("finding-acknowledgement");
    expect(lines).toHaveLength(2);
    expect(lines[0].querySelector("p")?.textContent).toBe(`Acknowledged ${formatStamp(at)} by Masked actor (SN-0123456789)`);
    const note = screen.getAllByTestId("finding-acknowledgement-note");
    expect(note).toHaveLength(1);
    expect(note[0].textContent).toBe("Note: known noise <b>bold</b> & more");
    expect(note[0].querySelector("b"), "the note is text, never HTML").toBeNull();
    expect(lines[1].textContent).not.toContain("Note:");
    expect(document.querySelector("#log-finding-" + "c".repeat(32) + " [data-testid=finding-acknowledgement]")).toBeNull();
  });

  it("shows no acknowledgement line for an acknowledged finding whose acknowledgement could not be read", async () => {
    stub(findings([finding({ review_state: "ACKNOWLEDGED", acknowledgement: null })]), coverage(4, 4));
    view();
    await openRows();
    expect(screen.queryByTestId("finding-acknowledgement")).toBeNull();
  });

  it("offers no acknowledge button for an INFO or an already acknowledged finding", async () => {
    stub(findings([finding({ severity: "INFO" }), finding({ finding_id: "c".repeat(32), review_state: "ACKNOWLEDGED" })]), coverage(4, 4));
    view();
    await openRows();
    expect(screen.queryByRole("button", { name: /Acknowledge/ })).toBeNull();
  });

  it("renders P2 Layer-B findings (FLEET_RARE, RATE_SPIKE, NEW_ON_DEVICE, SILENCE) with 100 x S x R x C score, z, baseline, prevalence and vocabulary template_text only", async () => {
    const spikeAndRare = finding({
      finding_id: "1".repeat(32),
      phase: "P2",
      layer: "B",
      rule_id: "layer-b-statistics",
      rule_version: "p2-1",
      kind: "FLEET_RARE",
      marker_id: "tpl.cp_messages",
      key_token: "t-edac-synth-a",
      severity: "ATTENTION",
      severity_rule: "B_FLEET_RARE_S_AT_LEAST_0_3",
      coverage_state: "EVALUATED",
      score: { s: 0.8, r: 0.7312, c: 1.0, score: 58.5, note: "100 x S x R x C, used to order findings only; severity comes from rules" },
      counts: { lines: 45, peak_bucket_lines: 18, history_days: 21, baseline_days: 14, presence_days: 1, cohort_devices: 57, prevalence_devices: 1, counts: "" },
      labels: ["CATALOG_BASELINE", "CATALOG_PREVALENCE", "HA_ROLE_UNKNOWN"],
      versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p2-config-1", catalog: "cat-1", normaliser: "norm-p2-1" },
      layer_b: {
        template_id: "t-edac-synth-a",
        template_text: "kernel: EDAC MC<NUM>: <NUM> CE <W> on <DIMM_LABEL> (channel:<NUM> slot:<NUM>)",
        kinds: ["FLEET_RARE", "RATE_SPIKE", "NEW_ON_DEVICE"],
        z: 8.45,
        baseline_median: 1,
        baseline_mad: 0,
        device_first_seen: "2026-11-24",
        fleet_first_seen: "2026-11-10",
        prevalence: "1 other of 57 cohort devices",
      },
    });
    const silenceFinding = finding({
      finding_id: "2".repeat(32),
      phase: "P2",
      layer: "B",
      rule_id: "layer-b-statistics",
      rule_version: "p2-1",
      kind: "SILENCE",
      marker_id: "tpl.pan_system",
      source_key: "pan_system",
      key_token: "t-hb-synth-b",
      severity: "INFO",
      severity_rule: "B_SILENCE_NOT_HEALTH_CLASSED",
      coverage_state: "EVALUATED",
      score: { s: 0.3, r: 0.12, c: 1.0, score: 3.6, note: "100 x S x R x C, used to order findings only; severity comes from rules" },
      counts: { lines: 0, peak_bucket_lines: 0, history_days: 21, baseline_days: 14, presence_days: 14, cohort_devices: 38, prevalence_devices: 30, counts: "" },
      labels: ["HA_ROLE_UNKNOWN"],
      evidence_pointers: [],
      versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p2-config-1", catalog: "cat-1", normaliser: "norm-p2-1" },
      layer_b: {
        template_id: "t-hb-synth-b",
        template_text: "system:general:informational <W> heartbeat check <NUM>",
        kinds: ["SILENCE"],
        z: -4.0,
        baseline_median: 4,
        baseline_mad: 0,
        device_first_seen: "2026-10-20",
        fleet_first_seen: "2026-10-18",
        prevalence: "30 other of 38 cohort devices",
      },
    });

    stub(findings([spikeAndRare, silenceFinding], { phase: "P2", layers: ["A", "B"], p2_enabled: true }), coverage(4, 4));
    view();

    await openRows();
    openTechnical();
    expect(screen.getByText("FLEET_RARE")).toBeTruthy();
    expect(screen.getByText("RATE_SPIKE")).toBeTruthy();
    expect(screen.getByText("NEW_ON_DEVICE")).toBeTruthy();
    expect(screen.getByText("SILENCE")).toBeTruthy();

    const templates = screen.getAllByTestId("finding-template-text").map((el) => el.textContent);
    expect(templates).toEqual([
      "kernel: EDAC MC<NUM>: <NUM> CE <W> on <DIMM_LABEL> (channel:<NUM> slot:<NUM>)",
      "system:general:informational <W> heartbeat check <NUM>",
    ]);
    expect(screen.getAllByText(/catalog cat-1 · norm-p2-1/).length).toBe(2);

    const stats = screen.getAllByTestId("finding-layer-b-stats").map((el) => el.textContent);
    expect(stats[0]).toContain("baseline median 1/h, MAD 0 (peak 18/h)");
    expect(stats[0]).toContain("z 8.45");
    expect(stats[0]).toContain("prevalence: 1 other of 57 cohort devices");
    expect(stats[1]).toContain("baseline median 4/h, MAD 0");
    expect(stats[1]).toContain("z -4");
    expect(stats[1]).toContain("prevalence: 30 other of 38 cohort devices");

    const scores = screen.getAllByTestId("finding-score").map((el) => el.textContent);
    expect(scores[0]).toContain("score 58.5 (100 x S x R x C · S 0.8 · R 0.7312 · C 1; ordering only, severity by rule)");
    expect(scores[1]).toContain("score 3.6 (100 x S x R x C · S 0.3 · R 0.12 · C 1; ordering only, severity by rule)");

    expect(openChecked()).toContain("unusual message patterns");
    // Vocabulary placeholders only: no raw IP, serial or unmasked hostname appears.
    expect(document.body.textContent).not.toMatch(/\b10\.\d+\.\d+\.\d+\b/);
  });
});

describe("expected window findings", () => {
  const expected = (over: Partial<LogFinding> = {}) => finding({
    finding_id: "f".repeat(32), layer: "B", phase: "P2", rule_id: "layer-b-statistics", kind: "FLEET_RARE", marker_id: "tpl.cp_messages",
    key_token: "t-synth-expected", severity: "INFO", severity_rule: "B_EXPECTED_WINDOW_FAILOVER_RUN", labels: ["EXPECTED_WINDOW"],
    score: { s: 0.5, r: 0.7, c: 1.0, score: 35, note: "" }, ...over,
  });

  it("lists an EXPECTED_WINDOW finding with its reason and the label, and offers no acknowledge button", async () => {
    stub(findings([expected()], { phase: "P2", layers: ["A", "B"], p2_enabled: true }), coverage(4, 4));
    render(
      <ThemeProvider theme={m3Theme}>
        <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingsPanel deviceId={DEVICE} /></JobWindowContext.Provider>
      </ThemeProvider>);
    await openRows();
    openTechnical();
    const reason = screen.getByTestId("finding-expected-window");
    expect(reason.textContent).toBe("expected: Overwatch ran a failover on this device in this window");
    expect(screen.getByText("expected window")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Acknowledge/ })).toBeNull();
  });

  it("does not count an EXPECTED_WINDOW finding in the chip, and a counted finding next to it still is", () => {
    const only = chipFromAnswers(DEVICE, findings([expected()]), coverage(4, 4));
    expect(only.state).toBe("NO_FINDINGS");
    expect(only.count).toBe(0);
    const both = chipFromAnswers(DEVICE, findings([expected(), finding({ finding_id: "9".repeat(32) })]), coverage(4, 4));
    expect(both.state).toBe("FINDINGS");
    expect(both.count).toBe(1);
  });
});

describe("LogFindingChip and chipFromAnswers", () => {
  const data = (over: Partial<LogFindingChipData>): LogFindingChipData => ({
    device_id: DEVICE, state: "FINDINGS", severity: "CRITICAL", count: 1, text: "hw.edac.ue", coverage: summary(4, 4), ...over,
  });

  it("renders the severity and count, or the coverage word", () => {
    const { rerender } = render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({})} /></ThemeProvider>);
    expect(screen.getByText("CRITICAL 1")).toBeTruthy();
    rerender(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "UNKNOWN", severity: null, count: 0 })} /></ThemeProvider>);
    expect(screen.getByText("UNKNOWN")).toBeTruthy();
  });

  it("prints the coverage sentence on the row, not only in the tooltip", () => {
    const title = () => screen.getByTestId("log-finding-chip").querySelector("[aria-label]")?.getAttribute("aria-label") ?? "";
    const { rerender } = render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "NO_FINDINGS", severity: null, count: 0, text: "No findings; 4 of 4 windows evaluated", coverage: summary(4, 4, { EVALUATED: 4 }) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("4 of 4 windows evaluated");
    expect(screen.getByTestId("log-finding-chip").querySelector("[data-pill]")?.getAttribute("data-pill")).toBe("ok");
    expect(title()).toBe("No findings; 4 of 4 windows evaluated. 4 of 4 recorded windows evaluated.");
    rerender(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "NO_FINDINGS", severity: null, count: 0, text: "No findings in 3 of 4 windows", coverage: summary(4, 3, { EVALUATED: 3, GAP: 1 }) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("3 of 4 windows evaluated, 1 UNKNOWN (gap)");
    expect(title()).toContain("3 of 4 recorded windows evaluated; 1 UNKNOWN");
    rerender(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "UNKNOWN", severity: null, count: 0, text: "UNKNOWN", coverage: summary(0, 0, {}) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("UNKNOWN: no window recorded");
  });

  it("prints the days of history on the row of a young device and keeps the full sentence in the title", () => {
    const young = { ...summary(2, 2, { NOT_EVALUABLE: 2 }), history_days_least: 4 };
    render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "NO_FINDINGS", severity: null, count: 0, text: "No findings; 2 of 2 recorded windows evaluated", coverage: young })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("2 of 2 windows evaluated, 2 learning (history 4 of 7 days)");
    const tip = screen.getByTestId("log-finding-chip").querySelector("[aria-label]")?.getAttribute("aria-label") ?? "";
    expect(tip).toContain("learning (history 4 of 7 days)");
  });

  it("keeps the findings chip bare while coverage is complete and adds the caption when it is not", () => {
    const { rerender } = render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ coverage: summary(4, 4, { EVALUATED: 4 }) })} /></ThemeProvider>);
    expect(screen.queryByTestId("log-finding-chip-caption")).toBeNull();
    rerender(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ coverage: summary(4, 3, { EVALUATED: 3, NOT_COLLECTED: 1 }) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("3 of 4 windows evaluated, 1 UNKNOWN (not collected)");
  });

  it("prints 'coverage UNKNOWN', never green and never an empty caption, when the payload has no coverage", () => {
    render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "UNKNOWN", severity: null, count: 0, text: "no open finding", coverage: undefined as never })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip-caption").textContent).toBe("coverage UNKNOWN");
    expect(screen.getByTestId("log-finding-chip").querySelector("[data-pill]")?.getAttribute("data-pill")).toBe("unknown");
  });

  it("says in the tooltip which non-evaluated windows come from sources not analysed, and keeps the unknown tone", () => {
    const tip = () => screen.getByTestId("log-finding-chip").querySelector("[aria-label]")?.getAttribute("aria-label") ?? "";
    const { rerender } = render(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "UNKNOWN", severity: null, count: 0, text: "no open finding", coverage: summary(5, 2, { EVALUATED: 2, UNSUPPORTED: 3 }) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip").querySelector("[data-pill]")?.getAttribute("data-pill")).toBe("unknown");
    expect(tip()).toContain("2 of 5 recorded windows evaluated; 3 UNKNOWN");
    expect(tip()).toContain("3 windows are from sources not analysed in this phase");
    rerender(<ThemeProvider theme={m3Theme}><LogFindingChip chip={data({ state: "UNKNOWN", severity: null, count: 0, text: "no open finding", coverage: summary(5, 4, { EVALUATED: 4, GAP: 1 }) })} /></ThemeProvider>);
    expect(screen.getByTestId("log-finding-chip").querySelector("[data-pill]")?.getAttribute("data-pill")).toBe("unknown");
    expect(tip()).toContain("4 of 5 recorded windows evaluated; 1 UNKNOWN");
    expect(tip()).not.toContain("not analysed");
  });

  it("builds the chip from the findings and coverage answers: INFO is not counted, acknowledged findings leave the chip, higher Layer-B score wins ties", () => {
    const lowScore = finding({ finding_id: "1".repeat(32), marker_id: "hw.mce", score: { s: 0.8, r: 0.3, c: 1.0, score: 24, note: "" } });
    const highScore = finding({ finding_id: "2".repeat(32), marker_id: "hw.edac.ce", score: { s: 0.8, r: 0.73, c: 1.0, score: 58.4, note: "" } });
    const f = findings([lowScore, highScore, finding({ finding_id: "d".repeat(32), severity: "INFO" }), finding({ finding_id: "e".repeat(32), review_state: "ACKNOWLEDGED" })]);
    const chip = chipFromAnswers(DEVICE, f, coverage(4, 4));
    expect(chip.state).toBe("FINDINGS");
    expect(chip.count).toBe(2);
    expect(chip.text).toBe("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    const none = chipFromAnswers(DEVICE, findings([finding({ severity: "INFO" })]), coverage(4, 3));
    expect(none.state).toBe("UNKNOWN");
  });
});

describe("InventoryScreen Devices-list LogFindingChip", () => {
  const devicesBody = {
    devices: [
      { device_id: "dev-tango", vendor_hint: "check_point", enrollment_state: "ENROLLED", hostname: "FW-TANGO-04", model: "Quantum", software_version: "R81.20", ha_role: null, cluster_member_ref: null },
      { device_id: "dev-bravo", vendor_hint: "palo_alto", enrollment_state: "ENROLLED", hostname: "FW-BRAVO-02", model: "PA-5220", software_version: "11.1", ha_role: null, cluster_member_ref: null },
      { device_id: "dev-sierra", vendor_hint: "check_point", enrollment_state: "ENROLLED", hostname: "FW-SIERRA-06", model: "Quantum", software_version: "R81.20", ha_role: null, cluster_member_ref: null },
    ],
  };

  const chipsAnswer = (over: Partial<LogFindingChipsAnswer> = {}): LogFindingChipsAnswer => ({
    ...envelope,
    phase: "P2",
    layers: ["A", "B"],
    window_days: 7,
    counts: "open findings of ATTENTION or higher",
    truncated: false,
    chips: [
      { device_id: "dev-tango", state: "FINDINGS", severity: "CRITICAL", count: 2, text: "hw.edac.ue: 45 lines on 2026-11-24", coverage: summary(4, 4) },
      { device_id: "dev-bravo", state: "UNKNOWN", severity: null, count: 0, text: "No findings in the evaluated windows; 1 of 4 windows UNKNOWN", coverage: summary(4, 3) },
      { device_id: "dev-sierra", state: "NO_FINDINGS", severity: null, count: 0, text: "No findings; 4 of 4 recorded windows evaluated", coverage: summary(4, 4) },
    ],
    ...over,
  });

  function stubInventory(chips: LogFindingChipsAnswer) {
    const fetchMock = vi.fn((url: string) => {
      if (url === "/devices") return json(devicesBody);
      if (url === "/api/v2/log-findings/chips") return json(chips);
      return json({});
    });
    vi.stubGlobal("fetch", fetchMock);
    return fetchMock;
  }

  it("renders LogFindingChip in the Devices list when enabled and outside the shadow period", async () => {
    const fetchMock = stubInventory(chipsAnswer({ enabled: true, shadow: false }));
    render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-TANGO-04");
    await screen.findByText("CRITICAL 2");
    expect(screen.getByText("UNKNOWN")).toBeTruthy();
    expect(screen.getByText("NO FINDINGS")).toBeTruthy();
    expect(screen.getAllByTestId("log-finding-chip").length).toBe(3);
    expect(fetchMock).toHaveBeenCalledWith("/api/v2/log-findings/chips", expect.anything());
  });

  it("suppresses LogFindingChip in the Devices list while the shadow period is active or detection is switched off", async () => {
    stubInventory(chipsAnswer({ enabled: true, shadow: true, shadow_until: "2026-12-08T10:00:00Z" }));
    const { unmount } = render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-TANGO-04");
    await waitFor(() => expect(screen.queryAllByTestId("log-finding-chip")).toHaveLength(0));
    unmount();

    stubInventory(chipsAnswer({ enabled: false, shadow: false }));
    render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-TANGO-04");
    await waitFor(() => expect(screen.queryAllByTestId("log-finding-chip")).toHaveLength(0));
  });

  it("does not request /api/v2/log-findings/chips when the session lacks log-read plane access", async () => {
    const fetchMock = stubInventory(chipsAnswer({ enabled: true, shadow: false }));
    render(
      <ThemeProvider theme={m3Theme}>
        <SessionContext.Provider value={{ displayName: "Synthetic viewer", roleTokens: [], permissions: ["Devices"], canReadAdministration: false, onSignOut: () => {} }}>
          <InventoryScreen />
        </SessionContext.Provider>
      </ThemeProvider>,
    );
    await screen.findByText("FW-TANGO-04");
    expect(fetchMock.mock.calls.some(([u]) => u === "/api/v2/log-findings/chips")).toBe(false);
    expect(screen.queryAllByTestId("log-finding-chip")).toHaveLength(0);
  });

  it("renders LogFindingChip on VSX and collapsed cluster header rows and on management server rows in By manager view", async () => {
    const clusterDevices = {
      devices: [
        {
          device_id: "dev-vsx-1", vendor_hint: "check_point", enrollment_state: "ENROLLED",
          hostname: "FW-TANGO-04", model: "Quantum", software_version: "R81.20",
          ha_role: "active", cluster_member_ref: "CLS-TANGO", virtual_systems: "VS-1, VS-2",
        },
        {
          device_id: "dev-vsx-2", vendor_hint: "check_point", enrollment_state: "ENROLLED",
          hostname: "FW-TANGO-05", model: "Quantum", software_version: "R81.20",
          ha_role: "standby", cluster_member_ref: "CLS-TANGO", virtual_systems: "VS-1, VS-2",
        },
        {
          device_id: "dev-ha-1", vendor_hint: "palo_alto", enrollment_state: "ENROLLED",
          hostname: "FW-BRAVO-02", model: "PA-5220", software_version: "11.1",
          ha_role: "active", cluster_member_ref: "CLS-BRAVO", virtual_systems: null,
        },
        {
          device_id: "dev-ha-2", vendor_hint: "palo_alto", enrollment_state: "ENROLLED",
          hostname: "FW-BRAVO-03", model: "PA-5220", software_version: "11.1",
          ha_role: "passive", cluster_member_ref: "CLS-BRAVO", virtual_systems: null,
        },
      ],
    };
    const clusterChips = chipsAnswer({
      enabled: true,
      shadow: false,
      chips: [
        { device_id: "dev-vsx-1", state: "FINDINGS", severity: "CRITICAL", count: 2, text: "hw.edac.ue: 45 lines", coverage: summary(4, 4) },
        { device_id: "dev-vsx-2", state: "NO_FINDINGS", severity: null, count: 0, text: "No findings", coverage: summary(4, 4) },
        { device_id: "dev-ha-1", state: "FINDINGS", severity: "ATTENTION", count: 1, text: "pan.hw: 3 lines", coverage: summary(4, 4) },
        { device_id: "dev-ha-2", state: "NO_FINDINGS", severity: null, count: 0, text: "No findings", coverage: summary(4, 4) },
      ],
    });
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url === "/devices") return json(clusterDevices);
      if (url === "/api/v2/log-findings/chips") return json(clusterChips);
      return json({});
    }));
    const { unmount } = render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    // Both the VSX cluster (memberMode === false) and the collapsed non-VSX cluster show their chip immediately on the cluster row.
    await screen.findByText("CRITICAL 2");
    expect(screen.getByText("ATTENTION 1")).toBeTruthy();
    expect(document.querySelectorAll('[data-row="cluster"] [data-testid="log-finding-chip"]').length).toBe(2);
    unmount();

    // Management server row in "By manager" view also renders its LogFindingChip.
    window.localStorage.setItem("nexus.deviceListView", "manager");
    const mgrDevices = {
      devices: [
        { device_id: "dev-mds", vendor_hint: "check_point", role: "management_server", enrollment_state: "ENROLLED", hostname: "FW-ALPHA-01", model: "MDS", software_version: "R81.20", ha_role: null, cluster_member_ref: null },
        { device_id: "dev-gw", vendor_hint: "check_point", role: "gateway", enrollment_state: "ENROLLED", hostname: "FW-SIERRA-06", model: "Quantum", software_version: "R81.20", ha_role: null, cluster_member_ref: null },
      ],
    };
    const mgrChips = chipsAnswer({
      enabled: true,
      shadow: false,
      chips: [
        { device_id: "dev-mds", state: "FINDINGS", severity: "CRITICAL", count: 1, text: "hw.mce: 2 lines", coverage: summary(4, 4) },
      ],
    });
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url === "/devices") return json(mgrDevices);
      if (url === "/api/v2/log-findings/chips") return json(mgrChips);
      if (url.includes("/management-tree")) return json({ domains: [{ domain: "DOM-1", nodes: [{ device_id: "dev-gw", children: [] }] }] });
      return json({});
    }));
    render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-ALPHA-01");
    await screen.findByText("CRITICAL 1");
    expect(document.querySelectorAll('[data-row="manager-head"] [data-testid="log-finding-chip"]').length).toBe(1);
    window.localStorage.removeItem("nexus.deviceListView");
  });

  it("surfaces /api/v2/log-findings/chips errors instead of swallowing them and downgrades NO_FINDINGS to UNKNOWN on truncation", async () => {
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url === "/devices") return json(devicesBody);
      if (url === "/api/v2/log-findings/chips") {
        return Promise.resolve(new Response(JSON.stringify({ error: "BACKEND_UNAVAILABLE" }), {
          status: 500,
          headers: { "content-type": "application/json" },
        }));
      }
      return json({});
    }));
    const { unmount } = render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-TANGO-04");
    expect(await screen.findByTestId("log-chips-error")).toHaveTextContent(/LOG FINDINGS UNKNOWN/);
    expect(screen.getByTestId("log-chips-error")).toHaveTextContent(/BACKEND_UNAVAILABLE/);
    unmount();

    stubInventory(chipsAnswer({
      enabled: true,
      shadow: false,
      truncated: true,
      truncated_note: "more than 50000 open findings in the window; per-device counts are partial",
    }));
    render(<ThemeProvider theme={m3Theme}><InventoryScreen /></ThemeProvider>);
    await screen.findByText("FW-TANGO-04");
    expect(await screen.findByTestId("log-chips-truncated")).toHaveTextContent(/50000 open findings/);
    expect(screen.getByText("CRITICAL 2")).toBeTruthy();
    // dev-sierra was NO_FINDINGS in the raw answer, but truncation must never render green NO FINDINGS.
    expect(screen.queryByText("NO FINDINGS")).toBeNull();
    expect(screen.getAllByText("UNKNOWN").length).toBe(2);
  });

  it("says in plain words why the unusual-message check is off", async () => {
    const p2_status = { p1_enabled: true, p2_enabled: false, frozen_catalog_version: null, template_count: 0, analysed_sources: ["cp_messages", "pan_system"], p2_reason: "NO_FROZEN_CATALOG" };
    stub(findings([], { p2_status }), { ...coverage(4, 4), p2_status });
    view();
    await screen.findByTestId("log-findings-headline");
    openChecked();
    expect(screen.getByTestId("log-findings-pattern-check").textContent).toBe(
      "Unusual-message check: off (no approved message catalog yet); other logs (for example .elg files) stay not analysed until it is on");
    expect(document.body.textContent).not.toMatch(OLD_WORDS);
  });

  it("shows the unusual-message check on with its catalog, and says nothing about it for a server without the block", async () => {
    const p2_status = { p1_enabled: true, p2_enabled: true, frozen_catalog_version: "cat-7", template_count: 42, analysed_sources: ["cp_messages", "pan_system"], p2_reason: "ACTIVE" };
    stub(findings([], { p2_status }), coverage(4, 4));
    const first = view();
    await screen.findByTestId("log-findings-headline");
    openChecked();
    expect(screen.getByTestId("log-findings-pattern-check").textContent).toBe("Unusual-message check: on · catalog cat-7 · 42 message patterns");
    first.unmount();
    stub(findings([]), coverage(4, 4));
    view();
    await screen.findByTestId("log-findings-headline");
    openChecked();
    expect(screen.queryByTestId("log-findings-pattern-check")).toBeNull();
  });
});

describe("finding cards: the four versions", () => {
  it("prints one Versions line on every card, layer A and layer B, and 'unknown' for a version the answer does not carry", async () => {
    stub(findings([
      finding(),
      finding({
        finding_id: "e".repeat(32), layer: "B", phase: "P2", rule_id: "layer-b-statistics", kind: "FLEET_RARE", marker_id: "tpl.cp_messages",
        key_token: "t-synth-versions", severity: "ATTENTION", severity_rule: "B_FLEET_RARE_S_AT_LEAST_0_3", coverage_state: "EVALUATED",
        score: { s: 0.5, r: 0.7, c: 1.0, score: 35, note: "" },
        versions: { masking_rule_set: "", marker_list: "markers-p1-1", config: "p2-config-1", catalog: "cat-1", normaliser: "norm-p2-1" },
      }),
    ], { phase: "P2", layers: ["A", "B"], p2_enabled: true }), coverage(4, 4));
    view();
    await openRows();
    openTechnical();
    const lines = screen.getAllByTestId("finding-versions").map((n) => n.textContent);
    expect(lines).toHaveLength(2);
    expect(lines).toContain("Versions: masking logmask-v8 · markers markers-p1-1 · config p1-config-1 · catalog unknown · normaliser unknown");
    expect(lines).toContain("Versions: masking unknown · markers markers-p1-1 · config p2-config-1 · catalog cat-1 · normaliser norm-p2-1");
  });
});

describe("Templates seen: one device's own template list", () => {
  const tid = (n: number) => `t${String(n).padStart(31, "0")}`;
  const row = (over: Partial<LogDeviceTemplate> = {}): LogDeviceTemplate => ({
    template_id: tid(1), template_text: "kernel: <*> link is down", source_key: "cp_messages", provenance: "PROVISIONAL", template_class: "UNCLASSED",
    lines: 35, days_seen: 7, first_seen: "2026-11-13T03:00:00", last_seen: "2026-11-19T03:05:00", rare: true, rare_reason: null, fleet_devices: 1,
    cohort_devices: 20, evidence: true, evidence_finding_id: "f".repeat(32), ...over,
  });
  const answer = (templates: LogDeviceTemplate[], over: Partial<LogDeviceTemplatesAnswer> = {}): LogDeviceTemplatesAnswer => ({
    state: "OK", device_state: "OK", p2_enabled: true, catalog_version: "cat-1", newest_indexed_day: "2026-11-19", indexed_days_of_device: 7,
    window: { days: 7, from: "2026-11-13", to: "2026-11-19", basis: "closed device-local days; today is not indexed yet" }, time_basis: "DEVICE_LOCAL",
    device: { device_id: DEVICE, hostname: DEVICE }, counts: "lines = counted log lines of this device in the window", total: templates.length,
    shown: templates.length, more: 0, more_text: null, templates, summary: `${templates.length} templates on this device in the window; 7 indexed days of the device`, ...over,
  });
  const open = async () => {
    fireEvent.click(await screen.findByRole("button", { name: /show templates seen/i }));
  };

  it("is collapsed and reads nothing until opened, then lists the rows with what each count counts, and closes again", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-20T09:00:00Z"));
    try {
      deviceTemplates = answer([
        row(),
        row({ template_id: tid(2), template_text: null, lines: 1, days_seen: 1, rare: false, fleet_devices: 4, evidence: false, evidence_finding_id: null }),
      ]);
      stub(findings([finding()]), coverage(4, 4));
      view();
      await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
      expect(screen.queryByTestId("device-templates-body")).toBeNull();
      expect(deviceTemplatesUrls).toEqual([]);
      await open();
      const table = await screen.findByTestId("device-templates-table");
      expect(deviceTemplatesUrls).toEqual([`/api/v2/log-templates?device_id=${DEVICE}&days=7&limit=50`]);
      expect(screen.getByRole("button", { name: /hide templates seen/i }).getAttribute("aria-expanded")).toBe("true");
      const first = screen.getByTestId(`device-template-${tid(1)}`);
      expect(first.textContent).toContain("kernel: <*> link is down");
      expect(first.textContent).toContain("35 lines on 7 of 7 days");
      expect(screen.getAllByTestId("device-template-seen")[0].textContent).toBe("first 2026-11-13 03:00 · last 2026-11-19 03:05 (device-local)");
      expect(screen.getAllByTestId("device-template-rare")[0].textContent).toBe("rare (0 other devices of 20 carried it)");
      expect(screen.getAllByTestId("device-template-evidence")[0].textContent).toBe(`finding ${"f".repeat(32)}`);
      const second = screen.getByTestId(`device-template-${tid(2)}`);
      expect(second.textContent).toContain("UNKNOWN (not in the frozen catalog or the provisional forms)");
      expect(second.textContent).toContain("1 line on 1 of 7 days");
      expect(second.textContent).toContain("not rare (3 other devices of 20 carried it)");
      expect(second.textContent).toContain("no finding cites it");
      expect(screen.getByTestId("device-templates-age").textContent).toBe("Evidence: catalog cat-1; newest indexed day 2026-11-19; window 2026-11-13 to 2026-11-19 (device-local days).");
      expect(table).toBeTruthy();
      fireEvent.click(screen.getByRole("button", { name: /hide templates seen/i }));
      expect(screen.queryByTestId("device-templates-body")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("prints '+N more' when the list is capped, and UNKNOWN for rarity and evidence that could not be judged", async () => {
    deviceTemplates = answer([row({ rare: null, rare_reason: "NOT_ENOUGH_COVERAGE", fleet_devices: null, cohort_devices: null, evidence: null, evidence_finding_id: null })],
      { total: 4, shown: 1, more: 3, more_text: "+3 more" });
    stub(findings([finding()]), coverage(4, 4));
    view();
    await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    await open();
    expect((await screen.findByTestId("device-templates-more")).textContent).toBe("+3 more (1 of 4 shown)");
    expect(screen.getByTestId("device-template-rare").textContent).toBe("rarity UNKNOWN (not enough coverage)");
    expect(screen.getByTestId("device-template-evidence").textContent).toBe("finding state UNKNOWN");
  });

  it("says 'no templates in the window' only for a successful read, and UNKNOWN for an unindexed device", async () => {
    deviceTemplates = answer([], { device_state: "NO_TEMPLATES_IN_WINDOW", summary: "No templates in the window: the device has 7 indexed days and no template count row." });
    stub(findings([finding()]), coverage(4, 4));
    const first = view();
    await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    await open();
    expect((await screen.findByTestId("device-templates-summary")).textContent).toContain("No templates in the window");
    expect(screen.queryByTestId("device-templates-table")).toBeNull();
    first.unmount();
    deviceTemplates = answer([], { device_state: "NOT_INDEXED", indexed_days_of_device: 0, summary: "UNKNOWN: this device has no indexed day in the window, so its templates cannot be listed (not the same as no templates)." });
    stub(findings([finding()]), coverage(4, 4));
    view();
    await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    await open();
    expect((await screen.findByTestId("device-templates-summary")).textContent).toContain("UNKNOWN: this device has no indexed day");
    expect(document.body.textContent).not.toContain("No templates in the window");
  });

  it("shows an unreadable list as UNKNOWN, never as an empty list: a failed request and a NOT_MEASURED answer", async () => {
    deviceTemplates = 500;
    stub(findings([finding()]), coverage(4, 4));
    const first = view();
    await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    await open();
    await screen.findByText("Templates seen: UNKNOWN");
    expect(document.body.textContent).toContain("this is not an empty list");
    expect(screen.queryByTestId("device-templates-table")).toBeNull();
    first.unmount();
    deviceTemplates = {
      state: "NOT_MEASURED", device_state: "NOT_MEASURED", window: { days: 7, from: "2026-11-13", to: "2026-11-19", basis: "" }, time_basis: "DEVICE_LOCAL",
      device: { device_id: DEVICE, hostname: null }, total: null, shown: null, more: null, more_text: null, templates: [],
      summary: "UNKNOWN: the templates of this device could not be read; this is not an empty list.",
    };
    stub(findings([finding()]), coverage(4, 4));
    view();
    await screen.findByText("hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0");
    await open();
    expect((await screen.findByTestId("device-templates-unknown")).textContent).toContain("this is not an empty list");
    expect(document.body.textContent).not.toContain("No templates in the window");
  });
});

describe("Log findings list: window, severity and review-state selector and CSV (design sections 7.2 and 9)", () => {
  const pick = (testId: string, value: string) => fireEvent.change(screen.getByTestId(testId), { target: { value } });
  /** The default (7-day) read answers `base`; a read with other query values answers `list` (a status number is an HTTP error). */
  function stubLists(base: LogFindingsAnswer, list: LogFindingsAnswer | number) {
    const urls: string[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url.startsWith("/api/v2/log-findings?")) {
        urls.push(url);
        if (url === `/api/v2/log-findings?device_id=${DEVICE}&days=7`) return json(base);
        return typeof list === "number" ? json({ error: "X" }, list) : json(list);
      }
      if (url.startsWith("/api/v2/log-findings/coverage")) return json(coverage(4, 4));
      if (url.startsWith("/api/v2/log-findings/retention")) return json({}, 404);
      if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
      return json({}, 404);
    }));
    return urls;
  }
  const older = (over: Partial<LogFinding> = {}) => finding({
    finding_id: "d".repeat(32), marker_id: "hw.mce", key_token: "", severity: "CRITICAL", severity_rule: "ANY_UE", review_state: "ACKNOWLEDGED",
    window_day: "2026-11-10", updated_at: "2026-11-11T08:00:00Z", ...over,
  });

  it("keeps the default selection on today's one request: no second read, and the caption says the rest reads 7 days", async () => {
    const urls = stubLists(findings([finding()]), findings([]));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(urls).toEqual([`/api/v2/log-findings?device_id=${DEVICE}&days=7`]);
    expect(screen.getByTestId("log-list-caption").textContent).toContain("always shows the last 7 days");
    pick("log-list-days", "30");
    pick("log-list-days", "7");
    await screen.findAllByTestId("log-finding-row");
    expect(urls.filter((u) => !u.endsWith("&days=7")).length).toBe(1);
  });

  it("reads one second answer for 30 days + CRITICAL + ACKNOWLEDGED with exactly those query values, and the headline and the timeline stay on the 7-day answer", async () => {
    const urls = stubLists(findings([finding()]), findings([older()], { days: 30 }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "30");
    pick("log-list-severity", "CRITICAL");
    pick("log-list-state", "ACKNOWLEDGED");
    await waitFor(() => expect(screen.getByTestId("log-findings-list-counts").textContent).toBe("1 finding in the last 30 days (severity CRITICAL, review state ACKNOWLEDGED)"));
    expect(urls).toContain(`/api/v2/log-findings?device_id=${DEVICE}&days=30&severity=CRITICAL&state=ACKNOWLEDGED`);
    // each change reads once; the final read carries all three values
    expect(urls[urls.length - 1]).toBe(`/api/v2/log-findings?device_id=${DEVICE}&days=30&severity=CRITICAL&state=ACKNOWLEDGED`);
    await openRows();
    expect(document.getElementById(`log-finding-${"d".repeat(32)}`)).not.toBeNull();
    expect(document.getElementById(`log-finding-${"a".repeat(32)}`)).toBeNull();
    // the headline is still the 7-day answer: one open ATTENTION finding
    expect(headline().textContent).toBe("1 open finding in the last 7 days: 1 ATTENTION.");
  });

  it("shows 'Reading log findings…' while the list loads and the UNKNOWN sentence when it fails, keeping the headline", async () => {
    stubLists(findings([finding()]), 500);
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-severity", "CRITICAL");
    expect(screen.getByTestId("log-findings-list-loading").textContent).toBe("Reading log findings…");
    const unknown = await screen.findByTestId("log-findings-list-unknown");
    expect(unknown.textContent).toMatch(/^Log findings list: UNKNOWN \(.+\)$/);
    expect(screen.queryByTestId("log-findings-list-empty")).toBeNull();
    expect(screen.queryByTestId("log-findings-list-export")).toBeNull();
    expect(headline().getAttribute("data-state")).toBe("FINDINGS");
  });

  it("says what an empty successful list counted: the window and the filters", async () => {
    stubLists(findings([finding()]), findings([], { days: 90 }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "90");
    pick("log-list-state", "CLOSED");
    const empty = await screen.findByTestId("log-findings-list-empty");
    expect(empty.textContent).toBe("No findings match this selection in the last 90 days (any severity, review state CLOSED).");
    expect(screen.queryByTestId("log-findings-list-export")).toBeNull();
  });

  it("names the cut of a truncated list (the server's note and the count shown) and the export title says it is not everything", async () => {
    stubLists(findings([finding()]), findings([older(), older({ finding_id: "e".repeat(32) })], { days: 180, truncated: true, truncated_note: "More findings exist than the list cap." }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "180");
    const note = await screen.findByTestId("log-findings-list-truncated");
    expect(note.textContent).toContain("More findings exist than the list cap.");
    expect(note.textContent).toContain("first 2 of the selection");
    expect(screen.getByTestId("log-findings-list-export").getAttribute("title")).toContain("first 2 findings of the selection, not all of them");
  });

  it("counts what the read limit left out by severity: '+12 more ATTENTION', nothing when the list is complete", async () => {
    stubLists(findings([finding()]), findings([older(), older({ finding_id: "e".repeat(32) })], {
      days: 180, truncated: true, total_matching: 14, overflow_total: 12, overflow_by_severity: { ATTENTION: 12 },
    }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "180");
    const overflow = await screen.findByTestId("log-findings-overflow");
    expect(overflow.textContent).toBe("+12 more ATTENTION");
    expect(overflow.getAttribute("data-critical")).toBe("false");
    expect(screen.getByTestId("log-findings-list-truncated").textContent).toContain("first 2 of the selection");
  });

  it("words a CRITICAL among the left-out findings, in the server's order", async () => {
    stubLists(findings([finding()]), findings([older(), older({ finding_id: "e".repeat(32) })], {
      days: 180, truncated: true, total_matching: 17, overflow_total: 15, overflow_by_severity: { CRITICAL: 3, ATTENTION: 12 },
    }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "180");
    const overflow = await screen.findByTestId("log-findings-overflow");
    expect(overflow.textContent).toBe("+3 more CRITICAL, +12 more ATTENTION: CRITICAL findings are among the ones not listed");
    expect(overflow.getAttribute("data-critical")).toBe("true");
  });

  it("announces left-out CRITICAL findings under the headline and never says 'No findings' for a cut list", async () => {
    stubLists(findings([finding({ review_state: "ACKNOWLEDGED" })], { truncated: true, overflow_total: 2, overflow_by_severity: { CRITICAL: 2 } }), findings([]));
    view();
    const notListed = await screen.findByTestId("log-findings-headline-overflow");
    expect(notListed.textContent).toBe("Not listed: +2 more CRITICAL. CRITICAL findings are among them.");
    expect(headline().textContent).toBe("No open finding is among those listed, but the list was cut short.");
  });

  it("says the left-out count is UNKNOWN when the server could not read it", async () => {
    stubLists(findings([finding()]), findings([older()], { days: 180, truncated: true, overflow_total: null, overflow_by_severity: null }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "180");
    const unknown = await screen.findByTestId("log-findings-overflow");
    expect(unknown.textContent).toBe("the count of the findings left out is UNKNOWN");
    expect(unknown.getAttribute("data-unknown")).toBe("true");
    expect(unknown.textContent).not.toMatch(/\+\d|\b0\b/);
  });

  it("prints no overflow line for a complete list", async () => {
    stubLists(findings([finding()]), findings([older()], { days: 180, truncated: false, total_matching: 1, overflow_total: 0, overflow_by_severity: {} }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "180");
    await screen.findByTestId("log-findings-list-counts");
    expect(screen.queryByTestId("log-findings-overflow")).toBeNull();
    expect(screen.queryByTestId("log-findings-list-truncated")).toBeNull();
  });

  it("downloads exactly the list on screen as CSV, named by the export day only (no device in the file name)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-12T10:00:00Z"));
    stubLists(findings([finding()]), findings([older(), older({ finding_id: "e".repeat(32), severity: "UNKNOWN", marker_id: "" })], { days: 30 }));
    view();
    await screen.findAllByTestId("log-finding-row");
    pick("log-list-days", "30");
    const button = await screen.findByTestId("log-findings-list-export");
    expect(button.getAttribute("title")).toBe("Exports the 2 rows shown as CSV");
    fireEvent.click(button);
    expect(downloadText).toHaveBeenCalledTimes(1);
    const [name, text] = vi.mocked(downloadText).mock.calls[0];
    expect(name).toBe("log-findings-2026-12-12.csv");
    expect(name).not.toContain(DEVICE);
    const lines = String(text).trim().split("\r\n");
    expect(lines.length).toBe(3);
    expect(lines[0]).toContain("finding_id,severity,severity_rule,review_state,kind,marker,window_start,window_end,time_basis,lines,baseline_days,provenance");
    expect(lines[1]).toContain("OK,30,any,any,DEVICE_LOCAL,2026-11-11T08:00:00Z,2,no,0,unmasked,UNKNOWN");
    expect(lines[2]).toContain(`${"e".repeat(32)},UNKNOWN,ANY_UE,ACKNOWLEDGED,MARKER,UNKNOWN,`);
    expect(String(text)).not.toContain(DEVICE);
  });

  it("offers no CSV for a readable but empty default list", async () => {
    stubLists(findings([]), findings([]));
    view();
    await screen.findByTestId("log-findings-headline");
    expect(screen.queryByTestId("log-findings-list-export")).toBeNull();
  });
});

describe("Log findings table: an incident is a tag with a filter, not a wrapper (PO 2026-12-23)", () => {
  const GROUP = "grp-zq7-incident";
  const inc = (c: string, over: Partial<LogFinding> = {}) => finding({ finding_id: c.repeat(32), incident_group: GROUP, ...over });
  const attention = () => inc("a", { window_start: "2026-11-24T00:30:00", window_end: "2026-11-24T04:54:00" });
  const critical = () => inc("b", { marker_id: "hw.mce", key_token: "", severity: "CRITICAL", severity_rule: "ANY_UE", window_start: "2026-11-24T02:10:00", window_end: "2026-11-24T06:20:00" });
  const lone = () => finding({ finding_id: "c".repeat(32), incident_group: "grp-other", marker_id: "kern.oops", key_token: "" });
  const tags = () => screen.queryAllByTestId("log-incident-tag").map((t) => t.textContent);

  it("tags the rows of one incident, filters to it with the earliest start, latest end and worst severity, and clears; the id is never shown", async () => {
    stub(findings([attention(), lone(), critical()]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(tags()).toEqual(["Incident 1", "Incident 1"]);
    expect(screen.queryByTestId("log-incident-header")).toBeNull();
    fireEvent.click(screen.getAllByTestId("log-incident-tag")[0]);
    expect(screen.getByTestId("log-incident-header").textContent).toBe("Incident: 2 findings, 2026-11-24 00:30 to 2026-11-24 06:20 (device-local), worst severity CRITICAL");
    expect(screen.getAllByTestId("log-finding-row")).toHaveLength(2);
    // the tag opens nothing: it only filters
    expect(screen.queryByTestId("log-finding-detail")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show all findings" }));
    expect(screen.getAllByTestId("log-finding-row")).toHaveLength(3);
    fireEvent.change(screen.getByTestId("log-list-incident"), { target: { value: GROUP } });
    expect(screen.getAllByTestId("log-finding-row")).toHaveLength(2);
    expect(document.body.textContent).not.toContain(GROUP);
    expect(document.body.textContent).not.toMatch(/whole incident/);
  });

  it("tags nothing for a lone finding, a different group or an empty group id (an older server)", async () => {
    stub(findings([{ ...attention(), incident_group: "" }, { ...critical(), incident_group: "" }, lone()]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(tags()).toEqual([]);
    expect(screen.queryByTestId("log-list-incident")).toBeNull();
  });

  it("counts only the findings shown: a member hidden by the suppressed toggle leaves no incident, and showing it brings the tag back", async () => {
    stub(findings([attention(), { ...critical(), review_state: "SUPPRESSED" }]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(tags()).toEqual([]);
    fireEvent.click(screen.getByRole("button", { name: "Show suppressed" }));
    expect(tags()).toEqual(["Incident 1", "Incident 1"]);
    fireEvent.click(screen.getByRole("button", { name: "Hide suppressed" }));
    await waitFor(() => expect(tags()).toEqual([]));
  });

  it("keeps the CSV rows and their order as the list came, although the table is ordered worst first", async () => {
    stub(findings([attention(), lone(), critical()]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(screen.getAllByTestId("log-finding-row").map((r) => r.getAttribute("data-severity"))).toEqual(["CRITICAL", "ATTENTION", "ATTENTION"]);
    fireEvent.click(screen.getByTestId("log-findings-list-export"));
    const text = String(vi.mocked(downloadText).mock.calls[0][1]);
    const at = (c: string) => text.indexOf(c.repeat(32));
    expect(at("a")).toBeGreaterThan(-1);
    expect(at("a")).toBeLessThan(at("c"));
    expect(at("c")).toBeLessThan(at("b"));
    expect(text.trim().split("\r\n")).toHaveLength(4);
    expect(text).not.toContain(GROUP);
  });
});

describe("Log findings table: the 33-finding case (PO 2026-12-23)", () => {
  const answer = () => findings(logFindingsFixture("2026-11-24"));

  it("shows ten rows for 33 findings of ten kinds, all closed, with no technical line on the page", async () => {
    stub(answer(), coverage(4, 4));
    view();
    const list = await screen.findAllByTestId("log-finding-row");
    expect(list).toHaveLength(10);
    expect(list.map((r) => r.getAttribute("data-occurrences")).map(Number).reduce((a, b) => a + b, 0)).toBe(33);
    expect(list.every((r) => r.getAttribute("data-open") === "false")).toBe(true);
    expect(list[0].getAttribute("data-severity")).toBe("CRITICAL");
    expect(screen.getByRole("button", { name: /PAN-OS system log reported a critical event, type general/ })).toBeTruthy();
    expect(screen.queryByTestId("log-finding-detail")).toBeNull();
    expect(screen.queryByTestId("finding-score")).toBeNull();
    expect(screen.queryByTestId("finding-versions")).toBeNull();
    expect(headline().textContent).toContain("33 open findings in the last 7 days");
  });

  it("opens a row to its occurrences, shows one of them, and keeps score, versions and pointer in closed technical details", async () => {
    stub(answer(), coverage(4, 4));
    view();
    const list = await screen.findAllByTestId("log-finding-row");
    const row = list.find((r) => r.textContent?.includes("type general") && r.getAttribute("data-severity") === "CRITICAL") as HTMLElement;
    fireEvent.click(row);
    const occurrences = screen.getAllByTestId("log-finding-occurrence");
    expect(occurrences).toHaveLength(8);
    expect(screen.getAllByTestId("log-finding-detail")).toHaveLength(1);
    expect(screen.queryByTestId("finding-score")).toBeNull();
    openTechnical();
    expect(screen.getByTestId("finding-score")).toBeTruthy();
    expect(screen.getByTestId("finding-versions")).toBeTruthy();
    expect(screen.getByTestId("finding-pointer").textContent).toContain("chunk ");
    const second = occurrences[1].getAttribute("data-finding") as string;
    fireEvent.click(within(occurrences[1]).getAllByRole("button")[0]);
    expect(screen.getByTestId("log-finding-detail").getAttribute("data-finding")).toBe(second);
  });

  it("acknowledges all occurrences of a row one by one after a confirmation, and says which failed", async () => {
    const calls: string[] = [];
    let refuse = true;
    const ack = vi.fn(() => Promise.resolve(new Response("{}", { status: 200 })));
    stub(answer(), coverage(4, 4), ack);
    const base = fetch as unknown as (url: string, init?: RequestInit) => Promise<Response>;
    vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
      if (url.includes("/acknowledge")) {
        calls.push(url);
        return refuse && calls.length === 2 ? json({ error: "LOG_FINDING_ACK_NOT_PERMITTED" }, 403) : json({ ...envelope, finding: finding() });
      }
      return base(url, init);
    }));
    view();
    const list = await screen.findAllByTestId("log-finding-row");
    const row = list.find((r) => r.getAttribute("data-occurrences") === "7") as HTMLElement;
    fireEvent.click(within(row).getByRole("button", { name: "Acknowledge all 7" }));
    expect(calls).toEqual([]);
    const dialog = screen.getByTestId("log-finding-ack-all-dialog");
    expect(within(dialog).getByTestId("log-finding-ack-all-list").children).toHaveLength(7);
    fireEvent.click(screen.getByRole("button", { name: "Acknowledge 7" }));
    const failed = await screen.findByTestId("log-finding-ack-all-failed");
    expect(calls).toHaveLength(7);
    expect(failed.textContent).toContain("Acknowledged 6 of 7. 1 failed and stays open:");
    expect(failed.textContent).toContain("LOG_FINDING_ACK_NOT_PERMITTED");
    refuse = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry the 1 failed" }));
    await waitFor(() => expect(screen.queryByTestId("log-finding-ack-all-dialog")).toBeNull());
    expect(calls).toHaveLength(8);
    expect(calls[7]).toBe(calls[1]);
  });

  it("opens the row of a finding when its timeline bar is pressed", async () => {
    stub(findings([finding({ window_day: serverToday(), window_start: `${serverToday()}T00:30:00`, window_end: `${serverToday()}T04:54:00` })]), coverage(4, 4));
    view();
    await screen.findAllByTestId("log-finding-row");
    fireEvent.click(screen.getByTestId("timeline-bar"));
    expect(screen.getByTestId("log-finding-detail").getAttribute("data-finding")).toBe("a".repeat(32));
  });
});
