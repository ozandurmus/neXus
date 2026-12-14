import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { LogFindingsTimeline } from "../src/product-modules/inventory/LogFindingsTimeline";
import type { LogCoverageAnswer, LogFinding, LogFindingsAnswer, LogScenarioCard } from "../src/auth/adminApi";

/** The device timeline as the operator reads it: hatch and word for UNKNOWN, accessible bars and markers, no claim of health. */
const TODAY = "2026-11-24";
const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: TODAY, window_start: "2026-11-24T00:30:00",
  window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "EVALUATED",
  evidence_pointers: [], versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
  review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null, ...over,
});
const findings = (list: LogFinding[]): LogFindingsAnswer => ({ ...envelope, device_id: "FW-TANGO-04", days: 7, truncated: false, findings: list });
const win = (day: string, state: string, source = "cp_messages") => ({ source_key: source, job_id: "job", window_day: day, state, reason: "R", history_days: 30 });
const coverage = (over: Partial<LogCoverageAnswer> = {}): LogCoverageAnswer => ({
  ...envelope, device_id: "FW-TANGO-04", window_days: 7, summary: { windows_total: 0, windows_evaluated: 0, by_state: {}, counts: "" },
  sources: [], windows: [], ...over,
});
const view = (f: LogFinding[], c: LogCoverageAnswer) => render(
  <ThemeProvider theme={m3Theme}><LogFindingsTimeline findings={findings(f)} coverage={c} today={TODAY} /></ThemeProvider>);
const laneOf = (day: string) => screen.getAllByTestId("timeline-lane").find((l) => l.getAttribute("data-day") === day)!;

afterEach(() => vi.restoreAllMocks());

describe("LogFindingsTimeline window reasons", () => {
  it("keeps the cell text short and reads the reason sentence in the hover title and the accessible name", () => {
    const sentence = "no run outcome was recorded for this source and collection job";
    view([], coverage({ windows: [{ ...win(TODAY, "NOT_COLLECTED"), reason: "NO_RUN_RECORD", reason_sentence: sentence }] }));
    const cell = within(laneOf(TODAY)).getByTestId("timeline-window");
    expect(cell.textContent).toBe("NOT_COLLECTED · UNKNOWN");
    expect(cell.getAttribute("title")).toContain(`UNKNOWN: ${sentence}`);
    expect(cell.getAttribute("aria-label")).toContain(sentence);
  });
});

describe("LogFindingsTimeline", () => {
  it("draws one lane per day, newest first, with the device-local caption and the axis ticks", () => {
    view([], coverage());
    expect(screen.getAllByTestId("timeline-lane").map((l) => l.getAttribute("data-day"))).toEqual(
      ["2026-11-24", "2026-11-23", "2026-11-22", "2026-11-21", "2026-11-20", "2026-11-19", "2026-11-18"]);
    expect(screen.getByTestId("timeline-caption").textContent).toContain("times are device-local");
    for (const tick of ["00", "06", "12", "18", "24"]) expect(screen.getAllByText(tick).length).toBeGreaterThan(0);
  });

  it("shades a non-evaluated window with a hatch and a word, and does not hatch an evaluated one", () => {
    view([], coverage({ windows: [win(TODAY, "GAP"), win(TODAY, "EVALUATED")] }));
    const cells = within(laneOf(TODAY)).getAllByTestId("timeline-window");
    const gap = cells.find((c) => c.getAttribute("data-state") === "GAP")!;
    const ok = cells.find((c) => c.getAttribute("data-state") === "EVALUATED")!;
    expect(gap.getAttribute("data-hatched")).toBe("true");
    expect(gap.textContent).toBe("GAP · UNKNOWN");
    expect(ok.getAttribute("data-hatched")).toBe("false");
    expect(ok.textContent).toBe("EVALUATED");
  });

  it("draws a day without coverage as UNKNOWN and claims no health while a window is not evaluated", () => {
    view([], coverage({ windows: [win("2026-11-23", "GAP")] }));
    const none = laneOf(TODAY);
    expect(none.getAttribute("data-has-coverage")).toBe("false");
    expect(within(none).getByTestId("timeline-no-coverage").textContent).toBe("no coverage (UNKNOWN)");
    expect(within(none).getByTestId("timeline-track").getAttribute("data-hatched")).toBe("true");
    expect(screen.getByTestId("timeline-unknown-note").textContent).toContain("not a statement of health");
    expect(screen.getByTestId("log-findings-timeline").textContent).not.toMatch(/healthy|no findings|all clear/i);
  });

  it("gives a finding bar an accessible label with its title, and scrolls to its card on click", () => {
    const card = document.createElement("div");
    card.id = `log-finding-${"a".repeat(32)}`;
    const scroll = vi.fn();
    card.scrollIntoView = scroll;
    document.body.appendChild(card);
    view([finding()], coverage({ windows: [win(TODAY, "EVALUATED")] }));
    const bar = screen.getByRole("button", { name: "ATTENTION hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0, 00:30 to 04:54" });
    expect(bar.getAttribute("title")).toBe(bar.getAttribute("aria-label"));
    expect(bar.textContent).toBe("hw.edac.ce");
    fireEvent.click(bar);
    expect(scroll).toHaveBeenCalledTimes(1);
    card.remove();
  });

  it("marks a boot with an accessible label and prints the server's counting sentence; boots are not buttons", () => {
    view([], coverage({
      windows: [win(TODAY, "EVALUATED")], boot_anchors: [{ at: "2026-11-24T03:05:09", day: TODAY }],
      boot_anchors_counts: "kern.boot anchors seen in stored evidence for the last 7 days; a boot with no stored evidence is not shown",
    }));
    const boot = screen.getByRole("img", { name: "boot 03:05" });
    expect(laneOf(TODAY).contains(boot)).toBe(true);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByTestId("timeline-boot-counts").textContent).toContain("a boot with no stored evidence is not shown");
    expect(screen.queryByTestId("timeline-boot-truncated")).toBeNull();
  });

  it("says when boot anchors are missing from the answer or cut at the cap", () => {
    const { unmount } = view([], coverage());
    expect(screen.getByTestId("timeline-boot-counts").textContent).toContain("not reported by this server (UNKNOWN)");
    unmount();
    view([], coverage({ boot_anchors: [], boot_anchors_counts: "kern.boot anchors", boot_anchors_truncated: true }));
    expect(screen.getByTestId("timeline-boot-truncated").textContent).toContain("older anchors are not drawn");
  });

  it("prints counted numbers for a lane and never an expected number", () => {
    view([finding()], coverage({ windows: [win(TODAY, "EVALUATED"), win(TODAY, "EVALUATED"), win(TODAY, "GAP")] }));
    const text = within(laneOf(TODAY)).getByTestId("timeline-lane-summary").textContent!;
    expect(text).toBe("3 windows recorded, 2 evaluated, 1 UNKNOWN · 1 finding drawn · 0 boot anchors");
    expect(text).not.toMatch(/expected/i);
  });

  it("folds pure-UNSUPPORTED sources into one expandable hatched summary and keeps analysed sources visible", () => {
    view([], coverage({ windows: [
      win(TODAY, "EVALUATED", "cp_messages"), win(TODAY, "UNSUPPORTED", "cp_cpd_elg"), win(TODAY, "UNSUPPORTED", "cp_cpd_elg"),
      win(TODAY, "UNSUPPORTED", "cp_fwd_elg"),
    ] }));
    const lane = laneOf(TODAY);
    expect(within(lane).getByTestId("timeline-coverage-divider").textContent).toBe("Coverage windows (a stretch is the span of the window's stored lines; a cell has no clock position)");
    expect(within(lane).getAllByTestId("timeline-window")).toHaveLength(1);
    expect(within(lane).getByTestId("timeline-clock-unknown").textContent).toBe("clock position UNKNOWN:");
    const toggle = within(lane).getByTestId("timeline-unsupported-toggle");
    expect(toggle.textContent).toContain("2 sources not analysed in P1 (UNSUPPORTED · UNKNOWN)");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const cells = within(lane).getAllByTestId("timeline-window");
    expect(cells).toHaveLength(4);
    expect(cells.filter((c) => c.getAttribute("data-hatched") === "true")).toHaveLength(3);
  });

  it("draws a window with a stored line span as a stretch with its device-local title, and hatches an unevaluated one", () => {
    const span = { window_start: "2026-11-24T06:00:00", window_end: "2026-11-24T12:00:00" };
    view([], coverage({ windows: [{ ...win(TODAY, "EVALUATED"), ...span }, { ...win(TODAY, "GAP", "cp_fwd_elg"), window_start: "2026-11-24T18:00:00", window_end: "2026-11-24T21:30:00" }] }));
    const lane = laneOf(TODAY);
    expect(within(lane).queryAllByTestId("timeline-window")).toHaveLength(0);
    const stretches = within(lane).getAllByTestId("timeline-window-stretch");
    expect(stretches).toHaveLength(2);
    const ok = stretches.find((s) => s.getAttribute("data-state") === "EVALUATED")!;
    expect(ok.getAttribute("title")).toContain("window 06:00 to 12:00 (device-local), first to last stored line");
    expect(ok.getAttribute("data-hatched")).toBe("false");
    expect(ok.style.left).toBe("25%");
    expect(ok.style.width).toBe("25%");
    const gap = stretches.find((s) => s.getAttribute("data-state") === "GAP")!;
    expect(gap.getAttribute("data-hatched")).toBe("true");
    expect(gap.textContent).toBe("GAP · UNKNOWN");
    expect(within(lane).getAllByTestId("timeline-source-track")).toHaveLength(2); // one sub-row per source
    expect(within(lane).queryByTestId("timeline-clock-unknown")).toBeNull();
  });

  it("keeps a window without a span as a cell labelled clock position UNKNOWN, next to a placed one, and leaves a no-coverage day unchanged", () => {
    view([], coverage({ windows: [
      { ...win(TODAY, "EVALUATED"), window_start: "2026-11-24T06:00:00", window_end: "2026-11-24T07:00:00" },
      { ...win(TODAY, "GAP"), job_id: "job-2", window_start: null, window_end: null },
    ] }));
    const lane = laneOf(TODAY);
    expect(within(lane).getAllByTestId("timeline-window-stretch")).toHaveLength(1);
    const cell = within(lane).getByTestId("timeline-window");
    expect(cell.textContent).toBe("GAP · UNKNOWN");
    expect(cell.getAttribute("title")).toContain("clock position UNKNOWN");
    expect(within(lane).getByTestId("timeline-clock-unknown").textContent).toBe("clock position UNKNOWN:");
    const none = laneOf("2026-11-23");
    expect(within(none).getByTestId("timeline-no-coverage").textContent).toBe("no coverage (UNKNOWN)");
    expect(within(none).queryAllByTestId("timeline-window-stretch")).toHaveLength(0);
  });

  it("draws a stretch across midnight on both days", () => {
    view([], coverage({ windows: [{ ...win("2026-11-23", "EVALUATED"), window_start: "2026-11-23T23:00:00", window_end: "2026-11-24T01:00:00" }] }));
    expect(within(laneOf("2026-11-23")).getAllByTestId("timeline-window-stretch")).toHaveLength(1);
    expect(within(laneOf(TODAY)).getAllByTestId("timeline-window-stretch")).toHaveLength(1);
  });

  describe("scenario card names", () => {
    const FA = "a".repeat(32);
    const card = (over: Partial<LogScenarioCard> = {}): LogScenarioCard => ({
      card_id: "card.memory.dimm", name: "card.memory.dimm", device_id: "FW-TANGO-04", window_day: TODAY, state: "RAISED", severity: "ATTENTION",
      severity_rule: "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: [], evidence: [], action_text: null, finding_ids: [FA],
      review_state: "OPEN", reason: null, ...over,
    });
    const viewWith = (extra: Partial<LogFindingsAnswer>) => render(
      <ThemeProvider theme={m3Theme}>
        <LogFindingsTimeline findings={{ ...findings([finding({ finding_id: FA })]), ...extra }} coverage={coverage()} today={TODAY} />
      </ThemeProvider>);

    it("shows the card name and its severity word on the lane and the bar", () => {
      viewWith({ cards: [card()], cards_complete: true });
      const chip = within(laneOf(TODAY)).getByText("card.memory.dimm ATTENTION");
      expect(chip.getAttribute("data-card-chip")).toBe("card.memory.dimm");
      const bar = within(laneOf(TODAY)).getByTestId("timeline-bar");
      expect(bar.textContent).toBe("hw.edac.ce - card.memory.dimm");
      expect(bar.getAttribute("aria-label")).toContain("feeds card card.memory.dimm");
      expect(screen.queryByText(/reached its limit/)).toBeNull();
    });

    it("says suppressed in the chip text of a SUPPRESSED card", () => {
      viewWith({ cards: [card({ review_state: "SUPPRESSED" })], cards_complete: true });
      const chip = within(laneOf(TODAY)).getByText("card.memory.dimm ATTENTION · suppressed");
      expect(chip.getAttribute("data-suppressed")).toBe("true");
    });

    it("adds the incomplete-read sentence to the caption when cards_complete is false", () => {
      viewWith({ cards: [card()], cards_complete: false });
      expect(screen.getByTestId("timeline-caption").textContent).toContain(
        "The findings read reached its limit: a card may be missing, so a bar without a card name is not proof that no card was built.");
    });

    it("prints no card text and no sentence when the answer carries no cards", () => {
      viewWith({ cards_complete: false });
      expect(document.querySelector("[data-card-chip]")).toBeNull();
      expect(screen.getByTestId("timeline-caption").textContent).not.toContain("reached its limit");
      expect(within(laneOf(TODAY)).getByTestId("timeline-bar").textContent).toBe("hw.edac.ce");
    });

    it("draws no chip for a card whose findings are not drawn", () => {
      viewWith({ cards: [card({ finding_ids: ["f".repeat(32)] })], cards_complete: true });
      expect(document.querySelector("[data-card-chip]")).toBeNull();
    });
  });
});
