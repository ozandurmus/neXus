import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { LogFindingsTimeline } from "../src/product-modules/inventory/LogFindingsTimeline";
import type { LogCoverageAnswer, LogFinding, LogFindingsAnswer, LogScenarioCard } from "../src/auth/adminApi";

/** The device timeline as the operator reads it: one line per day, hatch and words for unread, no claim of health. */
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
const countsOf = (day: string) => within(laneOf(day)).getByTestId("timeline-lane-counts").textContent;
const track = (day: string) => within(laneOf(day)).getByTestId("timeline-track");

afterEach(() => vi.restoreAllMocks());

describe("LogFindingsTimeline", () => {
  it("draws one line per day, newest first, with one legend and the axis ticks", () => {
    view([], coverage());
    expect(screen.getAllByTestId("timeline-lane").map((l) => l.getAttribute("data-day"))).toEqual(
      ["2026-11-24", "2026-11-23", "2026-11-22", "2026-11-21", "2026-11-20", "2026-11-19", "2026-11-18"]);
    expect(screen.getByTestId("timeline-caption").textContent).toContain("Times are device-local.");
    expect(screen.getAllByTestId("timeline-legend")).toHaveLength(1);
    for (const tick of ["00", "06", "12", "18", "24"]) expect(screen.getAllByText(tick).length).toBeGreaterThan(0);
  });

  it("writes no word inside the track and gives the day's time span and reason on focus", () => {
    const span = { window_start: "2026-11-24T06:00:00", window_end: "2026-11-24T12:00:00" };
    const gap = { ...win(TODAY, "GAP", "cp_fwd_elg"), reason_sentence: "a collection gap was recorded", window_start: "2026-11-24T18:00:00", window_end: "2026-11-24T21:30:00" };
    view([finding()], coverage({ windows: [{ ...win(TODAY, "EVALUATED"), ...span }, gap] }));
    const lane = laneOf(TODAY);
    expect(lane.getAttribute("data-status")).toBe("PARTLY_READ");
    expect(countsOf(TODAY)).toBe("partly read · 1 ATTENTION");
    expect(track(TODAY).parentElement!.textContent).toBe("");
    expect(track(TODAY).getAttribute("tabindex")).toBe("0");
    expect(track(TODAY).getAttribute("aria-label")).toContain("Logs read 06:00 to 12:00");
    const read = within(lane).getByTestId("timeline-read");
    expect(read.style.left).toBe("25%");
    expect(read.style.width).toBe("25%");
    const unread = within(lane).getByTestId("timeline-unread");
    expect(unread.getAttribute("tabindex")).toBe("0");
    expect(unread.getAttribute("aria-label")).toBe("Not read 18:00 to 21:30: fwd.elg: a collection gap was recorded");
  });

  it("marks a partly read day with a band when the unread hours are not known", () => {
    view([], coverage({ windows: [win(TODAY, "EVALUATED"), { ...win(TODAY, "NOT_COLLECTED"), reason_sentence: "no run outcome was recorded" }] }));
    const band = within(laneOf(TODAY)).getByTestId("timeline-unread-unplaced");
    expect(band.getAttribute("aria-label")).toBe("Not read, hours not known: messages: no run outcome was recorded");
    expect(countsOf(TODAY)).toBe("partly read · nothing found");
  });

  it("tells no record, not read and read apart in words, and claims no health", () => {
    view([], coverage({ windows: [win("2026-11-23", "GAP"), win("2026-11-22", "EVALUATED")] }));
    expect(countsOf(TODAY)).toBe("no record");
    expect(countsOf("2026-11-23")).toBe("not read");
    expect(countsOf("2026-11-22")).toBe("nothing found");
    expect(within(laneOf(TODAY)).queryByTestId("timeline-read")).toBeNull();
    expect(screen.getByTestId("timeline-unknown-note").textContent).toContain("does not mean nothing happened");
    expect(screen.getByTestId("log-findings-timeline").textContent).not.toMatch(/healthy|all clear/i);
  });

  it("shows no row and no box for a source that is not analysed", () => {
    view([], coverage({ windows: [win(TODAY, "EVALUATED"), win(TODAY, "UNSUPPORTED", "cp_cpd_elg"), win(TODAY, "UNSUPPORTED", "cp_fwd_elg")] }));
    const lane = laneOf(TODAY);
    expect(lane.getAttribute("data-status")).toBe("READ");
    expect(within(lane).queryByTestId("timeline-unread")).toBeNull();
    expect(within(lane).queryByTestId("timeline-unread-unplaced")).toBeNull();
    expect(screen.getByTestId("log-findings-timeline").textContent).not.toMatch(/cpd\.elg|fwd\.elg|UNSUPPORTED|EVALUATED|clock position|stretch|anchor|\bP1\b/);
  });

  it("gives a finding bar an accessible label with its title, and scrolls to its card on click", () => {
    const card = document.createElement("div");
    card.id = `log-finding-${"a".repeat(32)}`;
    const scroll = vi.fn();
    card.scrollIntoView = scroll;
    document.body.appendChild(card);
    view([finding()], coverage({ windows: [win(TODAY, "EVALUATED")] }));
    const bar = screen.getByRole("button", { name: "ATTENTION hw.edac.ce on CPU_SrcID#1_MC#0_Chan#2_DIMM#0, 00:30 to 04:54" });
    expect(bar.textContent).toBe("");
    fireEvent.click(bar);
    expect(scroll).toHaveBeenCalledTimes(1);
    card.remove();
  });

  it("marks a reboot with an accessible label; a reboot is not a button", () => {
    view([], coverage({ windows: [win(TODAY, "EVALUATED")], boot_anchors: [{ at: "2026-11-24T03:05:09", day: TODAY }] }));
    const boot = screen.getByRole("img", { name: "reboot 03:05" });
    expect(laneOf(TODAY).contains(boot)).toBe(true);
    expect(countsOf(TODAY)).toBe("1 reboot");
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.queryByTestId("timeline-boots-unknown")).toBeNull();
  });

  it("says when reboots are missing from the answer or cut at the cap", () => {
    const { unmount } = view([], coverage());
    expect(screen.getByTestId("timeline-boots-unknown").textContent).toContain("UNKNOWN");
    unmount();
    view([], coverage({ boot_anchors: [], boot_anchors_truncated: true }));
    expect(screen.getByTestId("timeline-boot-truncated").textContent).toContain("older ones are not");
  });

  it("says the card read reached its limit, and nothing for an answer without cards", () => {
    const card: LogScenarioCard = {
      card_id: "card.memory.dimm", name: "card.memory.dimm", device_id: "FW-TANGO-04", window_day: TODAY, state: "RAISED", severity: "ATTENTION",
      severity_rule: "ANY_UE", provenance: "PROVISIONAL", labels: [], evidence: [], action_text: null, finding_ids: ["a".repeat(32)], review_state: "OPEN", reason: null,
    };
    const withCards = (extra: Partial<LogFindingsAnswer>) => render(
      <ThemeProvider theme={m3Theme}><LogFindingsTimeline findings={{ ...findings([finding()]), ...extra }} coverage={coverage()} today={TODAY} /></ThemeProvider>);
    const first = withCards({ cards: [card], cards_complete: false });
    expect(screen.getByTestId("timeline-cards-incomplete").textContent).toContain("a card may be missing");
    expect(within(laneOf(TODAY)).getByTestId("timeline-bar").getAttribute("aria-label")).toContain("feeds card card.memory.dimm");
    first.unmount();
    withCards({ cards_complete: false });
    expect(screen.queryByTestId("timeline-cards-incomplete")).toBeNull();
  });
});
