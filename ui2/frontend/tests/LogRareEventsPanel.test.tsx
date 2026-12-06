import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogRareAnswer, LogRareDetailAnswer, LogRareTemplate } from "../src/auth/adminApi";
import { LogRareEventsPanel } from "../src/components/settings/LogRareEventsPanel";
import { sourceLabel } from "../src/screens/DeviceLogsPanel";
import { downloadText } from "../src/screens/DeviceShared";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Administration > Notifications and logging > Rare log events (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9).
 * Synthetic data only: opaque template ids, vocabulary forms and FW-TANGO-NN pseudonyms, never a log line.
 */
const api = vi.hoisted(() => ({ list: vi.fn(), one: vi.fn(), masked: vi.fn(), read: vi.fn() }));

vi.mock("../src/screens/DeviceShared", async (original) => ({ ...(await original<typeof import("../src/screens/DeviceShared")>()), downloadText: vi.fn() }));
vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return { ...actual, getLogRareTemplates: api.list, getLogRareTemplate: api.one, responsesAreMasked: api.masked, getSystemLogText: api.read };
});

const T1 = `t${"1".padStart(31, "0")}`;
const P1 = `p${"2".padStart(31, "0")}`;

const row = (over: Partial<LogRareTemplate>): LogRareTemplate => ({
  template_id: T1, template_text: "kernel: <*> link is down", source_key: "cp_messages", provenance: "PROVISIONAL", severity_weight: 0.3,
  template_class: "UNCLASSED", devices: 2, cohort_devices: 20, fleet_first_seen: "2026-10-01", fleet_first_seen_basis: "CATALOG",
  first_counted_day: "2026-11-13", lines: 14, trend: "RISING", max_score: 41.5, ...over,
});

const envelope = {
  p2_enabled: true, catalog_version: "cat-3", window: { days: 7, from: "2026-11-13", to: "2026-11-19", basis: "closed device-local days; today is not indexed yet" },
  time_basis: "DEVICE_LOCAL",
  coverage: [{ source_key: "cp_messages", cohort_devices: 20, cohort_devices_needed: 10, device_days_needed: 7, indexed_days: 7, newest_indexed_day: "2026-11-19", judged: true }],
  cohort_devices: 20, indexed_days: 7, newest_indexed_day: "2026-11-19",
  counts: "devices = distinct devices with a count row of the template in the window; cohort = devices with at least 7 indexed days",
} as const;

const okAnswer: LogRareAnswer = {
  ...envelope, state: "OK", summary: "2 rare templates; 20 devices over 7 indexed days", total: 5, shown: 2, more: 3, more_text: "+3 more",
  templates: [row({}), row({ template_id: P1, template_text: "update service failed code <NUM>", provenance: "PROVISIONAL", fleet_first_seen: null,
    fleet_first_seen_basis: "UNKNOWN", trend: "UNKNOWN", max_score: null, devices: 1 })],
};

const detail: LogRareDetailAnswer = {
  ...envelope, state: "OK", summary: "2 devices over 7 indexed days",
  template: {
    ...row({}), rare: true, other_devices: 1, rare_reason: null,
    daily: [{ day: "2026-11-13", lines: 4, devices: 2, indexed: true }, { day: "2026-11-14", lines: 0, devices: 0, indexed: false }],
    device_list: [{ device_id: "dev-001", hostname: "FW-TANGO-04" }, { device_id: "dev-002", hostname: "FW-JULIET-06" }],
    devices_total: 52, devices_more: 50, devices_more_text: "+50 more",
    findings: [{ finding_id: "f".repeat(32), device_id: "dev-001", hostname: "FW-TANGO-04", severity: "ATTENTION", score: 41.5, review_state: "OPEN", window_day: "2026-11-18" }],
    findings_total: 1, findings_total_is_lower_bound: false, findings_more: 0, findings_more_text: null,
    examples: [
      { device: "FW-TANGO-04", source: "cp_messages", day: "2026-11-18", chunk_id: "chunk-a", offset: 100, length: 80 },
      { device: "FW-JULIET-06", source: "cp_messages", day: "2026-11-17", chunk_id: "chunk-b", offset: 200, length: 80 },
      { device: "FW-BRAVO-02", source: "cp_messages", day: "2026-11-15", chunk_id: "chunk-c", offset: 300, length: 80 },
    ],
    examples_state: "OK",
  },
};

/** Masked synthetic page (FW-TANGO-04, 192.0.2.x). */
const page = (text: string, masked = true) => ({
  text, masked_text: null, masked, source: "cp_messages", offset: 0, next_offset: text.length, eof: true, lines: 1, mask_rules: "logmask-v8",
});

function mount() {
  return render(<ThemeProvider theme={m3Theme}><LogRareEventsPanel /></ThemeProvider>);
}

describe("LogRareEventsPanel", () => {
  beforeEach(() => {
    vi.mocked(downloadText).mockReset();
    api.list.mockReset().mockResolvedValue(okAnswer);
    api.one.mockReset().mockResolvedValue(detail);
    api.masked.mockReset().mockReturnValue(false);
    api.read.mockReset().mockImplementation(async (chunk: string) => page(`link down on FW-TANGO-04 192.0.2.7 (${chunk})\nnext line\n`));
  });
  afterEach(() => vi.unstubAllGlobals());

  it("lists the rare templates with their columns, what the counts count and the age of the evidence", async () => {
    mount();
    const table = await screen.findByTestId("rare-table");
    expect(within(table).getByText("kernel: <*> link is down")).toBeInTheDocument();
    expect(within(screen.getByTestId(`rare-row-${T1}`)).getByText("2 of 20 devices")).toBeInTheDocument();
    expect(screen.getByTestId(`rare-row-${T1}`)).toHaveTextContent("RISING");
    expect(screen.getByTestId(`rare-row-${T1}`)).toHaveTextContent("41.5");
    expect(screen.getByTestId(`rare-row-${T1}`)).toHaveTextContent("2026-10-01");
    // a provisional template with no known fleet first-seen day says UNKNOWN and has no score
    expect(screen.getByTestId(`rare-row-${P1}`)).toHaveTextContent("UNKNOWN");
    expect(screen.getByTestId(`rare-row-${P1}`)).toHaveTextContent("no finding");
    expect(screen.getByTestId("rare-evidence-age")).toHaveTextContent("catalog cat-3; newest indexed day 2026-11-19");
    expect(screen.getByTestId("rare-counts")).toHaveTextContent("devices = distinct devices");
    expect(screen.getByTestId("rare-more")).toHaveTextContent("+3 more (2 of 5 shown)");
    expect(screen.getByTestId("rare-summary")).toHaveTextContent("20 devices over 7 indexed days");
    expect(screen.queryByTestId("rare-state-word")).toBeNull();
    // read-only: no button acts, only the expanders and Refresh
    expect(screen.queryByRole("button", { name: /acknowledge|suppress|freeze|save/i })).toBeNull();
  });

  it("expands a row to its devices, per-day counts and findings from the detail route", async () => {
    mount();
    fireEvent.click(await screen.findByRole("button", { name: `Show devices of ${T1}` }));
    const detailBox = await screen.findByTestId(`rare-detail-${T1}`);
    expect(api.one).toHaveBeenCalledWith(T1, 7);
    expect(within(screen.getByTestId("rare-devices")).getByText("FW-TANGO-04")).toBeInTheDocument();
    expect(screen.getByTestId("rare-devices-more")).toHaveTextContent("+50 more");
    expect(screen.getByTestId("rare-daily")).toHaveTextContent("11-13: 4 / 2");
    // an unindexed day is UNKNOWN, never a zero
    expect(screen.getByTestId("rare-daily")).toHaveTextContent("11-14: UNKNOWN");
    expect(detailBox).toHaveTextContent("ATTENTION score 41.5 · OPEN · FW-TANGO-04 · 2026-11-18");
    expect(detailBox).toHaveTextContent("Rare: 1 other device(s) of 20 carried it");
    fireEvent.click(screen.getByRole("button", { name: `Hide devices of ${T1}` }));
    expect(screen.queryByTestId(`rare-detail-${T1}`)).toBeNull();
  });

  const openDetail = async () => {
    mount();
    fireEvent.click(await screen.findByRole("button", { name: `Show devices of ${T1}` }));
    await screen.findByTestId(`rare-detail-${T1}`);
  };

  it("reads no line before the click, then up to three masked first lines labelled with device, day and source", async () => {
    await openDetail();
    expect(api.read).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Show an example" }));
    await screen.findByText("link down on FW-TANGO-04 192.0.2.7 (chunk-a)");
    await screen.findByText("link down on FW-TANGO-04 192.0.2.7 (chunk-b)");
    await screen.findByText("link down on FW-TANGO-04 192.0.2.7 (chunk-c)");
    expect(api.read).toHaveBeenCalledTimes(3);
    expect(api.read).toHaveBeenCalledWith("chunk-a", { offset: 100, limit: 1024, unmasked: false });
    for (const call of api.read.mock.calls) expect(call[1].unmasked).toBe(false);
    expect(document.body.textContent).not.toContain("next line");
    const lines = screen.getAllByTestId("template-example-line");
    expect(lines).toHaveLength(3);
    expect(lines[0]).toHaveTextContent("FW-TANGO-04 · 2026-11-18");
    expect(lines[1]).toHaveTextContent("FW-JULIET-06 · 2026-11-17");
    expect(lines[0]).toHaveTextContent("syslog-view chunk-a offset=100 limit=1024");
    expect(within(lines[0]).getByRole("button", { name: "Copy command" })).toBeInTheDocument();
    expect(screen.getByTestId("template-example-summary")).toHaveTextContent("3 example lines shown of 3 pointers");
  });

  it("refuses a page the server did not mask and says expired and not-found per example", async () => {
    api.read.mockImplementation(async (chunk: string) => {
      if (chunk === "chunk-a") return page("raw-looking line\n", false);
      if (chunk === "chunk-b") throw { status: 410, body: { error: "SYSTEM_LOG_CHUNK_PRUNED" } };
      return page("");
    });
    await openDetail();
    fireEvent.click(screen.getByRole("button", { name: "Show an example" }));
    await screen.findByText("MASKING_NOT_APPLIED: could not be read");
    await screen.findByText(/evidence expired \(the chunk was removed by retention\); the template keeps its counts/);
    await screen.findByText("line not found at this offset");
    expect(document.body.textContent).not.toContain("raw-looking line");
    expect(screen.getByTestId("template-example-summary")).toHaveTextContent("0 example lines shown of 3 pointers");
  });

  it.each([
    ["NO_STORED_POINTER", "no pointer to a line is stored"],
    ["NOT_MEASURED", "this is not \"no example\""],
  ] as const)("%s names the reason and offers no button or read", async (state, word) => {
    api.one.mockResolvedValue({ ...detail, template: { ...detail.template!, examples: [], examples_state: state } });
    await openDetail();
    expect(screen.getByTestId("template-example-reason")).toHaveTextContent(word);
    expect(screen.queryByRole("button", { name: "Show an example" })).toBeNull();
    expect(api.read).not.toHaveBeenCalled();
  });

  it("re-reads the list when the window changes", async () => {
    mount();
    await screen.findByTestId("rare-table");
    expect(api.list).toHaveBeenLastCalledWith(7, "");
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Window" }));
    fireEvent.click(await screen.findByRole("option", { name: "last 14 days" }));
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith(14, ""));
  });

  it.each([
    ["P2_OFF", "switched off"],
    ["NO_FROZEN_CATALOG", "No template catalog is frozen"],
    ["NOT_ENOUGH_COVERAGE", "UNKNOWN, not \"nothing rare\""],
  ] as const)("%s says why nothing is shown and never reads as nothing rare", async (state, word) => {
    api.list.mockResolvedValue({
      ...okAnswer, state, total: 0, shown: 0, more: 0, more_text: null, templates: [], catalog_version: null, newest_indexed_day: null,
      summary: state === "NOT_ENOUGH_COVERAGE" ? "Not enough coverage to judge rarity: 4 devices have at least 7 indexed days (at least 10 needed) and 7 days of the window are indexed." : "nothing",
      coverage: [{ ...envelope.coverage[0], cohort_devices: 4, judged: false }],
    });
    mount();
    expect(await screen.findByTestId("rare-state")).toHaveTextContent(state);
    expect(screen.getByTestId("rare-state-word")).toHaveTextContent(word);
    expect(screen.queryByTestId("rare-table")).toBeNull();
    expect(screen.queryByText(/No rare templates/)).toBeNull();
    expect(screen.getByTestId("rare-coverage")).toHaveTextContent("NOT judged");
    expect(screen.getByTestId("rare-evidence-age")).toHaveTextContent("no indexed day in the window");
  });

  it("an OK answer with no rare template still carries the coverage counts", async () => {
    api.list.mockResolvedValue({ ...okAnswer, total: 0, shown: 0, more: 0, more_text: null, templates: [], summary: "No rare templates; 20 devices over 7 indexed days" });
    mount();
    expect(await screen.findByTestId("rare-summary")).toHaveTextContent("No rare templates; 20 devices over 7 indexed days");
    expect(screen.queryByTestId("rare-table")).toBeNull();
    expect(screen.queryByTestId("rare-more")).toBeNull();
  });

  it("shows the masked flag when the server masked the answer", async () => {
    api.masked.mockReturnValue(true);
    mount();
    expect(await screen.findByText("Masked view: device names are pseudonyms")).toBeInTheDocument();
  });

  it("says a refusal is a restriction, not a fault", async () => {
    api.list.mockRejectedValue({ status: 403, body: { error: "ACTION_REFUSED" } });
    mount();
    expect(await screen.findByText(/Rare log events/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  describe("CSV export of the shown rows", () => {
    const exportButton = () => screen.getByRole("button", { name: "Export shown rows as CSV" });

    it("is enabled for an OK answer with rows, says in its title that the cut rows are not exported, and downloads the shown rows", async () => {
      api.masked.mockReturnValue(true);
      mount();
      await screen.findByTestId("rare-table");
      expect(exportButton()).toBeEnabled();
      expect(exportButton()).toHaveAttribute("title", "Exports the 2 rows shown, not the 5; narrow the window or source to see the rest");
      fireEvent.click(exportButton());
      expect(downloadText).toHaveBeenCalledTimes(1);
      const [name, csv] = vi.mocked(downloadText).mock.calls[0];
      expect(name).toBe("log-rare-events-2026-11-13_2026-11-19.csv");
      const lines = String(csv).trim().split("\r\n");
      expect(lines).toHaveLength(3);
      expect(lines[0].startsWith("state,window_from,window_to,time_basis,catalog_version,newest_indexed_day,rows_shown,rows_total,view,template_id")).toBe(true);
      expect(lines[1]).toContain("OK,2026-11-13,2026-11-19,DEVICE_LOCAL,cat-3,2026-11-19,2,5,masked");
      expect(lines[2]).toContain("UNKNOWN");
      expect(lines[2]).toContain("no finding");
    });

    it("puts the source in the file name and says unmasked for a session that is not masked", async () => {
      mount();
      await screen.findByTestId("rare-table");
      fireEvent.mouseDown(screen.getByRole("combobox", { name: "Source" }));
      fireEvent.click(await screen.findByRole("option", { name: sourceLabel("cp_messages") }));
      await waitFor(() => expect(api.list).toHaveBeenLastCalledWith(7, "cp_messages"));
      await screen.findByTestId("rare-table");
      fireEvent.click(exportButton());
      const [name, csv] = vi.mocked(downloadText).mock.calls[0];
      expect(name).toBe("log-rare-events-2026-11-13_2026-11-19-cp_messages.csv");
      expect(String(csv)).toContain(",unmasked,");
    });

    it("is not capped in its title when every row is shown", async () => {
      api.list.mockResolvedValue({ ...okAnswer, total: 2, shown: 2, more: 0, more_text: null });
      mount();
      await screen.findByTestId("rare-table");
      expect(exportButton().getAttribute("title")).not.toContain("not the");
    });

    it.each(["P2_OFF", "NO_FROZEN_CATALOG", "NOT_ENOUGH_COVERAGE"] as const)("is disabled in state %s: there are no rows and an empty file would read as nothing found", async (state) => {
      api.list.mockResolvedValue({ ...okAnswer, state, total: 0, shown: 0, more: 0, more_text: null, templates: [], summary: "Not evaluated" });
      mount();
      await screen.findByTestId("rare-state-word");
      expect(exportButton()).toBeDisabled();
      fireEvent.click(exportButton());
      expect(downloadText).not.toHaveBeenCalled();
    });

    it("is disabled for an OK answer with an empty list", async () => {
      api.list.mockResolvedValue({ ...okAnswer, total: 0, shown: 0, more: 0, more_text: null, templates: [], summary: "No rare templates" });
      mount();
      await screen.findByTestId("rare-summary");
      expect(exportButton()).toBeDisabled();
    });
  });
});
