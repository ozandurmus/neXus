import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogRareAnswer, LogRareDetailAnswer, LogRareTemplate } from "../src/auth/adminApi";
import { LogRareEventsPanel } from "../src/shared-domain/LogRareEventsPanel";
import { sourceLabel } from "../src/product-modules/inventory/DeviceLogsPanel";
import { downloadText } from "../src/ui-kit/csv";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Administration > Notifications and logging > Rare log events (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9).
 * Synthetic data only: opaque template ids, vocabulary forms and FW-TANGO-NN pseudonyms, never a log line.
 */
const api = vi.hoisted(() => ({ list: vi.fn(), one: vi.fn(), masked: vi.fn(), read: vi.fn(), suppressions: vi.fn(), create: vi.fn() }));

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));
vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return { ...actual, getLogRareTemplates: api.list, getLogRareTemplate: api.one, responsesAreMasked: api.masked, getSystemLogText: api.read,
    getLogSuppressions: api.suppressions, createLogSuppression: api.create };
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

const suppressionsAnswer = (may_write: boolean, suppressions: readonly object[]) =>
  ({ suppressions, include: "active", counts: `${suppressions.length} active`, may_write });

const activeSuppression = (device_ids: string[], over: Record<string, unknown> = {}) => ({
  suppression_id: "s-1", rule_kind: "TEMPLATE", rule_key: T1, scope: "DEVICES", device_ids, state: "ACTIVE", reason: "known noise",
  created_at: "2026-12-05T10:00:00Z", expires_at: "2026-12-19T10:00:00Z", revoked_at: null, revoke_reason: null, ...over,
});

const listedDevices = (n: number) => Array.from({ length: n }, (_, i) => ({
  device_id: `dev-${String(i + 1).padStart(3, "0")}`, hostname: `FW-TANGO-${String(i + 1).padStart(2, "0")}`,
}));

/** The detail answer of T1 with `listed` devices named out of `total` that carried it. */
const detailWith = (listed: number, total: number): LogRareDetailAnswer => ({
  ...detail,
  template: detail.template && {
    ...detail.template, device_list: listedDevices(listed), devices_total: total, devices_more: total - listed,
    devices_more_text: total > listed ? `+${total - listed} more` : null,
  },
});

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
    api.suppressions.mockReset().mockResolvedValue(suppressionsAnswer(false, []));
    api.create.mockReset().mockResolvedValue({ suppression: {} });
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

describe("LogRareEventsPanel: suppress a template on the devices its detail lists (design 7.3)", () => {
  const BUTTON = "Suppress this template on the listed devices";
  const open = async () => {
    render(<ThemeProvider theme={m3Theme}><LogRareEventsPanel /></ThemeProvider>);
    fireEvent.click(await screen.findByRole("button", { name: `Show devices of ${T1}` }));
    await screen.findByTestId(`rare-detail-${T1}`);
  };
  const clickEnabled = async (name: string) => {
    const button = screen.getByRole("button", { name });
    await waitFor(() => expect(screen.getByRole("button", { name })).toBeEnabled());
    fireEvent.click(button);
  };
  const fill = async (days = "14", reason = "vendor update outage") => {
    fireEvent.click(await screen.findByRole("button", { name: BUTTON }));
    fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: days } });
    fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: reason } });
    await clickEnabled("Review");
  };

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-05T10:00:00Z"));
    api.list.mockReset().mockResolvedValue(okAnswer);
    api.one.mockReset().mockResolvedValue(detailWith(3, 3));
    api.masked.mockReset().mockReturnValue(false);
    api.suppressions.mockReset().mockResolvedValue(suppressionsAnswer(true, []));
    api.create.mockReset().mockResolvedValue({ suppression: {} });
  });
  afterEach(() => vi.useRealTimers());

  it("posts the template id, the 3 listed ids, the days and the reason, then reloads the list only and shows 'suppressed until'", async () => {
    await open();
    expect(api.suppressions).toHaveBeenCalledTimes(1);
    await fill("7", "  vendor update outage  ");
    const text = screen.getByTestId("fleet-suppress-confirm-text");
    expect(text).toHaveTextContent(`Suppress template kernel: <*> link is down (${T1}) on 3 devices for 7 days, until 2026-12-12?`);
    expect(text).toHaveTextContent("The findings stay created and counted");
    expect(text).not.toHaveTextContent("not covered");
    expect(api.create).not.toHaveBeenCalled();
    api.suppressions.mockResolvedValue(suppressionsAnswer(true, [activeSuppression(["dev-001", "dev-002"], { expires_at: "2026-12-12T10:00:00Z" })]));
    await clickEnabled("Confirm suppression");
    await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
    expect(api.create).toHaveBeenCalledWith({ rule_key: T1, device_ids: ["dev-001", "dev-002", "dev-003"], days: 7, reason: "vendor update outage" });
    await waitFor(() => expect(within(screen.getByTestId("rare-device-dev-001")).getByTestId("rare-device-suppressed")).toHaveTextContent("suppressed until 2026-12-12"));
    expect(within(screen.getByTestId("rare-device-dev-003")).queryByTestId("rare-device-suppressed")).toBeNull();
    // the suppression list was read again; the panel list and the detail were not
    expect(api.suppressions).toHaveBeenCalledTimes(2);
    expect(api.list).toHaveBeenCalledTimes(1);
    expect(api.one).toHaveBeenCalledTimes(1);
    // a suppressed template stays listed and counted
    expect(screen.getByTestId(`rare-row-${T1}`)).toBeInTheDocument();
    expect(screen.getByTestId("rare-counts")).toHaveTextContent("devices = distinct devices");
    expect(screen.getByTestId("rare-summary")).toHaveTextContent("2 rare templates; 20 devices over 7 indexed days");
  });

  it("offers no button when the server says the session may not write", async () => {
    api.suppressions.mockResolvedValue(suppressionsAnswer(false, [activeSuppression(["dev-002"])]));
    await open();
    await waitFor(() => expect(screen.getByTestId("rare-device-dev-002")).toHaveTextContent("suppressed until 2026-12-19"));
    expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
  });

  it("offers no button and says UNKNOWN once when the suppression list cannot be read", async () => {
    api.suppressions.mockRejectedValue({ status: 500, body: { error: "BOOM" } });
    await open();
    expect(await screen.findByTestId("rare-suppression-unknown")).toHaveTextContent("suppression state UNKNOWN");
    expect(screen.getAllByText("suppression state UNKNOWN")).toHaveLength(1);
    expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
    expect(screen.queryByTestId("rare-device-suppressed")).toBeNull();
  });

  it("a masked session sees the words as text and no button, even when the answer says may_write", async () => {
    api.masked.mockReturnValue(true);
    api.suppressions.mockResolvedValue(suppressionsAnswer(true, [activeSuppression(["dev-001"])]));
    await open();
    await waitFor(() => expect(within(screen.getByTestId("rare-device-dev-001")).getByTestId("rare-device-suppressed")).toHaveTextContent("suppressed until 2026-12-19"));
    expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
  });

  it("ignores an expired, a revoked, another template's and a cohort suppression when naming devices", async () => {
    api.suppressions.mockResolvedValue(suppressionsAnswer(false, [
      activeSuppression(["dev-001"], { expires_at: "2026-12-01T10:00:00Z" }),
      activeSuppression(["dev-002"], { suppression_id: "s-2", state: "REVOKED" }),
      activeSuppression(["dev-003"], { suppression_id: "s-3", rule_key: `t${"2".padStart(31, "0")}` }),
      activeSuppression(["dev-001"], { suppression_id: "s-4", scope: "COHORT" }),
    ]));
    await open();
    await waitFor(() => expect(api.suppressions).toHaveBeenCalled());
    expect(screen.queryByTestId("rare-device-suppressed")).toBeNull();
  });

  it("for 25 devices with 20 listed sends the 20 ids and says 5 further devices are not covered", async () => {
    api.one.mockResolvedValue(detailWith(20, 25));
    await open();
    await fill();
    const text = screen.getByTestId("fleet-suppress-confirm-text");
    expect(text).toHaveTextContent("on 20 devices");
    expect(text).toHaveTextContent("5 further devices are not covered");
    await clickEnabled("Confirm suppression");
    await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
    const body = api.create.mock.calls[0][0] as { device_ids: string[]; rule_key: string };
    expect(body.device_ids).toEqual(listedDevices(20).map((d) => d.device_id));
    expect(body.rule_key).toBe(T1);
  });

  it("names the devices a capped list leaves out even when fewer than 20 are listed", async () => {
    api.one.mockResolvedValue(detailWith(3, 53));
    await open();
    expect(screen.getByTestId("rare-devices-more")).toHaveTextContent("+50 more");
    await fill();
    expect(screen.getByTestId("fleet-suppress-confirm-text")).toHaveTextContent("50 further devices are not covered");
  });

  it("shows the server's own refusal and keeps the form", async () => {
    api.create.mockRejectedValue({ status: 400, body: { error: "SUPPRESSION_DEVICES_TOO_MANY" } });
    await open();
    await fill();
    await clickEnabled("Confirm suppression");
    expect(await screen.findByRole("alert")).toHaveTextContent(/SUPPRESSION_DEVICES_TOO_MANY|too many/i);
    expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled();
    expect(api.suppressions).toHaveBeenCalledTimes(1);
  });
});
