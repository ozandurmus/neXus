import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogFleetFinding, LogFleetFindingsAnswer } from "../src/auth/logFleetFindingsApi";
import { sourceLabel } from "../src/product-modules/inventory/DeviceLogsPanel";
import { LogFleetFindingsPanel } from "../src/shared-domain/LogFleetFindingsPanel";
import { downloadText } from "../src/ui-kit/csv";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Administration > Notifications and logging > Fleet log findings (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 3.4 and 9).
 * Synthetic data only: opaque template ids, vocabulary forms and FW-TANGO-NN pseudonyms, never a log line.
 */
const api = vi.hoisted(() => ({ list: vi.fn(), masked: vi.fn(), suppressions: vi.fn(), create: vi.fn() }));

vi.mock("../src/auth/logFleetFindingsApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/logFleetFindingsApi")>();
  return { ...actual, getLogFleetFindings: api.list };
});
vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));
vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return { ...actual, responsesAreMasked: api.masked, getLogSuppressions: api.suppressions, createLogSuppression: api.create };
});

const T1 = `t${"1".padStart(31, "0")}`;
const LABEL = "3 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review";
const NOTE = "The data is per device-local day, so within 24 hours is read as the same or the neighbouring day.";

const finding = (over: Partial<LogFleetFinding>): LogFleetFinding => ({
  template_id: T1, template_text: "update service <*> failed", source_key: "cp_messages", vendor: "check_point", provenance: "PROVISIONAL",
  template_class: "UNCLASSED", severity_weight: 0.3, devices: 3, cohort_devices: 20, first_day: "2026-11-18", last_day: "2026-11-19", lines: 12,
  trend: [{ day: "2026-11-18", lines: 5, devices: 2 }, { day: "2026-11-19", lines: 7, devices: 3 }], max_score: 41.5,
  models: [{ model: "model-A", devices: 2 }, { model: "model unknown", devices: 1 }],
  device_list: [
    { device_id: "dev-001", hostname: "FW-TANGO-04", model: "model-A", first_day: "2026-11-18" },
    { device_id: "dev-002", hostname: "FW-JULIET-06", model: "model-A", first_day: "2026-11-19" },
  ],
  devices_total: 52, devices_more: 50, devices_more_text: "+50 more", ...over,
});

const okAnswer: LogFleetFindingsAnswer = {
  state: "OK", p2_enabled: true, catalog_version: "cat-3",
  window: { days: 2, from: "2026-11-18", to: "2026-11-19", basis: "closed device-local days; today is not indexed yet" },
  time_basis: "DEVICE_LOCAL",
  coverage: [{ source_key: "cp_messages", cohort_devices: 20, cohort_devices_needed: 10, device_days_needed: 7, indexed_days: 2, newest_indexed_day: "2026-11-19", judged: true }],
  cohort_devices: 20, indexed_days: 2, newest_indexed_day: "2026-11-19",
  counts: "n = distinct devices of one vendor that first counted the template in the window",
  summary: "3 fleet findings (PROVISIONAL threshold)",
  thresholdState: "PROVISIONAL",
  threshold: { state: "PROVISIONAL", min_devices: 3, window_hours: 24, scope: "one vendor", decision: "PO 2026-12-01", revisit: "2026-12-09 shadow review", label: LABEL, window_note: NOTE },
  total: 5, shown: 1, more: 4, more_text: "+4 more",
  unknown_devices: 2, unknown_text: "UNKNOWN: 2 devices not counted (vendor not confirmed by the inventory)",
  learning_devices: 0, learning_text: "0 devices not counted (fewer than 7 indexed days: every template is new to them)",
  coverage_notes: [], fleet_findings: [finding({})],
};

const suppressionsAnswer = (may_write: boolean, suppressions: readonly object[]) =>
  ({ suppressions, include: "active", counts: `${suppressions.length} active`, may_write });

const activeSuppression = (device_ids: string[], over: Record<string, unknown> = {}) => ({
  suppression_id: "s-1", rule_kind: "TEMPLATE", rule_key: T1, scope: "DEVICES", device_ids, state: "ACTIVE", reason: "known noise",
  created_at: "2026-12-05T10:00:00Z", expires_at: "2026-12-19T10:00:00Z", revoked_at: null, revoke_reason: null, ...over,
});

const listed = (n: number) => Array.from({ length: n }, (_, i) => ({
  device_id: `dev-${String(i + 1).padStart(3, "0")}`, hostname: `FW-TANGO-${String(i + 1).padStart(2, "0")}`, model: "model-A", first_day: "2026-11-18",
}));

function mount() {
  return render(<ThemeProvider theme={m3Theme}><LogFleetFindingsPanel /></ThemeProvider>);
}

describe("LogFleetFindingsPanel", () => {
  beforeEach(() => {
    vi.mocked(downloadText).mockReset();
    api.list.mockReset().mockResolvedValue(okAnswer);
    api.masked.mockReset().mockReturnValue(false);
    api.suppressions.mockReset().mockResolvedValue(suppressionsAnswer(false, []));
    api.create.mockReset().mockResolvedValue({ suppression: {} });
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

  it("says it is loading, and carries the PROVISIONAL label and the window sentence from the first paint", () => {
    api.list.mockReturnValue(new Promise(() => undefined));
    mount();
    expect(screen.getByRole("status")).toHaveTextContent("Loading fleet log findings");
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent("PROVISIONAL");
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent(LABEL);
    expect(screen.getByTestId("fleet-window-note")).toHaveTextContent(NOTE);
  });

  it("shows the live threshold label of the answer, with the operator note, instead of the default", async () => {
    const operatorLabel = "2 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review; set by an operator";
    api.list.mockResolvedValue({ ...okAnswer, threshold: { ...okAnswer.threshold, min_devices: 2, source: "OPERATOR", label: operatorLabel } });
    mount();
    await screen.findByTestId(`fleet-row-${T1}`);
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent(operatorLabel);
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent("PROVISIONAL");
  });

  it("shows the label and the note the server sent for an operator-set spread in days", async () => {
    const label = "3 devices, 3 days, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review; set by an operator";
    const note = "The data is per device-local day, so within 3 days is read as first days at most 3 days apart.";
    api.list.mockResolvedValue({ ...okAnswer, threshold: { ...okAnswer.threshold, source: "OPERATOR", spread_days: 3, window_hours: 72, label, window_note: note } });
    mount();
    await screen.findByTestId(`fleet-row-${T1}`);
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent(label);
    expect(screen.getByTestId("fleet-window-note")).toHaveTextContent(note);
    expect(screen.getByTestId("fleet-window-note")).not.toHaveTextContent("within 24 hours");
  });

  it("golden: at the default spread every visible threshold text is byte-identical to the text before the setting existed", async () => {
    api.list.mockResolvedValue({ ...okAnswer, threshold: { ...okAnswer.threshold, source: "DEFAULT", spread_days: 1 } });
    mount();
    // first paint (the hard-coded fallback) and the server's answer carry the same two sentences
    expect(screen.getByTestId("fleet-window-note").textContent).toBe(NOTE);
    expect(screen.getByTestId("fleet-threshold").textContent).toContain(LABEL);
    await screen.findByTestId(`fleet-row-${T1}`);
    expect(screen.getByTestId("fleet-window-note").textContent).toBe(NOTE);
    expect(screen.getByTestId("fleet-threshold").textContent).toContain(LABEL);
    expect(screen.getByTestId("fleet-threshold").textContent).not.toContain("set by an operator");
  });

  it("lists the findings with n of N gateways, the trend, the not-counted line, the evidence age and +N more", async () => {
    mount();
    const row = await screen.findByTestId(`fleet-row-${T1}`);
    expect(row).toHaveTextContent("update service <*> failed");
    expect(row).toHaveTextContent("Check Point");
    expect(row).toHaveTextContent("on 3 of 20 gateways");
    expect(row).toHaveTextContent("2026-11-18 to 2026-11-19");
    expect(screen.getByTestId("fleet-trend")).toHaveTextContent("11-18: 5 lines / 2 devices · 11-19: 7 lines / 3 devices");
    expect(row).toHaveTextContent("41.5");
    expect(screen.getByTestId("fleet-unknown")).toHaveTextContent("UNKNOWN: 2 devices not counted");
    expect(screen.queryByTestId("fleet-learning")).toBeNull();
    expect(screen.getByTestId("fleet-evidence-age")).toHaveTextContent("catalog cat-3; newest indexed day 2026-11-19");
    expect(screen.getByTestId("fleet-more")).toHaveTextContent("+4 more (1 of 5 shown)");
    expect(screen.getByTestId("fleet-counts")).toHaveTextContent("n = distinct devices");
    // nothing acts before a row is opened: only the expander and Refresh
    expect(screen.queryByRole("button", { name: /acknowledge|suppress|freeze|save/i })).toBeNull();
  });

  it("expands a row to its models and devices (pseudonyms), capped with +N more", async () => {
    mount();
    fireEvent.click(await screen.findByRole("button", { name: `Show devices of ${T1}` }));
    expect(await screen.findByTestId(`fleet-detail-${T1}`)).toBeInTheDocument();
    expect(screen.getByTestId("fleet-models")).toHaveTextContent("model-A 2, model unknown 1");
    expect(within(screen.getByTestId("fleet-devices")).getByText(/FW-TANGO-04/)).toBeInTheDocument();
    expect(screen.getByTestId("fleet-devices-more")).toHaveTextContent("+50 more");
    fireEvent.click(screen.getByRole("button", { name: `Hide devices of ${T1}` }));
    expect(screen.queryByTestId(`fleet-detail-${T1}`)).toBeNull();
  });

  it("an empty list of a complete coverage reads as the server words it, with the UNKNOWN line kept", async () => {
    api.list.mockResolvedValue({
      ...okAnswer, total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], unknown_devices: 1,
      unknown_text: "UNKNOWN: 1 devices not counted (vendor not confirmed by the inventory)",
      summary: "No template meets the provisional fleet threshold in the window among the devices counted; UNKNOWN: 1 devices not counted",
    });
    mount();
    expect(await screen.findByTestId("fleet-summary")).toHaveTextContent("No template meets the provisional fleet threshold in the window");
    expect(screen.queryByTestId("fleet-table")).toBeNull();
    expect(screen.queryByTestId("fleet-more")).toBeNull();
    expect(screen.getByTestId("fleet-unknown")).toHaveTextContent("UNKNOWN: 1 devices not counted");
  });

  it("a source that could not be judged says Not evaluated and the empty list is not worded as none", async () => {
    api.list.mockResolvedValue({
      ...okAnswer, total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], coverage_notes: ["pan_system not judged"],
      summary: "Not evaluated: pan_system not judged",
      coverage: [...okAnswer.coverage, { source_key: "pan_system", cohort_devices: 3, cohort_devices_needed: 10, device_days_needed: 7, indexed_days: 2, newest_indexed_day: null, judged: false }],
    });
    mount();
    expect(await screen.findByTestId("fleet-summary")).toHaveTextContent("Not evaluated: pan_system not judged");
    expect(screen.queryByText(/No template meets/)).toBeNull();
    expect(screen.getByTestId("fleet-coverage")).toHaveTextContent("NOT judged");
  });

  it.each([
    ["P2_OFF", "switched off"],
    ["NO_FROZEN_CATALOG", "No template catalog is frozen"],
    ["NOT_ENOUGH_COVERAGE", "UNKNOWN"],
  ] as const)("%s says why nothing is shown", async (state, word) => {
    api.list.mockResolvedValue({
      ...okAnswer, state, total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], catalog_version: null, newest_indexed_day: null,
      summary: "Not evaluated: reason", coverage: [{ ...okAnswer.coverage[0], cohort_devices: 4, judged: false }],
    });
    mount();
    expect(await screen.findByTestId("fleet-state")).toHaveTextContent(state);
    expect(screen.getByTestId("fleet-state-word")).toHaveTextContent(word);
    expect(screen.getByTestId("fleet-summary")).toHaveTextContent("Not evaluated");
    expect(screen.queryByTestId("fleet-table")).toBeNull();
    expect(screen.queryByTestId("fleet-unknown")).toBeNull();
    expect(screen.getByTestId("fleet-threshold")).toHaveTextContent("PROVISIONAL");
  });

  it("a state that could not be judged says the devices are not counted, and never shows a UNKNOWN 0 count", async () => {
    api.list.mockResolvedValue({
      ...okAnswer, state: "P2_OFF", total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], catalog_version: null,
      newest_indexed_day: null, unknown_devices: null, unknown_text: null, learning_devices: null, learning_text: null,
      summary: "Not evaluated: reason",
    });
    mount();
    expect(await screen.findByTestId("fleet-not-evaluated")).toHaveTextContent("Devices not counted: not evaluated (state P2_OFF)");
    expect(screen.getByTestId("fleet-not-counted")).toHaveTextContent("no device count is available");
    expect(screen.queryByText(/UNKNOWN: 0/)).toBeNull();
    expect(screen.queryByText(/0 devices not counted/)).toBeNull();
    expect(screen.queryByTestId("fleet-unknown")).toBeNull();
    expect(screen.queryByTestId("fleet-learning")).toBeNull();
  });

  it("re-reads the list for the chosen source", async () => {
    mount();
    await screen.findByTestId("fleet-table");
    expect(api.list).toHaveBeenLastCalledWith("");
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Source" }));
    fireEvent.click(await screen.findByRole("option", { name: sourceLabel("pan_system") }));
    await waitFor(() => expect(api.list).toHaveBeenLastCalledWith("pan_system"));
  });

  it("shows the masked flag, and a refusal is a restriction, not a fault", async () => {
    api.masked.mockReturnValue(true);
    mount();
    expect(await screen.findByText("Masked view: device names are pseudonyms")).toBeInTheDocument();
  });

  it("says a refusal is a restriction", async () => {
    api.list.mockRejectedValue({ status: 403, body: { error: "ACTION_REFUSED" } });
    mount();
    expect(await screen.findByText(/Fleet log findings/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  describe("suppress the template on the listed devices (design 7.3)", () => {
    const open = async () => {
      fireEvent.click(await screen.findByRole("button", { name: `Show devices of ${T1}` }));
      await screen.findByTestId(`fleet-detail-${T1}`);
    };
    const BUTTON = "Suppress this template on the listed devices";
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
    });

    it("offers the button only when the server says the session may write, and says the counts stay", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(false, []));
      const first = mount();
      await open();
      await waitFor(() => expect(api.suppressions).toHaveBeenCalled());
      expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
      first.unmount();
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      expect(await screen.findByRole("button", { name: BUTTON })).toBeInTheDocument();
      expect(screen.getByTestId("fleet-suppress-note")).toHaveTextContent("Counts here stay as they are; the per-device findings leave the device chips.");
    });

    it("a masked session sees no button even when the answer says may_write", async () => {
      api.masked.mockReturnValue(true);
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      await waitFor(() => expect(api.suppressions).toHaveBeenCalled());
      expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
    });

    it("a failed read of the suppression list shows UNKNOWN once and offers no button", async () => {
      api.suppressions.mockRejectedValue({ status: 500, body: { error: "BOOM" } });
      mount();
      await open();
      expect(await screen.findByTestId("fleet-suppression-unknown")).toHaveTextContent("suppression state UNKNOWN");
      expect(screen.getAllByText("suppression state UNKNOWN")).toHaveLength(1);
      expect(screen.queryByRole("button", { name: BUTTON })).toBeNull();
      expect(screen.queryByTestId("fleet-device-suppressed")).toBeNull();
    });

    it("walks the two steps and posts exactly the rule key, the listed ids, the days and the reason", async () => {
      api.list.mockResolvedValue({ ...okAnswer, fleet_findings: [finding({ devices_total: 2, devices_more: 0, devices_more_text: null })] });
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      await fill("7", "  vendor update outage  ");
      const text = screen.getByTestId("fleet-suppress-confirm-text");
      expect(text).toHaveTextContent("Suppress template update service <*> failed (" + T1 + ") on 2 devices for 7 days, until 2026-12-12?");
      expect(text).toHaveTextContent("The findings stay created and counted and are listed under suppressed; they leave the chip and the open counts until the suppression expires or is revoked.");
      expect(text).not.toHaveTextContent("not covered");
      expect(api.create).not.toHaveBeenCalled();
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, [activeSuppression(["dev-001", "dev-002"])]));
      await clickEnabled("Confirm suppression");
      await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
      expect(api.create).toHaveBeenCalledWith({ rule_key: T1, device_ids: ["dev-001", "dev-002"], days: 7, reason: "vendor update outage" });
      await waitFor(() => expect(screen.queryByTestId("fleet-suppress-form")).toBeNull());
    });

    it("sends at most 20 ids for 25 listed devices and says 5 further devices are not covered", async () => {
      api.list.mockResolvedValue({ ...okAnswer, fleet_findings: [finding({ device_list: listed(25), devices: 25, devices_total: 25, devices_more: 0, devices_more_text: null })] });
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      await fill();
      const text = screen.getByTestId("fleet-suppress-confirm-text");
      expect(text).toHaveTextContent("on 20 devices");
      expect(text).toHaveTextContent("5 further devices are not covered");
      await clickEnabled("Confirm suppression");
      await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
      const body = api.create.mock.calls[0][0] as { device_ids: string[]; rule_key: string };
      expect(body.device_ids).toEqual(listed(20).map((d) => d.device_id));
      expect(body.rule_key).toBe(T1);
      await waitFor(() => expect(screen.queryByTestId("fleet-suppress-form")).toBeNull());
    });

    it("says how many devices are not covered when the server capped the list (devices_more > 0)", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      await fill();
      const text = screen.getByTestId("fleet-suppress-confirm-text");
      expect(text).toHaveTextContent("on 2 devices");
      expect(text).toHaveTextContent("50 further devices are not covered");
      await clickEnabled("Confirm suppression");
      await waitFor(() => expect(api.create).toHaveBeenCalledWith({ rule_key: T1, device_ids: ["dev-001", "dev-002"], days: 14, reason: "vendor update outage" }));
      await waitFor(() => expect(screen.queryByTestId("fleet-suppress-form")).toBeNull());
    });

    it("shows the server's refusal and keeps the form", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      api.create.mockRejectedValue({ status: 400, body: { error: "SUPPRESSION_DEVICES_TOO_MANY" } });
      mount();
      await open();
      await fill();
      await clickEnabled("Confirm suppression");
      expect(await screen.findByRole("alert")).toHaveTextContent(/SUPPRESSION_DEVICES_TOO_MANY|too many/i);
      expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled();
    });

    it("refuses an empty reason and days out of range before the confirmation", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      fireEvent.click(await screen.findByRole("button", { name: BUTTON }));
      expect(screen.getByRole("button", { name: "Review" })).toBeDisabled();
      fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "x" } });
      expect(screen.getByRole("button", { name: "Review" })).toBeEnabled();
      fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: "91" } });
      expect(screen.getByRole("button", { name: "Review" })).toBeDisabled();
    });

    it("after success the named devices read 'suppressed until', the others nothing, and the counts do not change", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, []));
      mount();
      await open();
      expect(screen.queryByTestId("fleet-device-suppressed")).toBeNull();
      const countsBefore = screen.getByTestId("fleet-counts").textContent;
      const rowBefore = screen.getByTestId(`fleet-row-${T1}`).textContent;
      await fill();
      api.suppressions.mockResolvedValue(suppressionsAnswer(true, [
        activeSuppression(["dev-001"], { expires_at: "2026-12-19T10:00:00Z" }),
        activeSuppression(["dev-009"], { suppression_id: "s-2" }),
        activeSuppression(["dev-002"], { suppression_id: "s-3", rule_key: `t${"2".padStart(31, "0")}` }),
        activeSuppression(["dev-002"], { suppression_id: "s-4", state: "REVOKED" }),
      ]));
      await clickEnabled("Confirm suppression");
      await waitFor(() => expect(within(screen.getByTestId("fleet-device-dev-001")).getByTestId("fleet-device-suppressed")).toHaveTextContent("suppressed until 2026-12-19"));
      expect(within(screen.getByTestId("fleet-device-dev-002")).queryByTestId("fleet-device-suppressed")).toBeNull();
      expect(screen.getAllByTestId("fleet-device-suppressed")).toHaveLength(1);
      expect(screen.getByTestId("fleet-counts").textContent).toBe(countsBefore);
      expect(screen.getByTestId(`fleet-row-${T1}`).textContent).toBe(rowBefore);
      expect(api.list).toHaveBeenCalledTimes(1);
    });

    it("ignores an expired suppression and a cohort suppression when naming devices", async () => {
      api.suppressions.mockResolvedValue(suppressionsAnswer(false, [
        activeSuppression(["dev-001"], { expires_at: "2026-12-01T10:00:00Z" }),
        activeSuppression([], { suppression_id: "s-5", scope: "COHORT" }),
      ]));
      mount();
      await open();
      await waitFor(() => expect(api.suppressions).toHaveBeenCalled());
      expect(screen.queryByTestId("fleet-device-suppressed")).toBeNull();
      expect(screen.queryByTestId("fleet-suppression-unknown")).toBeNull();
    });

    it("keeps the suppressed-until words for a masked session", async () => {
      api.masked.mockReturnValue(true);
      api.suppressions.mockResolvedValue(suppressionsAnswer(false, [activeSuppression(["dev-001"])]));
      mount();
      await open();
      expect(await screen.findByTestId("fleet-device-suppressed")).toHaveTextContent("suppressed until 2026-12-19");
    });
  });

  describe("CSV export of the shown rows", () => {
    const exportButton = () => screen.getByRole("button", { name: "Export shown rows as CSV" });

    it("is enabled for an OK answer with rows, names the cut in its title and downloads a file named by the UTC export day", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-12-05T23:30:00Z"));
      api.masked.mockReturnValue(true);
      mount();
      await screen.findByTestId("fleet-table");
      expect(exportButton()).toBeEnabled();
      expect(exportButton()).toHaveAttribute("title", "Exports the 1 rows shown, not the 5; narrow the window or source to see the rest");
      fireEvent.click(exportButton());
      expect(downloadText).toHaveBeenCalledTimes(1);
      const [name, csv] = vi.mocked(downloadText).mock.calls[0];
      expect(name).toBe("log-fleet-findings-2026-12-05.csv");
      const lines = String(csv).trim().split("\r\n");
      expect(lines).toHaveLength(2);
      expect(lines[1]).toContain("OK,2026-11-18,2026-11-19,DEVICE_LOCAL,cat-3,2026-11-19,1,5,masked");
      expect(lines[1]).toContain("update service <*> failed");
      expect(lines[1].endsWith("PROVISIONAL,3,24")).toBe(true);
    });

    it("puts the source in the file name", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date("2026-12-05T10:00:00Z"));
      mount();
      await screen.findByTestId("fleet-table");
      fireEvent.mouseDown(screen.getByRole("combobox", { name: "Source" }));
      fireEvent.click(await screen.findByRole("option", { name: sourceLabel("pan_system") }));
      await waitFor(() => expect(api.list).toHaveBeenLastCalledWith("pan_system"));
      await screen.findByTestId("fleet-table");
      fireEvent.click(exportButton());
      expect(vi.mocked(downloadText).mock.calls[0][0]).toBe("log-fleet-findings-2026-12-05-pan_system.csv");
      expect(String(vi.mocked(downloadText).mock.calls[0][1])).toContain(",unmasked,");
    });

    it.each(["P2_OFF", "NO_FROZEN_CATALOG", "NOT_ENOUGH_COVERAGE"] as const)("is disabled in state %s: there are no rows and an empty file would read as no finding", async (state) => {
      api.list.mockResolvedValue({ ...okAnswer, state, total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], summary: "Not evaluated: reason" });
      mount();
      await screen.findByTestId("fleet-state-word");
      expect(exportButton()).toBeDisabled();
      fireEvent.click(exportButton());
      expect(downloadText).not.toHaveBeenCalled();
    });

    it("is disabled for an OK answer with an empty list", async () => {
      api.list.mockResolvedValue({ ...okAnswer, total: 0, shown: 0, more: 0, more_text: null, fleet_findings: [], summary: "No template meets the provisional fleet threshold" });
      mount();
      await screen.findByTestId("fleet-summary");
      expect(exportButton()).toBeDisabled();
    });
  });
});
