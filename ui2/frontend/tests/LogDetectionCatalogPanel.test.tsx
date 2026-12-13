import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import type {
  LogCatalogDetailAnswer,
  LogCatalogFreezeAnswer,
  LogCatalogListAnswer,
  LogCatalogTemplatesAnswer,
  LogDetectionSettings,
  LogTemplateReclassifyAnswer,
} from "../src/auth/adminApi";
import { LogDetectionCatalogPanel } from "../src/app-shell/admin/settings/LogDetectionCatalogPanel";
import { AdministrationScreen } from "../src/app-shell/admin/AdministrationScreen";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Template Catalog & P2 log detection admin panel (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.5, 9 and 10).
 * Synthetic masked state only: opaque catalog ids, digests and vocabulary counts, never log lines or unmasked identities.
 */
const api = vi.hoisted(() => ({
  getSettings: vi.fn(),
  saveSettings: vi.fn(),
  listCatalogs: vi.fn(),
  getDetail: vi.fn(),
  startBuild: vi.fn(),
  freeze: vi.fn(),
  listTemplates: vi.fn(),
  reclassify: vi.fn(),
}));

vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return {
    ...actual,
    getLogDetectionSettings: api.getSettings,
    saveLogDetectionSettings: api.saveSettings,
    listLogCatalogs: api.listCatalogs,
    getLogCatalogDetail: api.getDetail,
    startLogCatalogBuild: api.startBuild,
    freezeLogCatalog: api.freeze,
    listLogCatalogTemplates: api.listTemplates,
    reclassifyLogTemplate: api.reclassify,
  };
});

vi.mock("../src/app-shell/admin/settings/logBudgetApi", () => ({
  getLogAlertBudget: vi.fn().mockResolvedValue({
    enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], p2_enabled: false, time_basis: "DEVICE_LOCAL",
    window_days: 28, counts: "findings of ATTENTION or higher (not suppressed) per device-week and fleet-day, over devices with coverage",
    devices_with_coverage: 3, median_device_week: 0, p95_device_week: 1, max_fleet_day: 2, critical_total: 0,
    budget: { median_device_week: 1, p95_device_week: 5, fleet_day: 20, status: "PROVISIONAL" }, within_budget: true, evaluable: true,
  }),
}));

vi.mock("../src/app-shell/admin/settings/logRetentionApi", () => ({
  getLogRetention: vi.fn().mockResolvedValue({
    time_basis: "DEVICE_LOCAL", kept: "Kept: synthetic retention sentence", pass_runs: true, counts: "rows per table now", state: "READ",
    tables: [{
      store: "log_finding", retention: "synthetic retention words", rows: 4, oldest_day: "2026-11-02", last_pass_at: "2026-12-04T03:10:00Z",
      rows_removed_last_pass: 1, rows_rolled_last_pass: 0, last_pass_outcome: "COMPLETE",
    }],
  }),
}));

vi.mock("../src/app-shell/admin/settings/logReviewSampleApi", async (importOriginal) => {
  const real = await importOriginal<typeof import("../src/app-shell/admin/settings/logReviewSampleApi")>();
  return {
    ...real,
    listReviewSamples: vi.fn().mockResolvedValue({ samples: [], counts: "review samples", may_draw: false, may_label: false }),
  };
});

const storedSettings: LogDetectionSettings = {
  enabled: true,
  shadow_until: null,
  shadow: false,
  p2_enabled: false,
  p2_runs: false,
  notify_critical: false,
  fleet_finding_min_devices: 3,
  budget_median_device_week: 1,
  budget_p95_device_week: 5,
  budget_fleet_day: 20, fleet_finding_spread_days: 1, unparsed_share_bp: 500, card_ce_threshold: 10, card_io_error_threshold: 3, incident_gap_minutes: 10, expected_window_minutes: 30,
  tuning_limits: {
    fleet_finding_min_devices: { default: 3, min: 2, max: 50 },
    budget_median_device_week: { default: 1, min: 1, max: 20 },
    budget_p95_device_week: { default: 5, min: 1, max: 50 },
    budget_fleet_day: { default: 20, min: 1, max: 500 },
    fleet_finding_spread_days: { default: 1, min: 1, max: 7 },
    unparsed_share_bp: { default: 500, min: 100, max: 5000 },
    card_ce_threshold: { default: 10, min: 2, max: 1000 },
    card_io_error_threshold: { default: 3, min: 1, max: 100 },
    incident_gap_minutes: { default: 10, min: 1, max: 240 },
    expected_window_minutes: { default: 30, min: 1, max: 240 },
  },
  retention_event_count_days: 30,
  retention_keep_days: 180,
  retention_limits: {
    retention_event_count_days: { default: 30, min: 14, max: 90 },
    retention_keep_days: { default: 180, min: 90, max: 730 },
  },
  updated_at: "2026-11-25T10:00:00Z",
  updated_by: "recorded",
};

const storedCatalogs: LogCatalogListAnswer = {
  active: "cat-1",
  note: "only a FROZEN version is matched online, and only while the P2 switch is on",
  build: { state: "IDLE" },
  catalogs: [
    {
      catalog_version: "cat-2",
      state: "DRAFT",
      previous_version: null,
      template_count: 148,
      digest: "b".repeat(64),
      created_at: "2026-11-26T08:00:00Z",
      frozen_at: null,
    },
    {
      catalog_version: "cat-1",
      state: "FROZEN",
      previous_version: null,
      template_count: 140,
      digest: "a".repeat(64),
      created_at: "2026-11-10T08:00:00Z",
      frozen_at: "2026-11-10T09:00:00Z",
    },
  ],
};

const detailAnswer: LogCatalogDetailAnswer = {
  catalog_version: "cat-2",
  state: "DRAFT",
  previous_version: "cat-1",
  manifest: {
    catalog_version: "cat-2",
    normaliser_version: "norm-p2-1",
    vocabulary_version: "vocab-1",
    masking_rule_set: "logmask-v8",
    marker_list_version: "markers-p1-1",
    drain: { depth: 4, similarity: 0.4 },
    training_window: { from: "2026-10-28", to: "2026-11-24", time_basis: "DEVICE_LOCAL" },
    chunks: 420,
    lines: 850000,
    unparsed_lines: 12,
    truncated: false,
    truncated_reason: null,
    template_count: 148,
  },
  class_counts: {
    cp_messages: { MARKER: 4, UNCLASSED: 96 },
    pan_system: { VENDOR_SEVERITY: 48 },
  },
  diff: {
    from_version: "cat-1",
    to_version: "cat-2",
    counts: { templates_from: 140, templates_to: 148, added: 10, removed: 2, merged: 1, split: 1, class_changes: 1 },
    normaliser: { from: "norm-p2-1", to: "norm-p2-1" },
    marker_list: { from: "markers-p1-1", to: "markers-p1-1" },
    masking_rule_set: { from: "logmask-v8", to: "logmask-v8" },
    split: [{ template_id: "t-oldsplit0001", source_key: "cp_messages", line_share: 0.0125, into: ["t-newa0001", "t-newb0002"], history: "UNKNOWN_BEFORE" }],
    merged: [{ template_id: "t-merged0003", source_key: "pan_system", line_share: 0.04, from: ["t-olda0001", "t-oldb0002"] }],
    class_changes: [{ template_id: "t-cls0004", class_from: "UNCLASSED", class_to: "MARKER", s_from: 0.3, s_to: 0.8, marker_from: null, marker_to: "hw.edac.ce" }],
  },
};

const T1 = "t" + "0".repeat(30) + "1";
const T2 = "t" + "0".repeat(30) + "2";

function templatesAnswer(state: string, overrides: Partial<LogCatalogTemplatesAnswer> = {}): LogCatalogTemplatesAnswer {
  return {
    catalog_version: state === "DRAFT" ? "cat-2" : "cat-1",
    state,
    matching: 2,
    shown: 2,
    more: 0,
    limit: 100,
    templates: [
      {
        template_id: T1, source_key: "cp_messages", template_text: "kernel: <*> link is down", template_class: "UNCLASSED",
        s_weight: 0.3, marker_id: null, provenance: "MEASURED", prevalence_devices: 7, cohort_devices: 20, line_count: 1200, reclassified: false,
      },
      {
        template_id: T2, source_key: "cp_messages", template_text: "sshd: login failed for <*>", template_class: "VENDOR_SEVERITY",
        s_weight: 0.5, marker_id: null, provenance: "MEASURED", prevalence_devices: 3, cohort_devices: 20, line_count: 40, reclassified: true,
        reclassified_reason: "routine on this platform", reclassified_at: "2026-11-29T09:00:00Z",
      },
    ],
    ...overrides,
  };
}

function mountPanel(session: SessionInfo | null = null) {
  return render(
    <ThemeProvider theme={m3Theme}>
      {session ? (
        <SessionContext.Provider value={session}>
          <LogDetectionCatalogPanel />
        </SessionContext.Provider>
      ) : (
        <LogDetectionCatalogPanel />
      )}
    </ThemeProvider>,
  );
}

describe("LogDetectionCatalogPanel", () => {
  beforeEach(() => {
    api.getSettings.mockReset().mockResolvedValue(storedSettings);
    api.listCatalogs.mockReset().mockResolvedValue(storedCatalogs);
    api.saveSettings.mockReset().mockImplementation(async (patch) => ({
      ...storedSettings,
      ...patch,
      p2_runs: Boolean((patch.enabled ?? storedSettings.enabled) && (patch.p2_enabled ?? storedSettings.p2_enabled)),
    }));
    api.getDetail.mockReset().mockResolvedValue(detailAnswer);
    api.startBuild.mockReset().mockResolvedValue({
      state: "RUNNING",
      from: "2026-10-28",
      to: "2026-11-24",
      started_at: "2026-11-26T12:00:00Z",
    });
    api.listTemplates.mockReset().mockImplementation(async (version: string) => templatesAnswer(version === "cat-2" ? "DRAFT" : "FROZEN"));
    api.reclassify.mockReset().mockImplementation(async (version: string, id: string): Promise<LogTemplateReclassifyAnswer> => ({
      catalog_version: version,
      template_id: id,
      from: { template_class: "UNCLASSED", s_weight: 0.3 },
      to: { template_class: "VENDOR_SEVERITY", s_weight: 0.8 },
      reclassified: true,
      digest: "c".repeat(64),
    }));
    api.freeze.mockReset().mockImplementation(async (version: string): Promise<LogCatalogFreezeAnswer> => ({
      catalog_version: version,
      state: "FROZEN",
      previous_version: "cat-1",
      digest: "b".repeat(64),
      diff: detailAnswer.diff,
    }));
  });

  afterEach(() => {
    window.history.replaceState(null, "", "/");
    vi.unstubAllGlobals();
  });

  it("renders P1 and P2 switches, active catalog status, and DRAFT/FROZEN catalog versions", async () => {
    mountPanel();
    expect(await screen.findByText("Active catalog cat-1")).toBeInTheDocument();
    expect(screen.getByText("P1 active")).toBeInTheDocument();
    expect(screen.getByLabelText(/Enable log detection \(P1/)).toBeChecked();
    expect(screen.getByLabelText(/Enable statistical detection \(P2/)).not.toBeChecked();
    expect(screen.getByTestId("catalog-row-cat-2")).toHaveTextContent("DRAFT");
    expect(screen.getByTestId("catalog-row-cat-2")).toHaveTextContent("148 templates");
    expect(screen.getByTestId("catalog-row-cat-1")).toHaveTextContent("FROZEN");
    expect(screen.getByTestId("catalog-row-cat-1")).toHaveTextContent("ACTIVE");
    // Only a DRAFT catalog offers Freeze; a FROZEN catalog never can be frozen or edited again.
    expect(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Freeze cat-2" })).toBeInTheDocument();
    expect(within(screen.getByTestId("catalog-row-cat-1")).queryByRole("button", { name: /Freeze/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Save settings" })).toBeDisabled();
    const retention = await screen.findByTestId("log-retention-row-log_finding");
    expect(retention).toHaveTextContent("Findings");
    expect(retention).toHaveTextContent("synthetic retention words");
  });

  it("toggles p2_enabled and saves only the changed fields via PUT /api/v2/config/log-detection", async () => {
    mountPanel();
    const p2Switch = await screen.findByLabelText(/Enable statistical detection \(P2/);
    fireEvent.click(p2Switch);
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ p2_enabled: true }));
    expect(await screen.findByText("Log detection settings saved.")).toBeInTheDocument();
    expect(screen.getByText("P2 active")).toBeInTheDocument();
  });

  it("shows the CRITICAL notification switch off by default and saves only notify_critical when it is toggled", async () => {
    mountPanel();
    const notify = await screen.findByLabelText("Notify on CRITICAL cards");
    expect(notify).not.toBeChecked();
    expect(screen.getByTestId("log-detection-notify-row")).toHaveTextContent(
      "Off until the P3 card-volume check; sends one message per finding to the notification targets.",
    );
    fireEvent.click(notify);
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ notify_critical: true }));
    expect(await screen.findByText("Log detection settings saved.")).toBeInTheDocument();
    expect(screen.getByLabelText("Notify on CRITICAL cards")).toBeChecked();
  });

  it("shows the Tuning block with the live value, the default and the range of each number and the two notes", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, fleet_finding_min_devices: 4, budget_fleet_day: 30 });
    mountPanel();
    const block = await screen.findByTestId("log-detection-tuning-row");
    expect(block).toHaveTextContent("Tuning");
    expect(screen.getByLabelText("Fleet finding: devices of one vendor")).toHaveValue("4");
    expect(screen.getByTestId("log-tuning-fleet_finding_min_devices")).toHaveTextContent("Now 4; default 3; range 2 to 50");
    expect(screen.getByLabelText("Budget: median per device-week")).toHaveValue("1");
    expect(screen.getByTestId("log-tuning-budget_median_device_week")).toHaveTextContent("Now 1; default 1; range 1 to 20");
    expect(screen.getByTestId("log-tuning-budget_p95_device_week")).toHaveTextContent("Now 5; default 5; range 1 to 50");
    expect(screen.getByLabelText("Budget: busiest fleet day")).toHaveValue("30");
    expect(screen.getByTestId("log-tuning-budget_fleet_day")).toHaveTextContent("Now 30; default 20; range 1 to 500");
    expect(screen.getByTestId("log-tuning-fleet_finding_min_devices")).toHaveTextContent(
      "PROVISIONAL: revisited at the 2026-12-09 shadow review",
    );
    expect(screen.getByTestId("log-tuning-budget_fleet_day")).toHaveTextContent(
      "target, not a filter: findings above the budget stay listed",
    );
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
  });

  it("saves only the changed tuning keys and shows the numbers the server answers", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, fleet_finding_min_devices: 2, budget_fleet_day: 40 });
    mountPanel();
    const devices = await screen.findByLabelText("Fleet finding: devices of one vendor");
    fireEvent.change(devices, { target: { value: "2" } });
    fireEvent.change(screen.getByLabelText("Budget: busiest fleet day"), { target: { value: "40" } });
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ fleet_finding_min_devices: 2, budget_fleet_day: 40 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-fleet_finding_min_devices")).toHaveTextContent("Now 2; default 3; range 2 to 50");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
  });

  it("says the range beside a field that is out of range or not a whole number and sends nothing", async () => {
    mountPanel();
    const devices = await screen.findByLabelText("Fleet finding: devices of one vendor");
    fireEvent.change(devices, { target: { value: "1" } });
    expect(screen.getByTestId("log-tuning-fleet_finding_min_devices")).toHaveTextContent("Whole number from 2 to 50");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(devices, { target: { value: "2.5" } });
    expect(screen.getByTestId("log-tuning-fleet_finding_min_devices")).toHaveTextContent("Whole number from 2 to 50");
    fireEvent.change(devices, { target: { value: "51" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(devices, { target: { value: "50" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeEnabled();
    expect(api.saveSettings).not.toHaveBeenCalled();
  });

  it("warns that the median target cannot be above the 95th percentile target and does not send it", async () => {
    mountPanel();
    const median = await screen.findByLabelText("Budget: median per device-week");
    fireEvent.change(median, { target: { value: "9" } });
    expect(screen.getByRole("alert")).toHaveTextContent("The median target cannot be above the 95th percentile target.");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Budget: 95th percentile per device-week"), { target: { value: "12" } });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ budget_median_device_week: 9, budget_p95_device_week: 12 }));
  });

  it("shows the server's refusal words when the tuning write is refused", async () => {
    api.saveSettings.mockRejectedValue({
      status: 400,
      body: { code: "LOG_DETECTION_SETTINGS_INVALID", message: "budget_fleet_day: must be a whole number from 1 to 500" },
    });
    mountPanel();
    fireEvent.change(await screen.findByLabelText("Budget: busiest fleet day"), { target: { value: "300" } });
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    expect(await screen.findByText("budget_fleet_day: must be a whole number from 1 to 500")).toBeInTheDocument();
    expect(screen.getByText("Tuning numbers not saved")).toBeInTheDocument();
  });

  it("shows the fleet finding spread row with its default, range, per-day note and PROVISIONAL label, and saves only that key", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, fleet_finding_spread_days: 3 });
    mountPanel();
    const spread = await screen.findByLabelText("Fleet finding: first seen within (days)");
    expect(spread).toHaveValue("1");
    const row = screen.getByTestId("log-tuning-fleet_finding_spread_days");
    expect(row).toHaveTextContent("Now 1; default 1; range 1 to 7");
    expect(row).toHaveTextContent("PROVISIONAL until the 2026-12-09 shadow review");
    expect(row).toHaveTextContent("per device-local day, so 1 means the same or the neighbouring day");
    fireEvent.change(spread, { target: { value: "0" } });
    expect(row).toHaveTextContent("Whole number from 1 to 7");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(spread, { target: { value: "8" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(spread, { target: { value: "1.5" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    fireEvent.change(spread, { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ fleet_finding_spread_days: 3 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-fleet_finding_spread_days")).toHaveTextContent("Now 3; default 1; range 1 to 7");
  });

  it("shows the unparsed share row as a percentage with its default, range and PROVISIONAL label, warns on a change and sends basis points", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, unparsed_share_bp: 300 });
    mountPanel();
    const share = await screen.findByLabelText("Unparsed lines share that makes a window UNPARSED_HIGH (%)");
    expect(share).toHaveValue("5");
    const row = screen.getByTestId("log-tuning-unparsed_share_bp");
    expect(row).toHaveTextContent("Now 5 %; default 5 %; range 1 % to 50 %");
    expect(row).toHaveTextContent("PROVISIONAL");
    expect(row).toHaveTextContent("UNPARSED_HIGH");
    expect(screen.queryByTestId("log-tuning-unparsed-warning")).not.toBeInTheDocument();
    for (const bad of ["0", "51", "abc", "3.456", "-1", ""]) {
      fireEvent.change(share, { target: { value: bad } });
      expect(row).toHaveTextContent("Percentage from 1 to 50, at most two decimals");
      expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    }
    fireEvent.change(share, { target: { value: "8" } });
    expect(screen.getByTestId("log-tuning-unparsed-warning")).toHaveTextContent("A higher limit evaluates windows in which more lines could not be read");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeEnabled();
    fireEvent.change(share, { target: { value: "3" } });
    expect(screen.getByTestId("log-tuning-unparsed-warning")).toHaveTextContent("A lower limit marks more windows UNPARSED_HIGH");
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ unparsed_share_bp: 300 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-unparsed_share_bp")).toHaveTextContent("Now 3 %; default 5 %; range 1 % to 50 %");
    expect(screen.queryByTestId("log-tuning-unparsed-warning")).not.toBeInTheDocument();
  });

  it("shows the two scenario card thresholds with default, range and PROVISIONAL label, warns on a change and sends the right keys", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, card_ce_threshold: 5, card_io_error_threshold: 4 });
    mountPanel();
    const ce = await screen.findByLabelText("Corrected memory errors on one slot that raise the memory card (per day)");
    const io = screen.getByLabelText("Disk I/O errors in one hour that raise the disk card");
    expect(ce).toHaveValue("10");
    expect(io).toHaveValue("3");
    expect(screen.getByTestId("log-tuning-card_ce_threshold")).toHaveTextContent("Now 10; default 10; range 2 to 1000");
    expect(screen.getByTestId("log-tuning-card_ce_threshold")).toHaveTextContent("PROVISIONAL");
    expect(screen.getByTestId("log-tuning-card_io_error_threshold")).toHaveTextContent("Now 3; default 3; range 1 to 100");
    expect(screen.queryByTestId("log-tuning-card-ce-warning")).not.toBeInTheDocument();
    for (const bad of ["1", "1001", "abc", "5.5", ""]) {
      fireEvent.change(ce, { target: { value: bad } });
      expect(screen.getByTestId("log-tuning-card_ce_threshold")).toHaveTextContent("Whole number from 2 to 1000");
      expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    }
    for (const bad of ["0", "101", "x"]) {
      fireEvent.change(io, { target: { value: bad } });
      expect(screen.getByTestId("log-tuning-card_io_error_threshold")).toHaveTextContent("Whole number from 1 to 100");
      expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    }
    fireEvent.change(ce, { target: { value: "5" } });
    fireEvent.change(io, { target: { value: "4" } });
    expect(screen.getByTestId("log-tuning-card-ce-warning")).toHaveTextContent("A lower threshold raises the memory card on fewer lines");
    expect(screen.getByTestId("log-tuning-card-io-warning")).toHaveTextContent("A higher threshold raises the disk card only on more lines");
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ card_ce_threshold: 5, card_io_error_threshold: 4 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-card_ce_threshold")).toHaveTextContent("Now 5; default 10; range 2 to 1000");
    expect(screen.queryByTestId("log-tuning-card-ce-warning")).not.toBeInTheDocument();
  });

  it("shows the incident gap with default, range, PROVISIONAL label and the one-sentence regrouping note, warns on a change and sends the right key", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, incident_gap_minutes: 15 });
    mountPanel();
    const gap = await screen.findByLabelText("Incident gap: findings of one device and template within (minutes) form one incident");
    expect(gap).toHaveValue("10");
    const row = screen.getByTestId("log-tuning-incident_gap_minutes");
    expect(row).toHaveTextContent("Now 10; default 10; range 1 to 240");
    expect(row).toHaveTextContent("PROVISIONAL");
    expect(row).toHaveTextContent("A change regroups only evaluations made after it; findings already stored are not rewritten.");
    expect(screen.queryByTestId("log-tuning-incident-gap-warning")).not.toBeInTheDocument();
    for (const bad of ["0", "241", "abc", "5.5", ""]) {
      fireEvent.change(gap, { target: { value: bad } });
      expect(row).toHaveTextContent("Whole number from 1 to 240");
      expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    }
    fireEvent.change(gap, { target: { value: "15" } });
    expect(screen.getByTestId("log-tuning-incident-gap-warning")).toHaveTextContent("A wider gap joins findings that are further apart into one incident");
    fireEvent.change(gap, { target: { value: "5" } });
    expect(screen.getByTestId("log-tuning-incident-gap-warning")).toHaveTextContent("A narrower gap splits a burst into more incidents");
    fireEvent.change(gap, { target: { value: "15" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ incident_gap_minutes: 15 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-incident_gap_minutes")).toHaveTextContent("Now 15; default 10; range 1 to 240");
    expect(screen.queryByTestId("log-tuning-incident-gap-warning")).not.toBeInTheDocument();
  });

  it("shows the expected window with default, range and the one-sentence note, warns on a change and sends the right key", async () => {
    api.saveSettings.mockResolvedValue({ ...storedSettings, expected_window_minutes: 60 });
    mountPanel();
    const win = await screen.findByLabelText("Expected window: minutes after a software upgrade or policy install in which a layer B finding is capped at INFO");
    expect(win).toHaveValue("30");
    const row = screen.getByTestId("log-tuning-expected_window_minutes");
    expect(row).toHaveTextContent("Now 30; default 30; range 1 to 240");
    expect(row).toHaveTextContent("EXPECTED_WINDOW");
    expect(row).toHaveTextContent("A change applies only to evaluations made after it; findings already stored are not rewritten.");
    expect(screen.queryByTestId("log-tuning-expected-window-warning")).not.toBeInTheDocument();
    for (const bad of ["0", "241", "abc", "5.5", ""]) {
      fireEvent.change(win, { target: { value: bad } });
      expect(row).toHaveTextContent("Whole number from 1 to 240");
      expect(screen.getByRole("button", { name: "Save tuning" })).toBeDisabled();
    }
    fireEvent.change(win, { target: { value: "60" } });
    expect(screen.getByTestId("log-tuning-expected-window-warning")).toHaveTextContent("A longer window caps more findings at INFO");
    fireEvent.change(win, { target: { value: "10" } });
    expect(screen.getByTestId("log-tuning-expected-window-warning")).toHaveTextContent("A shorter window caps fewer findings");
    fireEvent.change(win, { target: { value: "60" } });
    expect(screen.getByRole("button", { name: "Save tuning" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ expected_window_minutes: 60 }));
    expect(await screen.findByText("Tuning numbers saved.")).toBeInTheDocument();
    expect(screen.getByTestId("log-tuning-expected_window_minutes")).toHaveTextContent("Now 60; default 30; range 1 to 240");
    expect(screen.queryByTestId("log-tuning-expected-window-warning")).not.toBeInTheDocument();
  });

  it("accepts a percentage with decimals and sends it as basis points, and shows a stored 4.5 % as such", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, unparsed_share_bp: 450 });
    api.saveSettings.mockResolvedValue({ ...storedSettings, unparsed_share_bp: 1250 });
    mountPanel();
    const share = await screen.findByLabelText("Unparsed lines share that makes a window UNPARSED_HIGH (%)");
    expect(share).toHaveValue("4.5");
    expect(screen.getByTestId("log-tuning-unparsed_share_bp")).toHaveTextContent("Now 4.5 %");
    fireEvent.change(share, { target: { value: "12.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Save tuning" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ unparsed_share_bp: 1250 }));
  });

  it("hides the Tuning block for a role that cannot write", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, can_write: false });
    mountPanel();
    await screen.findByLabelText("Notify on CRITICAL cards");
    expect(screen.queryByTestId("log-detection-tuning-row")).not.toBeInTheDocument();
    expect(screen.queryByTestId("log-tuning-fleet_finding_spread_days")).not.toBeInTheDocument();
    expect(screen.queryByTestId("log-tuning-unparsed_share_bp")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save tuning" })).not.toBeInTheDocument();
  });

  it("keeps the CRITICAL notification switch read-only without the Security Admin role", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, notify_critical: true, can_write: false });
    mountPanel();
    const notify = await screen.findByLabelText("Notify on CRITICAL cards");
    expect(notify).toBeChecked();
    expect(notify).toBeDisabled();
  });

  it("surfaces the server's 409 refusal when P2 is switched on before the P1 shadow exit check", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, shadow: true, shadow_until: "2026-12-08T10:00:00Z" });
    api.saveSettings.mockRejectedValue({
      status: 409,
      body: { code: "LOG_DETECTION_P2_BEFORE_P1_EXIT", message: "P2 cannot start while the P1 shadow period runs." },
    });
    mountPanel();
    const p2Switch = await screen.findByLabelText(/Enable statistical detection \(P2/);
    expect(screen.getByTestId("log-detection-p2-row")).toHaveTextContent(/P1 shadow period runs until 2026-12-08/);
    fireEvent.click(p2Switch);
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    expect(await screen.findByText("P2 cannot start while the P1 shadow period runs.")).toBeInTheDocument();
    expect(screen.getByText("LOG_DETECTION_P2_BEFORE_P1_EXIT")).toBeInTheDocument();
  });

  it("starts an offline DRAFT catalog build with from and to dates and displays build counts", async () => {
    api.listCatalogs
      .mockResolvedValueOnce(storedCatalogs)
      .mockResolvedValueOnce({
        ...storedCatalogs,
        build: { state: "DONE", reason: "OK", catalog_version: "cat-3", templates: 152, chunks_read: 430, chunks_skipped: 2 },
      });
    mountPanel();
    await screen.findByText("Active catalog cat-1");
    fireEvent.change(screen.getByLabelText("Training from"), { target: { value: "2026-10-28" } });
    fireEvent.change(screen.getByLabelText("Training to"), { target: { value: "2026-11-24" } });
    fireEvent.click(screen.getByRole("button", { name: "Build draft catalog" }));

    await waitFor(() => expect(api.startBuild).toHaveBeenCalledWith({ from: "2026-10-28", to: "2026-11-24" }));
    expect(await screen.findByText("Catalog build started for 2026-10-28 to 2026-11-24.")).toBeInTheDocument();
    expect(screen.getByTestId("catalog-build-status")).toHaveTextContent("DONE");
    expect(screen.getByTestId("catalog-build-status")).toHaveTextContent("cat-3");
    expect(screen.getByTestId("catalog-build-status")).toHaveTextContent("152 templates · 430 chunks read · 2 skipped");
  });

  it("inspects a catalog version manifest, class counts and diff, and freezes a DRAFT version", async () => {
    mountPanel();
    await screen.findByText("Active catalog cat-1");
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Inspect" }));

    await waitFor(() => expect(api.getDetail).toHaveBeenCalledWith("cat-2", undefined));
    expect(await screen.findByTestId("catalog-manifest")).toHaveTextContent("Window 2026-10-28 to 2026-11-24 (DEVICE_LOCAL)");
    expect(screen.getByTestId("catalog-manifest")).toHaveTextContent("normaliser norm-p2-1");
    expect(screen.getByTestId("catalog-class-counts")).toHaveTextContent("4 MARKER, 96 UNCLASSED");
    expect(screen.getByTestId("catalog-diff-view")).toHaveTextContent("Diff: cat-1 → cat-2 · templates 140 → 148");
    expect(screen.getByTestId("catalog-diff-view")).toHaveTextContent("added 10");
    expect(screen.getByTestId("catalog-diff-view")).toHaveTextContent("split 1");
    expect(screen.getByTestId("catalog-diff-view")).toHaveTextContent("UNKNOWN_BEFORE");

    // Freeze the DRAFT version
    api.listCatalogs.mockResolvedValueOnce({
      ...storedCatalogs,
      active: "cat-2",
      catalogs: storedCatalogs.catalogs.map((c) => (c.catalog_version === "cat-2" ? { ...c, state: "FROZEN", frozen_at: "2026-11-26T12:05:00Z" } : c)),
    });
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Freeze cat-2" }));
    await waitFor(() => expect(api.freeze).toHaveBeenCalledWith("cat-2"));
    expect(await screen.findByText("Catalog cat-2 frozen and audited.")).toBeInTheDocument();
    expect(screen.getByText("Active catalog cat-2")).toBeInTheDocument();
  });

  it("sends enabled alongside shadow_days when resetting or ending shadow alone so the backend accepts the write", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, shadow: true, shadow_until: "2026-12-08T10:00:00Z" });
    api.saveSettings.mockResolvedValue({ ...storedSettings, shadow: false, shadow_until: null });
    mountPanel();
    const shadowInput = await screen.findByLabelText(/Reset shadow days/);
    fireEvent.change(shadowInput, { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({ enabled: true, shadow_days: 0 }));
    expect(await screen.findByText("Log detection settings saved.")).toBeInTheDocument();
  });

  it("does not show green P2 active when no catalog is frozen or while shadow is active", async () => {
    api.getSettings.mockResolvedValue({ ...storedSettings, p2_enabled: true, p2_runs: true, shadow: false });
    api.listCatalogs.mockResolvedValue({ ...storedCatalogs, active: null, catalogs: [storedCatalogs.catalogs[0]] });
    const { unmount } = mountPanel();
    expect(await screen.findByText("P2 waiting (no frozen catalog)")).toBeInTheDocument();
    expect(screen.queryByText("P2 active")).toBeNull();
    expect(screen.getByTestId("log-detection-p2-row")).toHaveTextContent(/NO_FROZEN_CATALOG/);
    unmount();

    api.getSettings.mockResolvedValue({ ...storedSettings, p2_enabled: true, p2_runs: true, shadow: true, shadow_until: "2026-12-08T10:00:00Z" });
    api.listCatalogs.mockResolvedValue(storedCatalogs);
    mountPanel();
    expect(await screen.findByText("P2 active (shadow)")).toBeInTheDocument();
    expect(screen.queryByText("P2 active")).toBeNull();
  });

  it("clears stale catalog detail on error and ignores out-of-order async responses", async () => {
    let resolveCat1!: (v: LogCatalogDetailAnswer) => void;
    let resolveCat2!: (v: LogCatalogDetailAnswer) => void;
    const cat1Detail: LogCatalogDetailAnswer = {
      ...detailAnswer,
      catalog_version: "cat-1",
      state: "FROZEN",
      manifest: { ...detailAnswer.manifest!, catalog_version: "cat-1", lines: 111111 },
    };
    const cat2Detail: LogCatalogDetailAnswer = {
      ...detailAnswer,
      catalog_version: "cat-2",
      state: "DRAFT",
      manifest: { ...detailAnswer.manifest!, catalog_version: "cat-2", lines: 222222 },
    };
    api.getDetail
      .mockImplementationOnce(() => new Promise<LogCatalogDetailAnswer>((r) => { resolveCat1 = r; }))
      .mockImplementationOnce(() => new Promise<LogCatalogDetailAnswer>((r) => { resolveCat2 = r; }))
      .mockRejectedValueOnce({ status: 500, body: { code: "CATALOG_READ_FAILED", message: "Catalog detail read failed." } });

    mountPanel();
    await screen.findByText("Active catalog cat-1");

    // Start inspecting cat-1, then switch to cat-2 before cat-1 completes; cat-2 finishes first, then cat-1 resolves late.
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-1")).getByRole("button", { name: "Inspect" }));
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Inspect" }));
    resolveCat2(cat2Detail);
    expect(await screen.findByTestId("catalog-manifest")).toHaveTextContent("222222 lines");
    resolveCat1(cat1Detail);
    await waitFor(() => expect(screen.getByTestId("catalog-manifest")).toHaveTextContent("222222 lines"));
    expect(screen.getByTestId("catalog-manifest")).not.toHaveTextContent("111111 lines");

    // Clicking Inspect on cat-1 when it fails must not keep cat-2's stale detail rendered under Catalog cat-1.
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-1")).getByRole("button", { name: "Inspect" }));
    expect(await screen.findByText("Catalog detail read failed.")).toBeInTheDocument();
    expect(screen.queryByTestId("catalog-manifest")).toBeNull();
  });

  it("enforces RBAC gating: renders RestrictedPanel on 403 and read-only view without write grant", async () => {
    api.getSettings.mockRejectedValueOnce({ status: 403, body: { error: "ACTION_REFUSED" } });
    const { unmount } = mountPanel();
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
    unmount();

    api.getSettings.mockResolvedValue(storedSettings);
    mountPanel({
      displayName: "Synthetic viewer",
      roleTokens: [],
      permissions: ["Devices", "Operations"],
      canReadAdministration: false,
      onSignOut: () => {},
    });
    expect(await screen.findByTestId("log-detection-readonly")).toHaveTextContent(/Read-only/);
    expect(screen.getByLabelText(/Enable log detection \(P1/)).toBeDisabled();
    expect(screen.getByLabelText(/Enable statistical detection \(P2/)).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save settings" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Build draft catalog" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Freeze/ })).toBeNull();
  });

  it("is wired into Administration > Notifications and logging and stays locked without fetching for non-admin sessions", async () => {
    window.history.replaceState(null, "", "/?screen=administration&tab=platform&section=log-detection");
    render(
      <ThemeProvider theme={m3Theme}>
        <SessionContext.Provider value={{ displayName: "Synthetic viewer", roleTokens: [], permissions: ["Devices"], canReadAdministration: false, onSignOut: () => {} }}>
          <AdministrationScreen />
        </SessionContext.Provider>
      </ThemeProvider>,
    );
    expect(screen.getByRole("heading", { level: 2, name: "Notifications and logging" })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Template catalog" })).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
    expect(document.querySelector("section#admin-section-log-detection[data-locked='true']")).not.toBeNull();
    expect(api.getSettings).not.toHaveBeenCalled();
    expect(api.listCatalogs).not.toHaveBeenCalled();
  });

  it("renders the diff of a Compare from response that carries no top-level catalog_version", async () => {
    api.getDetail.mockReset().mockImplementation(async (_version: string, from?: string) =>
      from ? { diff: { ...detailAnswer.diff, from_version: from, to_version: "cat-2" } } : detailAnswer);
    mountPanel();
    await screen.findByTestId("catalog-row-cat-2");
    fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Inspect" }));
    expect(await screen.findByTestId("catalog-diff-view")).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole("combobox", { name: /Compare from/ }));
    fireEvent.click(await screen.findByRole("option", { name: "cat-1" }));
    await waitFor(() => expect(api.getDetail).toHaveBeenCalledWith("cat-2", "cat-1"));
    expect(await screen.findByTestId("catalog-diff-view")).toHaveTextContent("Diff: cat-1 → cat-2");
  });
  async function openTemplates(version: string) {
    await screen.findByText("Active catalog cat-1");
    fireEvent.click(within(screen.getByTestId(`catalog-row-${version}`)).getByRole("button", { name: "Inspect" }));
    return screen.findByTestId("catalog-templates-section");
  }

  it("lists a DRAFT version's templates with prevalence, class, S and the reclassified mark, and offers the form", async () => {
    mountPanel();
    const section = await openTemplates("cat-2");
    await waitFor(() => expect(api.listTemplates).toHaveBeenCalledWith("cat-2", {}));
    expect(await within(section).findByTestId("templates-count")).toHaveTextContent("2 templates shown of 2 matching");
    expect(within(section).getByTestId(`template-row-${T1}`)).toHaveTextContent("7 of 20 devices");
    expect(within(section).getByTestId(`template-row-${T1}`)).toHaveTextContent("S 0.3");
    expect(within(section).getByTestId(`template-row-${T2}`)).toHaveTextContent("reclassified");
    expect(screen.getByTestId(`template-reason-${T2}`)).toHaveTextContent("Last reclassification: routine on this platform");
    expect(within(screen.getByTestId(`template-row-${T1}`)).getByRole("button", { name: "Reclassify" })).toBeInTheDocument();
  });

  it("filters the template list and prints +N more when the page is capped", async () => {
    api.listTemplates.mockResolvedValue(templatesAnswer("DRAFT", { matching: 140, shown: 2, more: 138 }));
    mountPanel();
    const section = await openTemplates("cat-2");
    expect(await within(section).findByTestId("templates-count")).toHaveTextContent("2 templates shown of 140 matching · +138 more");
    fireEvent.change(within(section).getByLabelText("Filter templates"), { target: { value: "link is down" } });
    fireEvent.click(within(section).getByRole("button", { name: "Search" }));
    await waitFor(() => expect(api.listTemplates).toHaveBeenLastCalledWith("cat-2", { q: "link is down" }));
  });

  it("records a reclassification only with a reason of 8 characters and an explicit confirmation, then refreshes", async () => {
    mountPanel();
    await openTemplates("cat-2");
    const row = await screen.findByTestId(`template-row-${T1}`);
    fireEvent.click(within(row).getByRole("button", { name: "Reclassify" }));
    const form = await screen.findByTestId(`reclassify-form-${T1}`);
    const submit = within(form).getByRole("button", { name: "Record reclassification" });
    expect(submit).toBeDisabled();
    fireEvent.change(within(form).getByLabelText(/S weight/), { target: { value: "0.8" } });
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "short" } });
    fireEvent.click(within(form).getByRole("checkbox"));
    expect(submit).toBeDisabled();
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "serious on this platform" } });
    expect(submit).toBeEnabled();
    api.listCatalogs.mockResolvedValueOnce({
      ...storedCatalogs,
      catalogs: storedCatalogs.catalogs.map((c) => (c.catalog_version === "cat-2" ? { ...c, digest: "c".repeat(64) } : c)),
    });
    fireEvent.click(submit);
    await waitFor(() => expect(api.reclassify).toHaveBeenCalledWith("cat-2", T1, { s_weight: 0.8, reason: "serious on this platform" }));
    expect(await screen.findByTestId("reclassify-notice")).toHaveTextContent("takes effect when cat-2 is frozen");
    expect(screen.queryByTestId(`reclassify-form-${T1}`)).toBeNull();
    await waitFor(() => expect(api.listTemplates.mock.calls.length).toBeGreaterThan(1));
    await waitFor(() => expect(screen.getByTestId("catalog-row-cat-2")).toHaveTextContent("sha256:cccccccccccc"));
  });

  it("sends the class when only the class changes and shows the closed code word of a refusal", async () => {
    api.reclassify.mockRejectedValueOnce({ status: 409, body: { code: "CATALOG_NOT_DRAFT", message: "x" } });
    mountPanel();
    await openTemplates("cat-2");
    fireEvent.click(within(await screen.findByTestId(`template-row-${T1}`)).getByRole("button", { name: "Reclassify" }));
    const form = await screen.findByTestId(`reclassify-form-${T1}`);
    fireEvent.mouseDown(within(form).getByRole("combobox", { name: /Class/ }));
    fireEvent.click(await screen.findByRole("option", { name: "MARKER" }));
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "this is a hardware fault" } });
    fireEvent.click(within(form).getByRole("checkbox"));
    fireEvent.click(within(form).getByRole("button", { name: "Record reclassification" }));
    await waitFor(() => expect(api.reclassify).toHaveBeenCalledWith("cat-2", T1, { template_class: "MARKER", reason: "this is a hardware fault" }));
    expect(await within(form).findByText("CATALOG_NOT_DRAFT")).toBeInTheDocument();
    expect(within(form).getByText(/a frozen version is never edited/)).toBeInTheDocument();
  });

  it("shows the Layer A marker warning from the server", async () => {
    api.reclassify.mockResolvedValueOnce({
      catalog_version: "cat-2", template_id: T1, from: { template_class: "MARKER", s_weight: 1 }, to: { template_class: "MARKER", s_weight: 0.6 },
      reclassified: true, digest: "d".repeat(64), warning: "LAYER_A_MARKER_RECLASSIFIED",
    });
    mountPanel();
    await openTemplates("cat-2");
    fireEvent.click(within(await screen.findByTestId(`template-row-${T1}`)).getByRole("button", { name: "Reclassify" }));
    const form = await screen.findByTestId(`reclassify-form-${T1}`);
    fireEvent.change(within(form).getByLabelText(/S weight/), { target: { value: "0.6" } });
    fireEvent.change(within(form).getByLabelText(/Reason/), { target: { value: "known benign on this model" } });
    fireEvent.click(within(form).getByRole("checkbox"));
    fireEvent.click(within(form).getByRole("button", { name: "Record reclassification" }));
    expect(await screen.findByTestId("reclassify-notice")).toHaveTextContent("LAYER_A_MARKER_RECLASSIFIED");
  });

  it("shows a FROZEN version's templates read-only with the last reclassification reason and no form", async () => {
    api.listTemplates.mockResolvedValue(templatesAnswer("FROZEN"));
    mountPanel();
    const section = await openTemplates("cat-1");
    expect(await within(section).findByTestId(`template-row-${T2}`)).toHaveTextContent("reclassified");
    expect(screen.getByTestId(`template-reason-${T2}`)).toHaveTextContent("routine on this platform");
    expect(within(section).queryByRole("button", { name: "Reclassify" })).toBeNull();
    expect(api.reclassify).not.toHaveBeenCalled();
  });

  it("shows the aiview persona the list but never the reclassification form", async () => {
    mountPanel({
      displayName: "aiview",
      roleTokens: ["replay_viewer", "security_admin"],
      permissions: ["Administration"],
      canReadAdministration: true,
      onSignOut: () => {},
    });
    const section = await openTemplates("cat-2");
    expect(await within(section).findByTestId(`template-row-${T1}`)).toBeInTheDocument();
    expect(within(section).queryByRole("button", { name: "Reclassify" })).toBeNull();
    expect(within(section).queryByRole("button", { name: "Record reclassification" })).toBeNull();
  });

  it("shows a template read error as its closed code word and no list", async () => {
    api.listTemplates.mockRejectedValueOnce({ status: 404, body: { code: "CATALOG_NOT_FOUND", message: "No such catalog version." } });
    mountPanel();
    const section = await openTemplates("cat-2");
    expect(await within(section).findByText("CATALOG_NOT_FOUND")).toBeInTheDocument();
    expect(within(section).queryByTestId("templates-count")).toBeNull();
  });

  it("marks a reclassified template in the freeze diff", async () => {
    api.getDetail.mockResolvedValue({
      ...detailAnswer,
      diff: {
        ...detailAnswer.diff,
        class_changes: [{ template_id: T1, class_from: "UNCLASSED", class_to: "VENDOR_SEVERITY", s_from: 0.3, s_to: 0.8, marker_from: null, marker_to: null, reclassified: true }],
      },
    });
    mountPanel();
    await openTemplates("cat-2");
    expect(await screen.findByTestId("catalog-diff-view")).toHaveTextContent("UNCLASSED (S 0.3) → VENDOR_SEVERITY (S 0.8) · reclassified by a Security Admin");
  });

  describe("version diff lists", () => {
    const hexId = (n: number) => `${n.toString(16).padStart(8, "0")}${"ab".repeat(12)}`;
    const shareEntry = (n: number, source = "cp_messages") => ({ template_id: hexId(n), source_key: source, line_share: 0.0125 });

    async function inspectWithDiff(diff: Record<string, unknown>) {
      api.getDetail.mockReset().mockResolvedValue({ ...detailAnswer, diff: { ...detailAnswer.diff, ...diff } });
      mountPanel();
      await screen.findByText("Active catalog cat-1");
      fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Inspect" }));
      return screen.findByTestId("catalog-diff-view");
    }

    it("caps 12 added templates at 10 rows, then shows all and returns to 10", async () => {
      const view = await inspectWithDiff({ added: Array.from({ length: 12 }, (_, i) => shareEntry(i + 1)) });
      const list = within(view).getByTestId("catalog-diff-added");
      expect(list).toHaveTextContent("12 added templates");
      expect(list).toHaveTextContent("+2 more");
      expect(list).toHaveTextContent(hexId(10));
      expect(list).not.toHaveTextContent(hexId(11));
      expect(list).toHaveTextContent("1.25%");
      fireEvent.click(within(list).getByRole("button", { name: "Show all 12" }));
      expect(list).toHaveTextContent(hexId(12));
      expect(list).not.toHaveTextContent("+2 more");
      fireEvent.click(within(list).getByRole("button", { name: "Show first 10" }));
      expect(list).not.toHaveTextContent(hexId(11));
      expect(list).toHaveTextContent("+2 more");
    });

    it("lists removed templates with their source and line share", async () => {
      const view = await inspectWithDiff({ removed: [shareEntry(7, "pan_system"), shareEntry(8)] });
      const list = within(view).getByTestId("catalog-diff-removed");
      expect(list).toHaveTextContent("2 removed templates");
      expect(list).toHaveTextContent(hexId(7));
      expect(list).toHaveTextContent(hexId(8));
      expect(list).toHaveTextContent("1.25%");
      expect(list).not.toHaveTextContent("more");
    });

    it("caps 25 class changes at 10 and says how many are hidden", async () => {
      const changes = Array.from({ length: 25 }, (_, i) => ({
        template_id: hexId(i + 1), class_from: "UNCLASSED", class_to: "VENDOR_SEVERITY", s_from: 0.3, s_to: 0.8, marker_from: null, marker_to: null,
      }));
      const view = await inspectWithDiff({ class_changes: changes });
      const list = within(view).getByTestId("catalog-diff-class-changes");
      expect(list).toHaveTextContent("25 class changes");
      expect(list).toHaveTextContent("+15 more");
      expect(list).not.toHaveTextContent(hexId(11));
      fireEvent.click(within(list).getByRole("button", { name: "Show all 25" }));
      expect(list).toHaveTextContent(hexId(25));
    });

    it("prints the marker change of a class change and nothing when both markers are null", async () => {
      const view = await inspectWithDiff({
        class_changes: [
          { template_id: hexId(1), class_from: "UNCLASSED", class_to: "MARKER", s_from: 0.3, s_to: 0.8, marker_from: null, marker_to: "hw.edac.ce" },
          { template_id: hexId(2), class_from: "MARKER", class_to: "UNCLASSED", s_from: 0.8, s_to: 0.3, marker_from: "hw.edac.ce", marker_to: null },
          { template_id: hexId(3), class_from: "UNCLASSED", class_to: "VENDOR_SEVERITY", s_from: 0.3, s_to: 0.8, marker_from: null, marker_to: null },
        ],
      });
      const rows = within(view).getByTestId("catalog-diff-class-changes");
      expect(rows).toHaveTextContent("marker none → hw.edac.ce");
      expect(rows).toHaveTextContent("marker hw.edac.ce → none");
      expect(rows.textContent?.match(/marker /g)).toHaveLength(2);
    });

    it("renders the id mapping in a collapsed section that expands on request", async () => {
      const view = await inspectWithDiff({ mapping: { [hexId(1)]: [hexId(2), hexId(3)], [hexId(4)]: [hexId(5)] } });
      const section = within(view).getByTestId("catalog-diff-mapping");
      expect(section).toHaveTextContent("Id mapping (2 entries)");
      expect(section).not.toHaveTextContent(hexId(1));
      fireEvent.click(within(section).getByRole("button", { name: /Id mapping/ }));
      expect(section).toHaveTextContent(`${hexId(1)} → ${hexId(2)}, ${hexId(3)}`);
      expect(section).toHaveTextContent(`${hexId(4)} → ${hexId(5)}`);
    });

    it("renders a payload without added, removed or mapping as before and keeps the split history word", async () => {
      const view = await inspectWithDiff({});
      expect(within(view).queryByTestId("catalog-diff-added")).toBeNull();
      expect(within(view).queryByTestId("catalog-diff-removed")).toBeNull();
      expect(within(view).queryByTestId("catalog-diff-mapping")).toBeNull();
      expect(view).toHaveTextContent("added 10");
      expect(view).toHaveTextContent("removed 2");
      expect(within(view).getByTestId("catalog-diff-splits")).toHaveTextContent("[UNKNOWN_BEFORE]");
      expect(within(view).getByTestId("catalog-diff-splits")).toHaveTextContent("1 split template");
    });

    it("prints nothing for empty added, removed and mapping lists", async () => {
      const view = await inspectWithDiff({ added: [], removed: [], mapping: {} });
      expect(within(view).queryByTestId("catalog-diff-added")).toBeNull();
      expect(within(view).queryByTestId("catalog-diff-removed")).toBeNull();
      expect(within(view).queryByTestId("catalog-diff-mapping")).toBeNull();
    });

    it("shows the manifest source list when the answer carries one", async () => {
      api.getDetail.mockReset().mockResolvedValue({ ...detailAnswer, manifest: { ...detailAnswer.manifest, sources: ["cp_messages", "pan_system"] } });
      mountPanel();
      await screen.findByText("Active catalog cat-1");
      fireEvent.click(within(screen.getByTestId("catalog-row-cat-2")).getByRole("button", { name: "Inspect" }));
      expect(await screen.findByTestId("catalog-manifest-sources")).toHaveTextContent(/^Sources: .+, .+$/);
    });
  });
});
