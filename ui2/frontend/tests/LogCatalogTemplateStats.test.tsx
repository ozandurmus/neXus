import { render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogCatalogTemplate, LogCatalogTemplatesAnswer } from "../src/auth/adminApi";
import { chronicText, linesPerDayText, linkedCardsText, LogCatalogTemplatesSection, suppressedText } from "../src/app-shell/admin/settings/LogCatalogTemplatesSection";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Lines per day, chronic share and active suppressions on the catalog template rows (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md
 * section 9): a measured number, or "not measured" / "no baseline", never a silent zero or a dash. Synthetic opaque ids only.
 */
const api = vi.hoisted(() => ({ list: vi.fn() }));

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/auth/adminApi")>()),
  listLogCatalogTemplates: api.list,
}));

const id = (n: number) => `t${String(n).padStart(31, "0")}`;

const base = {
  source_key: "cp_messages", template_text: "kernel: <*> link is down", template_class: "UNCLASSED" as const, s_weight: 0.3,
  marker_id: null, provenance: "PROVISIONAL", prevalence_devices: 2, cohort_devices: 20, line_count: 10, reclassified: false,
};

const measured: LogCatalogTemplate = {
  ...base, template_id: id(1), lines_per_day: 34.3, lines_per_day_state: "OK", stat_devices: 40, chronic_devices: 3, chronic_share: 0.075,
  chronic_state: "OK", active_suppressions: 2, suppressions_state: "OK",
};
const noBaseline: LogCatalogTemplate = {
  ...base, template_id: id(2), lines_per_day: null, lines_per_day_state: "NOT_MEASURED", stat_devices: 0, chronic_devices: 0,
  chronic_share: null, chronic_state: "NO_BASELINE", active_suppressions: 0, suppressions_state: "OK",
};
const unread: LogCatalogTemplate = {
  ...base, template_id: id(3), lines_per_day: null, lines_per_day_state: "NOT_MEASURED", stat_devices: null, chronic_devices: null,
  chronic_share: null, chronic_state: "NOT_MEASURED", active_suppressions: null, suppressions_state: "NOT_MEASURED",
};

const answer = (templates: readonly LogCatalogTemplate[]): LogCatalogTemplatesAnswer => ({
  catalog_version: "cat-1", state: "FROZEN", matching: templates.length, shown: templates.length, more: 0, limit: 100, templates,
});

function mount() {
  return render(<ThemeProvider theme={m3Theme}><LogCatalogTemplatesSection version="cat-1" state="FROZEN" canReclassify={false} /></ThemeProvider>);
}

describe("template catalog figures", () => {
  beforeEach(() => {
    api.list.mockReset().mockResolvedValue(answer([measured, noBaseline, unread]));
  });

  it("shows measured numbers, no baseline and not measured on their own rows", async () => {
    mount();
    await screen.findByTestId(`template-row-${id(1)}`);
    expect(screen.getByTestId(`template-lines-per-day-${id(1)}`)).toHaveTextContent("Lines / day34.3");
    expect(screen.getByTestId(`template-chronic-${id(1)}`)).toHaveTextContent("Chronic3 of 40 devices, 8 %");
    expect(screen.getByTestId(`template-suppressed-${id(1)}`)).toHaveTextContent("Suppressed2 active");

    expect(screen.getByTestId(`template-lines-per-day-${id(2)}`)).toHaveTextContent("not measured");
    expect(screen.getByTestId(`template-chronic-${id(2)}`)).toHaveTextContent("no baseline");
    expect(screen.getByTestId(`template-suppressed-${id(2)}`)).toHaveTextContent("0 active");

    expect(screen.getByTestId(`template-lines-per-day-${id(3)}`)).toHaveTextContent("not measured");
    expect(screen.getByTestId(`template-chronic-${id(3)}`)).toHaveTextContent("not measured");
    expect(within(screen.getByTestId(`template-suppressed-${id(3)}`)).getByText("not measured")).toBeInTheDocument();
    expect(screen.getByTestId(`template-suppressed-${id(3)}`)).not.toHaveTextContent("0 active");
  });

  it("says what each figure counts and keeps the example button of the row", async () => {
    mount();
    await screen.findByTestId(`template-row-${id(1)}`);
    const note = screen.getByTestId("templates-figures-note");
    expect(note).toHaveTextContent("device-days");
    expect(note).toHaveTextContent("at least 80 % of at least 7 usable days");
    expect(within(screen.getByTestId(`template-example-${id(1)}`)).getByRole("button", { name: "Show an example" })).toBeInTheDocument();
  });

  it("an old answer without the fields reads as not measured, never zero", async () => {
    api.list.mockResolvedValue(answer([{ ...base, template_id: id(4) }]));
    mount();
    await screen.findByTestId(`template-row-${id(4)}`);
    expect(screen.getByTestId(`template-lines-per-day-${id(4)}`)).toHaveTextContent("not measured");
    expect(screen.getByTestId(`template-chronic-${id(4)}`)).toHaveTextContent("not measured");
    expect(screen.getByTestId(`template-suppressed-${id(4)}`)).toHaveTextContent("not measured");
  });

  it("names the scenario cards a marker feeds, says none when empty, and not reported for an older answer", async () => {
    const dimm = { card_id: "card.memory.dimm", name: "DIMM memory errors" };
    const disk = { card_id: "card.disk", name: "Disk I/O errors or read-only filesystem" };
    api.list.mockResolvedValue(answer([
      { ...measured, marker_id: "hw.edac.ue", linked_cards: [dimm] },
      { ...noBaseline, linked_cards: [] },
      { ...unread, marker_id: "io.error", linked_cards: [dimm, disk] },
      { ...base, template_id: id(4) },
    ]));
    mount();
    await screen.findByTestId(`template-row-${id(1)}`);
    const first = screen.getByTestId(`template-linked-cards-${id(1)}`);
    expect(first).toHaveTextContent("scenario cards derived from this template's marker");
    expect(first).toHaveTextContent("DIMM memory errors");
    expect(first).not.toHaveTextContent("No scenario card");
    expect(screen.getByTestId(`template-linked-cards-${id(2)}`)).toHaveTextContent("No scenario card");
    expect(screen.getByTestId(`template-linked-cards-${id(3)}`)).toHaveTextContent("DIMM memory errors, Disk I/O errors or read-only filesystem");
    const old = screen.getByTestId(`template-linked-cards-${id(4)}`);
    expect(old).toHaveTextContent("Not reported");
    expect(old).not.toHaveTextContent("No scenario card");
  });

  it("the text helpers", () => {
    expect(linkedCardsText({})).toBe("Not reported");
    expect(linkedCardsText({ linked_cards: [] })).toBe("No scenario card");
    expect(linkedCardsText({ linked_cards: [{ card_id: "card.disk", name: "Disk" }] })).toBe("Disk");
    expect(linesPerDayText({ lines_per_day: 0, lines_per_day_state: "OK" })).toBe("0");
    expect(linesPerDayText({ lines_per_day: null, lines_per_day_state: "NOT_MEASURED" })).toBe("not measured");
    expect(chronicText({ chronic_devices: 0, stat_devices: 12, chronic_state: "OK" })).toBe("0 of 12 devices, 0 %");
    expect(chronicText({ chronic_devices: 0, stat_devices: 0, chronic_state: "NO_BASELINE" })).toBe("no baseline");
    expect(chronicText({ chronic_devices: null, stat_devices: null, chronic_state: "NOT_MEASURED" })).toBe("not measured");
    expect(suppressedText({ active_suppressions: 0, suppressions_state: "OK" })).toBe("0");
    expect(suppressedText({ active_suppressions: null, suppressions_state: "NOT_MEASURED" })).toBe("not measured");
  });
});
