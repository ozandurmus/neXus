import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogCatalogTemplatesAnswer, LogRareDetailAnswer } from "../src/auth/adminApi";
import { LogCatalogTemplatesSection } from "../src/app-shell/admin/settings/LogCatalogTemplatesSection";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * "Show an example" on a template of the catalog (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9). Synthetic opaque ids and masked
 * lines only (FW-TANGO-04, 192.0.2.x).
 */
const api = vi.hoisted(() => ({ list: vi.fn(), one: vi.fn(), read: vi.fn() }));

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/auth/adminApi")>()),
  listLogCatalogTemplates: api.list,
  getLogRareTemplate: api.one,
  getSystemLogText: api.read,
}));

const T1 = `t${"1".padStart(31, "0")}`;
const T2 = `t${"2".padStart(31, "0")}`;

const templates: LogCatalogTemplatesAnswer = {
  catalog_version: "cat-1", state: "FROZEN", matching: 2, shown: 2, more: 0, limit: 50,
  templates: [T1, T2].map((id) => ({
    template_id: id, source_key: "cp_messages", template_text: "kernel: <*> link is down", template_class: "UNCLASSED" as const, s_weight: 0.3,
    marker_id: null, provenance: "PROVISIONAL", prevalence_devices: 2, cohort_devices: 20, line_count: 10, reclassified: false,
  })),
};

const envelope = {
  p2_enabled: true, catalog_version: "cat-1", window: { days: 28, from: "2026-11-02", to: "2026-11-29", basis: "closed device-local days" },
  time_basis: "DEVICE_LOCAL", coverage: [], cohort_devices: 20, indexed_days: 28, newest_indexed_day: "2026-11-29", counts: "devices",
} as const;

const detail = (over: Record<string, unknown>): LogRareDetailAnswer => ({
  ...envelope, state: "OK", summary: "2 devices over 28 indexed days",
  template: {
    template_id: T1, template_text: "kernel: <*> link is down", source_key: "cp_messages", provenance: "PROVISIONAL", severity_weight: 0.3,
    template_class: "UNCLASSED", devices: 2, cohort_devices: 20, fleet_first_seen: null, fleet_first_seen_basis: "UNKNOWN",
    first_counted_day: null, lines: 4, trend: "UNKNOWN", max_score: null, rare: true, other_devices: 1, rare_reason: null, daily: [],
    device_list: [], devices_total: 2, devices_more: 0, devices_more_text: null, findings: [], findings_total: 0,
    findings_total_is_lower_bound: false, findings_more: 0, findings_more_text: null,
    examples: [
      { device: "FW-TANGO-04", source: "cp_messages", day: "2026-11-28", chunk_id: "chunk-a", offset: 10, length: 40 },
      { device: "FW-JULIET-06", source: "cp_messages", day: "2026-11-27", chunk_id: "chunk-b", offset: 20, length: 40 },
    ],
    examples_state: "OK", ...over,
  },
} as LogRareDetailAnswer);

const page = (text: string, masked = true) => ({
  text, masked_text: null, masked, source: "cp_messages", offset: 0, next_offset: text.length, eof: true, lines: 1, mask_rules: "logmask-v8",
});

function mount() {
  return render(<ThemeProvider theme={m3Theme}><LogCatalogTemplatesSection version="cat-1" state="FROZEN" canReclassify={false} /></ThemeProvider>);
}

describe("LogCatalogTemplatesSection: Show an example", () => {
  beforeEach(() => {
    api.list.mockReset().mockResolvedValue(templates);
    api.one.mockReset().mockResolvedValue(detail({}));
    api.read.mockReset().mockImplementation(async (chunk: string) => page(`link down on FW-TANGO-04 192.0.2.9 (${chunk})\nmore\n`));
  });

  it("fetches nothing before the click, then the pointers and the masked first lines of that template only", async () => {
    mount();
    const row = await screen.findByTestId(`template-row-${T1}`);
    expect(api.one).not.toHaveBeenCalled();
    expect(api.read).not.toHaveBeenCalled();
    fireEvent.click(within(screen.getByTestId(`template-example-${T1}`)).getByRole("button", { name: "Show an example" }));
    await screen.findByText("link down on FW-TANGO-04 192.0.2.9 (chunk-a)");
    await screen.findByText("link down on FW-TANGO-04 192.0.2.9 (chunk-b)");
    expect(api.one).toHaveBeenCalledTimes(1);
    expect(api.one).toHaveBeenCalledWith(T1, 28);
    expect(api.read).toHaveBeenCalledTimes(2);
    for (const call of api.read.mock.calls) expect(call[1].unmasked).toBe(false);
    expect(within(row).getAllByTestId("template-example-line")[0]).toHaveTextContent("FW-TANGO-04 · 2026-11-28");
    expect(document.body.textContent).not.toContain("more");
    expect(within(screen.getByTestId(`template-row-${T2}`)).queryByTestId("template-example-line")).toBeNull();
  });

  it("says why there is no example and reads no line", async () => {
    api.one.mockResolvedValue(detail({ examples: [], examples_state: "NO_STORED_POINTER" }));
    mount();
    await screen.findByTestId(`template-row-${T1}`);
    fireEvent.click(within(screen.getByTestId(`template-example-${T1}`)).getByRole("button", { name: "Show an example" }));
    expect(await screen.findByTestId("template-example-reason")).toHaveTextContent("no pointer to a line is stored");
    expect(api.read).not.toHaveBeenCalled();
  });

  it("says a template outside the frozen catalog has no counted line, and other refusals by their code", async () => {
    api.one.mockRejectedValueOnce({ status: 404, body: { code: "TEMPLATE_NOT_FOUND", error: "TEMPLATE_NOT_FOUND" } });
    mount();
    await screen.findByTestId(`template-row-${T1}`);
    fireEvent.click(within(screen.getByTestId(`template-example-${T1}`)).getByRole("button", { name: "Show an example" }));
    await waitFor(() => expect(screen.getByTestId("template-example-reason")).toHaveTextContent("not in the frozen catalog"));
    expect(api.read).not.toHaveBeenCalled();
  });
});
