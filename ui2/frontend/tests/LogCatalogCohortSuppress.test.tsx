import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogCatalogTemplate, LogCatalogTemplatesAnswer, LogCohortPreview } from "../src/auth/adminApi";
import { LogCatalogTemplatesSection } from "../src/app-shell/admin/settings/LogCatalogTemplatesSection";
import { sourceCohortOffered, templateCohortConfirmText, templateCohortSuppressionRequest } from "../src/shared-domain/logSuppressionModel";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * "Suppress for the cohort" on a template row of the catalog (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, amendment
 * 2026-12-13): the vendor is read from stored coverage, never from the spelling of the source key. Synthetic ids only.
 */
const api = vi.hoisted(() => ({ list: vi.fn(), preview: vi.fn(), create: vi.fn() }));

vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/auth/adminApi")>()),
  listLogCatalogTemplates: api.list,
  getLogSourceCohortPreview: api.preview,
  createLogSuppression: api.create,
}));

const T1 = `t${"1".padStart(31, "0")}`;
const NOW = "2026-12-13T10:00:00Z";

const row = (active: number): LogCatalogTemplate => ({
  template_id: T1, source_key: "cp_messages", template_text: "kernel: <*> link is down", template_class: "UNCLASSED", s_weight: 0.3,
  marker_id: null, provenance: "PROVISIONAL", prevalence_devices: 2, cohort_devices: 20, line_count: 10, reclassified: false,
  lines_per_day: 5, lines_per_day_state: "OK", stat_devices: 4, chronic_devices: 0, chronic_share: 0, chronic_state: "OK",
  active_suppressions: active, suppressions_state: "OK", linked_cards: [],
});

const answer = (active: number): LogCatalogTemplatesAnswer => ({
  catalog_version: "cat-1", state: "FROZEN", matching: 1, shown: 1, more: 0, limit: 100, templates: [row(active)],
});

const available: LogCohortPreview = {
  available: true, vendor: "check_point", vendor_words: "Check Point", source_key: "cp_messages", source_words: "cp messages", devices: 4,
};

function mount(canReclassify: boolean, state = "FROZEN") {
  return render(<ThemeProvider theme={m3Theme}><LogCatalogTemplatesSection version="cat-1" state={state} canReclassify={canReclassify} /></ThemeProvider>);
}

async function open() {
  await screen.findByTestId(`template-row-${T1}`);
  fireEvent.click(screen.getByRole("button", { name: "Suppress for the cohort" }));
  return screen.findByTestId(`cohort-suppress-form-${T1}`);
}

/** Waits for the control to be enabled, then clicks it: a click on a disabled button is dropped without an error. */
async function press(name: string) {
  const button = await screen.findByRole("button", { name });
  await waitFor(() => expect(screen.getByRole("button", { name })).toBeEnabled());
  fireEvent.click(button);
}

function fill(days: string, reason: string) {
  fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: days } });
  fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: reason } });
}

describe("catalog row: suppress the template for its cohort", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(NOW));
    api.list.mockReset().mockResolvedValue(answer(2));
    api.preview.mockReset().mockResolvedValue({ cohort_preview: available });
    api.create.mockReset().mockResolvedValue({ suppression: {} });
  });
  afterEach(() => { vi.useRealTimers(); });

  it("offers the button to a security admin on a frozen and on a draft version, and not to the read-only role", async () => {
    const { unmount } = mount(true, "FROZEN");
    await screen.findByTestId(`template-row-${T1}`);
    expect(screen.getByRole("button", { name: "Suppress for the cohort" })).toBeInTheDocument();
    unmount();
    const draft = mount(true, "DRAFT");
    await screen.findByTestId(`template-row-${T1}`);
    expect(screen.getByRole("button", { name: "Suppress for the cohort" })).toBeInTheDocument();
    draft.unmount();
    mount(false, "FROZEN");
    await screen.findByTestId(`template-row-${T1}`);
    expect(screen.queryByRole("button", { name: "Suppress for the cohort" })).toBeNull();
  });

  it("reads the cohort of the row's source key only when the control is opened", async () => {
    mount(true);
    await screen.findByTestId(`template-row-${T1}`);
    expect(api.preview).not.toHaveBeenCalled();
    await open();
    expect(api.preview).toHaveBeenCalledWith("cp_messages");
  });

  it("an unavailable cohort shows the server's note and offers no way to confirm", async () => {
    api.preview.mockResolvedValue({
      cohort_preview: { available: false, source_key: "cp_messages", note: "No vendor is stored for any device with coverage of this log source, so its cohort is unknown." },
    });
    mount(true);
    await open();
    expect(await screen.findByTestId(`cohort-suppress-note-${T1}`)).toHaveTextContent("No vendor is stored for any device");
    expect(screen.queryByLabelText("Suppression days")).toBeNull();
    expect(screen.queryByRole("button", { name: "Review" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Confirm suppression" })).toBeNull();
    expect(api.create).not.toHaveBeenCalled();
  });

  it("a cohort of more than one vendor is shown as the server's note, never a first-found vendor", async () => {
    api.preview.mockResolvedValue({ cohort_preview: { available: false, source_key: "cp_messages", note: "This log source is read from devices of more than one vendor, so start from a device finding." } });
    mount(true);
    await open();
    expect(await screen.findByTestId(`cohort-suppress-note-${T1}`)).toHaveTextContent("more than one vendor");
    expect(screen.queryByRole("button", { name: "Review" })).toBeNull();
  });

  it("a preview that cannot be read offers nothing either", async () => {
    api.preview.mockRejectedValue({ status: 500, body: {} });
    mount(true);
    await open();
    expect(await screen.findByTestId(`cohort-suppress-note-${T1}`)).toHaveTextContent("could not be read");
    expect(screen.queryByRole("button", { name: "Review" })).toBeNull();
  });

  it("the confirmation names the template, the cohort, the stored device count and the until date", async () => {
    mount(true);
    await open();
    await screen.findByLabelText("Suppression days");
    fill("14", "known noise on this source");
    await press("Review");
    const text = (await screen.findByTestId(`cohort-suppress-confirm-text-${T1}`)).textContent ?? "";
    expect(text).toContain(`Suppress template kernel: <*> link is down (${T1}) for the cohort Check Point, source cp messages`);
    expect(text).toContain("(4 stored devices today; devices that join later are covered too)");
    expect(text).toContain("for 14 days, until 2026-12-27?");
    expect(text).toContain("The findings stay created and counted and are listed under suppressed");
  });

  it("confirm sends exactly the cohort body, then refreshes the row so its active count moves", async () => {
    api.list.mockResolvedValueOnce(answer(2)).mockResolvedValue(answer(3));
    mount(true);
    await open();
    await screen.findByLabelText("Suppression days");
    fill("14", "  known noise on this source  ");
    await press("Review");
    await press("Confirm suppression");
    await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
    expect(api.create).toHaveBeenCalledWith({
      rule_key: T1, scope: "COHORT", vendor: "check_point", source_key: "cp_messages", days: 14, reason: "known noise on this source",
    });
    await waitFor(() => expect(screen.getByTestId(`template-suppressed-${T1}`)).toHaveTextContent("3 active"));
    expect(api.list).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("suppress-notice")).toHaveTextContent("suppressed for the cohort Check Point");
    expect(screen.queryByTestId(`cohort-suppress-form-${T1}`)).toBeNull();
  });

  it("a server refusal is worded by its code and an unknown code is shown verbatim", async () => {
    api.create.mockRejectedValueOnce({ status: 409, body: { code: "SUPPRESSION_COHORT_EMPTY", error: "SUPPRESSION_COHORT_EMPTY", message: "server words" } });
    mount(true);
    await open();
    await screen.findByLabelText("Suppression days");
    fill("7", "known noise");
    await press("Review");
    await press("Confirm suppression");
    expect(await screen.findByText(/No stored device of this vendor has coverage of this log source/)).toBeInTheDocument();
    expect(screen.getByText("SUPPRESSION_COHORT_EMPTY")).toBeInTheDocument();

    api.create.mockRejectedValueOnce({ status: 409, body: { code: "MARKER_NOT_SUPPRESSIBLE", message: "x" } });
    await press("Confirm suppression");
    expect(await screen.findByText(/severity weight 1\.0 can be acknowledged but never suppressed by rule/)).toBeInTheDocument();

    api.create.mockRejectedValueOnce({ status: 400, body: { code: "SOMETHING_NEW_999", message: "A sentence the server wrote." } });
    await press("Confirm suppression");
    expect(await screen.findByText("A sentence the server wrote.")).toBeInTheDocument();
    expect(screen.getByText("SOMETHING_NEW_999")).toBeInTheDocument();
  });

  it.each([["0", "known noise"], ["91", "known noise"], ["14", ""], ["14", "   "], ["1.5", "known noise"]])(
    "days %j with reason %j is refused before any request",
    async (days, reason) => {
      mount(true);
      await open();
      await screen.findByLabelText("Suppression days");
      fill(days, reason);
      expect(screen.getByRole("button", { name: "Review" })).toBeDisabled();
      expect(screen.queryByRole("button", { name: "Confirm suppression" })).toBeNull();
      expect(api.create).not.toHaveBeenCalled();
    },
  );

  it("a boundary of 1 and of 90 days is accepted and 90 days is dated 90 days on", async () => {
    mount(true);
    await open();
    await screen.findByLabelText("Suppression days");
    fill("90", "known noise");
    expect(screen.getByRole("button", { name: "Review" })).toBeEnabled();
    await press("Review");
    expect(screen.getByTestId(`cohort-suppress-confirm-text-${T1}`)).toHaveTextContent("for 90 days, until 2027-03-13?");
    expect(within(screen.getByTestId(`cohort-suppress-form-${T1}`)).getByRole("button", { name: "Confirm suppression" })).toBeEnabled();
  });
});

describe("cohort suppression model", () => {
  it("offers only an available preview with a vendor, a source and devices", () => {
    expect(sourceCohortOffered(available)).toBe(true);
    expect(sourceCohortOffered({ ...available, available: false })).toBe(false);
    expect(sourceCohortOffered({ ...available, vendor: undefined })).toBe(false);
    expect(sourceCohortOffered({ ...available, devices: 0 })).toBe(false);
    expect(sourceCohortOffered(null)).toBe(false);
  });

  it("builds the exact request body and a singular sentence", () => {
    if (!sourceCohortOffered(available)) throw new Error("offered");
    expect(templateCohortSuppressionRequest(T1, available, 3, "r")).toEqual({
      rule_key: T1, scope: "COHORT", vendor: "check_point", source_key: "cp_messages", days: 3, reason: "r",
    });
    const one = { ...available, devices: 1 };
    expect(templateCohortConfirmText({ template_id: T1, template_text: null }, one, 1, Date.parse(NOW)))
      .toContain("UNKNOWN (template text not in the catalog)");
    expect(templateCohortConfirmText({ template_id: T1 }, one, 1, Date.parse(NOW))).toContain("(1 stored device today;");
    expect(templateCohortConfirmText({ template_id: T1 }, one, 1, Date.parse(NOW))).toContain("for 1 day, until 2026-12-14?");
  });
});
