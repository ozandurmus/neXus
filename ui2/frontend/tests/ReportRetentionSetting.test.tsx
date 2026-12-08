import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import type { ReportCatalogue } from "../src/auth/adminApi";

/**
 * Reports retention setting (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05): the History sentence prints the server's
 * stored days; the "Keep generated files for N days" control shows value and bounds, saves, is read-only for a session
 * that cannot write, shows the refusal words and the plain warning on lowering. Masked, synthetic fixtures only.
 */
const catalogue = (days: number): ReportCatalogue => ({
  templates: [
    { template_id: "RPT-03", title: "Backup coverage and anomalies", audience: "Operations", question: "Which targets have an archive?", formats: ["PDF", "XLSX", "CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [] },
  ],
  frameworks: [], permissions: { masked: true, raw_view: false }, retention_days: days,
});

interface Setting { retention_days: number; can_write: boolean }
const bounds = { default_days: 30, min_days: 1, max_days: 365, updated_at: "2026-12-05T08:00:00Z" };

/** A tiny server: the catalogue and settings answer from `state`; a PUT stores the number unless `refuse` is set. */
function server(state: Setting, opts: { refuse?: { status: number; body: unknown }; settingsMissing?: boolean } = {}) {
  const puts: unknown[] = [];
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
    if (url === "/session/status") return json({ csrf_token: "csrf" });
    if (url === "/api/v2/reports/catalogue") return json(catalogue(state.retention_days));
    if (url === "/api/v2/reports/settings") {
      if (opts.settingsMissing) return json({}, 404);
      if (init?.method === "PUT") {
        const sent = JSON.parse(String(init.body)) as { retention_days: number };
        puts.push(sent);
        if (opts.refuse) return json(opts.refuse.body, opts.refuse.status);
        const lowered = sent.retention_days < state.retention_days;
        const changed = sent.retention_days !== state.retention_days;
        state.retention_days = sent.retention_days;
        return json({ ...state, ...bounds, changed, ...(lowered ? { warning: "Files already stored keep the expiry they were created with; only reports generated from now on are kept for 7 days." } : {}) });
      }
      return json({ ...state, ...bounds });
    }
    if (url.startsWith("/api/v2/reports/runs")) return json({ runs: [], permissions: { masked: true, raw_view: false }, next_cursor: null, total_matching: 0 });
    return json({}, 404);
  }));
  return puts;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T09:00:00Z"));
  window.history.replaceState(null, "", "/?screen=reports");
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers(); });

async function openHistory() {
  render(<ReportsScreen />);
  await waitFor(() => expect(screen.getByRole("tab", { name: "History" })).toBeEnabled());
  fireEvent.click(screen.getByRole("tab", { name: "History" }));
  await screen.findByRole("table", { name: "Report history" });
}
/** Save is disabled until the typed number is a changed, in-range whole number: wait for it, then click. */
async function clickSave() {
  const save = screen.getByRole("button", { name: "Save" });
  await waitFor(() => expect(save).toBeEnabled());
  fireEvent.click(save);
}
const sentence = () => document.querySelector("[data-report-kept-sentence]")?.textContent ?? "";

describe("Reports retention setting", () => {
  it("prints the server's stored days in the History sentence, not a fixed 30", async () => {
    server({ retention_days: 45, can_write: false });
    await openHistory();
    await waitFor(() => expect(sentence()).toContain("Generated files are kept for 45 days."));
    expect(sentence()).not.toContain("30 days");
  });

  it("a security_admin sees the control with the stored value and the bounds", async () => {
    server({ retention_days: 14, can_write: true });
    await openHistory();
    const input = await screen.findByLabelText("Keep generated files for N days") as HTMLInputElement;
    expect(input.value).toBe("14");
    expect(input.min).toBe("1");
    expect(input.max).toBe("365");
    expect(screen.getByText("1 to 365 days, default 30")).toBeInTheDocument();
    expect(screen.getByText(/Files already stored keep the expiry they were created with\./)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("saves the number, updates the sentence and refreshes the catalogue figure", async () => {
    const puts = server({ retention_days: 30, can_write: true });
    await openHistory();
    const input = await screen.findByLabelText("Keep generated files for N days");
    fireEvent.change(input, { target: { value: "90" } });
    await clickSave();
    await screen.findByText("Saved.");
    expect(puts).toEqual([{ retention_days: 90 }]);
    expect(sentence()).toContain("kept for 90 days.");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the plain warning when the days are lowered, and the value is still saved", async () => {
    const puts = server({ retention_days: 30, can_write: true });
    await openHistory();
    fireEvent.change(await screen.findByLabelText("Keep generated files for N days"), { target: { value: "7" } });
    await clickSave();
    const warning = await screen.findByText(/Files already stored keep the expiry they were created with; only reports generated from now on/);
    expect(warning.closest("[data-report-retention-warning]")).not.toBeNull();
    expect(puts).toEqual([{ retention_days: 7 }]);
    expect(sentence()).toContain("kept for 7 days.");
  });

  it("does not offer a number outside the bounds", async () => {
    const puts = server({ retention_days: 30, can_write: true });
    await openHistory();
    const input = await screen.findByLabelText("Keep generated files for N days");
    for (const bad of ["0", "366", "-3", "7.5", ""]) {
      fireEvent.change(input, { target: { value: bad } });
      expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
    fireEvent.change(input, { target: { value: "366" } });
    expect(screen.getByText("A whole number from 1 to 365.")).toBeInTheDocument();
    expect(puts).toEqual([]);
  });

  it("shows the server's refusal words with its code and keeps the stored value", async () => {
    server({ retention_days: 30, can_write: true }, { refuse: { status: 400, body: { error: "INVALID_RETENTION_DAYS", reason: "retention_days is a whole number of days from 1 to 365." } } });
    await openHistory();
    fireEvent.change(await screen.findByLabelText("Keep generated files for N days"), { target: { value: "5" } });
    await clickSave();
    const alert = await screen.findByText("INVALID_RETENTION_DAYS: retention_days is a whole number of days from 1 to 365.");
    expect(alert.closest("[data-report-retention-error]")).not.toBeNull();
    expect(sentence()).toContain("kept for 30 days.");
  });

  it("is read-only text for a session that cannot write", async () => {
    server({ retention_days: 21, can_write: false });
    await openHistory();
    const note = await waitFor(() => {
      const found = document.querySelector("[data-report-retention-readonly]");
      expect(found).not.toBeNull();
      return found as HTMLElement;
    });
    expect(note.textContent).toContain("kept for 21 days");
    expect(note.textContent).toContain("needs the Security Admin role");
    expect(screen.queryByLabelText("Keep generated files for N days")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("falls back to the catalogue's figure and hides the control when the settings cannot be read", async () => {
    server({ retention_days: 30, can_write: true }, { settingsMissing: true });
    await openHistory();
    await waitFor(() => expect(sentence()).toContain("Generated files are kept for 30 days."));
    expect(screen.queryByLabelText("Keep generated files for N days")).toBeNull();
  });
});
