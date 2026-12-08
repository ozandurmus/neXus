import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { getCutoverSettings, putCutoverSettings, type CutoverSettings } from "../src/auth/adminApi";
import { CutoverRetentionCard, lowerRetentionWarning } from "../src/product-modules/policy/cutover/CutoverRetentionCard";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  getCutoverSettings: vi.fn(), putCutoverSettings: vi.fn(),
}));

/** Retention card of the cutover screen (PO 2026-12-02 configurable-not-constant). Numbers and switches only; the dates are pinned. */
const settings = (over: Partial<CutoverSettings> = {}): CutoverSettings => ({
  flow_retention_days: 90, default_flow_retention_days: 90, min_flow_retention_days: 7, max_flow_retention_days: 1825,
  retention_enabled: true, deployment_enabled: true, source: "STORED", updated_at: "2026-12-01T08:00:00Z", can_write: true, ...over,
});

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T10:00:00Z"));
  vi.mocked(getCutoverSettings).mockReset().mockResolvedValue(settings());
  vi.mocked(putCutoverSettings).mockReset();
});
afterEach(() => { vi.useRealTimers(); });

const daysField = () => screen.getByLabelText("Flow retention (days)") as HTMLInputElement;
const save = () => screen.getByRole("button", { name: "Save retention" });

describe("Retention card", () => {
  it("shows the live days, the default, the range and the switch", async () => {
    vi.mocked(getCutoverSettings).mockResolvedValue(settings({ flow_retention_days: 30 }));
    render(<CutoverRetentionCard />);
    const live = await screen.findByText(/Flow rows of an assessment are kept for/);
    expect(live.textContent).toContain("30 days");
    expect(live.textContent).toContain("default 90 days, allowed 7 to 1825");
    expect(screen.getByText(/The hourly removal of expired flow rows is on\./)).toBeInTheDocument();
    expect(daysField().value).toBe("30");
  });

  it("says when the default applies, when the pass is switched off and when the deployment holds it off", async () => {
    vi.mocked(getCutoverSettings).mockResolvedValue(settings({ source: "DEFAULT", updated_at: null, retention_enabled: false }));
    const { unmount } = render(<CutoverRetentionCard />);
    expect((await screen.findByText(/switched off; no flow row is removed/)).textContent).toContain("No value is stored: the default applies.");
    unmount();
    vi.mocked(getCutoverSettings).mockResolvedValue(settings({ deployment_enabled: false }));
    render(<CutoverRetentionCard />);
    expect(await screen.findByText(/switched off for this deployment, whatever is stored here/)).toBeInTheDocument();
  });

  it("is read-only for a role that cannot write", async () => {
    vi.mocked(getCutoverSettings).mockResolvedValue(settings({ can_write: false }));
    render(<CutoverRetentionCard />);
    await screen.findByText(/Flow rows of an assessment are kept for/);
    expect(screen.queryByLabelText("Flow retention (days)")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save retention" })).toBeNull();
    expect(screen.queryByText("Role: not permitted")).toBeNull();
  });

  it("reads UNKNOWN when the setting cannot be read, never the default as if stored", async () => {
    vi.mocked(getCutoverSettings).mockRejectedValue({ status: 500, body: { error: "SETTINGS_UNREADABLE" } });
    render(<CutoverRetentionCard />);
    expect((await screen.findByText(/Retention is UNKNOWN/)).textContent).toContain("SETTINGS_UNREADABLE");
    expect(screen.queryByLabelText("Flow retention (days)")).toBeNull();
  });

  it("raises without any confirmation and sends only the changed key", async () => {
    vi.mocked(putCutoverSettings).mockResolvedValue(settings({ flow_retention_days: 120 }));
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    expect(save()).toBeDisabled();
    fireEvent.change(daysField(), { target: { value: "120" } });
    fireEvent.click(save());
    await waitFor(() => expect(putCutoverSettings).toHaveBeenCalledWith({ flow_retention_days: 120 }));
    expect(screen.queryByText(/removed at the next hourly pass/)).toBeNull();
    expect(await screen.findByText("Retention saved.")).toBeInTheDocument();
    expect(daysField().value).toBe("120");
  });

  it("asks for the plain sentence before a LOWER value and saves only after the confirmation", async () => {
    vi.mocked(putCutoverSettings).mockResolvedValue(settings({ flow_retention_days: 30 }));
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    fireEvent.change(daysField(), { target: { value: "30" } });
    fireEvent.click(save());
    const warning = await screen.findByText(lowerRetentionWarning(30));
    expect(warning.textContent).toBe("Flow rows of assessments older than 30 days are removed at the next hourly pass; verdicts and counts are kept; removed rows cannot be restored, and raising the value later does not bring them back.");
    expect(putCutoverSettings).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText(lowerRetentionWarning(30))).toBeNull();
    expect(putCutoverSettings).not.toHaveBeenCalled();
    fireEvent.click(save());
    fireEvent.click(await screen.findByRole("button", { name: "Lower to 30 days" }));
    await waitFor(() => expect(putCutoverSettings).toHaveBeenCalledWith({ flow_retention_days: 30 }));
    expect(await screen.findByText("Retention saved.")).toBeInTheDocument();
    expect(screen.queryByText(lowerRetentionWarning(30))).toBeNull();
  });

  it("switches the pass off without a confirmation and sends only the switch", async () => {
    vi.mocked(putCutoverSettings).mockResolvedValue(settings({ retention_enabled: false }));
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    fireEvent.click(screen.getByRole("checkbox", { name: "Remove expired flow rows every hour" }));
    fireEvent.click(save());
    await waitFor(() => expect(putCutoverSettings).toHaveBeenCalledWith({ retention_enabled: false }));
    expect(screen.queryByText(/removed at the next hourly pass/)).toBeNull();
  });

  it("does not offer Save for a value outside the range and says the range", async () => {
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    for (const value of ["6", "1826", "0", ""]) {
      fireEvent.change(daysField(), { target: { value } });
      expect(save()).toBeDisabled();
    }
    fireEvent.change(daysField(), { target: { value: "6" } });
    expect(screen.getByText("A whole number from 7 to 1825.")).toBeInTheDocument();
    fireEvent.change(daysField(), { target: { value: "7" } });
    expect(save()).toBeEnabled();
  });

  it("shows the server's refusal sentence as it is and keeps the typed value", async () => {
    vi.mocked(putCutoverSettings).mockRejectedValue({ status: 400, body: { error: "CUTOVER_SETTINGS_INVALID", message: "flow_retention_days must be a whole number from 7 to 1825." } });
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    fireEvent.change(daysField(), { target: { value: "120" } });
    fireEvent.click(save());
    expect((await screen.findByText("flow_retention_days must be a whole number from 7 to 1825.")).closest("[role=alert]")).not.toBeNull();
    expect(daysField().value).toBe("120");
  });

  it("shows the role refusal on a 403", async () => {
    vi.mocked(putCutoverSettings).mockRejectedValue({ status: 403, body: { error: "CUTOVER_SETTINGS_NOT_PERMITTED" } });
    render(<CutoverRetentionCard />);
    await screen.findByLabelText("Flow retention (days)");
    fireEvent.change(daysField(), { target: { value: "100" } });
    fireEvent.click(save());
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });
});
