import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { BackupDeviations } from "../src/auth/adminApi";
import type { BackupDeviationSettings } from "../src/modules/backup/deviationSettingsApi";
import { BackupDeviationCard, MajorDeviationList } from "../src/product-modules/recovery/BackupDeviationCard";
import { BackupDeviationWindowControl, parseWindowDays, WINDOW_SENTENCE } from "../src/product-modules/recovery/BackupDeviationWindowControl";

/**
 * The Backups "major configuration changes" window as a setting (PO rule 2026-12-02 configurable, not constant): the card's
 * heading and sentences follow the answer's window_days, and a security_admin sets 1 to 30 days or returns to 7. Synthetic
 * names only.
 */
const ROUTE = "/api/v2/backups/deviations/settings";

const deviations = (over: Partial<BackupDeviations> = {}): BackupDeviations => ({
  window_days: 14,
  window_source: "SETTING",
  total_deviations_checked: 30,
  devices_known: 40,
  active_major_deviations: [
    { device_id: "d1", hostname: "FW-TANGO-04-M1", vendor: "check_point", category: "routing", changed_at: "2026-11-22T06:00:00Z", count: 1, sections: ["static-route"] },
  ],
  ...over,
});

const settings = (over: Partial<BackupDeviationSettings> = {}): BackupDeviationSettings => ({
  window_days: 7, default_days: 7, min_days: 1, max_days: 30, window_source: "DEFAULT", updated_at: null, can_set: true, ...over,
});

const jsonReply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A stub of the settings route: GET answers `stored`, PUT stores the body's days and answers the new settings. */
function stubSettings(stored: BackupDeviationSettings, puts: unknown[] = []) {
  let current = stored;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/session/status") return jsonReply(200, { csrf_token: "synthetic-token" });
    if (url === ROUTE && (init?.method ?? "GET") === "GET") return jsonReply(200, current);
    if (url === ROUTE && init?.method === "PUT") {
      const body = JSON.parse(String(init.body)) as { window_days: number };
      puts.push(body);
      if (body.window_days < 1 || body.window_days > 30) {
        return jsonReply(400, { error: "INVALID_WINDOW_DAYS", message: "window_days must be a whole number of days from 1 to 30 (7 is the default)" });
      }
      const changed = body.window_days !== current.window_days;
      current = { ...current, window_days: body.window_days, window_source: body.window_days === 7 ? "DEFAULT" : "SETTING", changed };
      return jsonReply(200, current);
    }
    return jsonReply(404, { error: "NOT_FOUND" });
  }));
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("the card follows window_days", () => {
  it("prints the window of the answer in the figure sentence and the empty reason", () => {
    render(<BackupDeviationCard deviations={deviations({ total_deviations_checked: 0, active_major_deviations: [] })} />);
    const card = screen.getByText("Active major deviations").closest("[data-kpi]")!;
    expect(card.textContent).toContain("0 of 40 devices compared · last 14 days");
    expect(card.textContent).not.toContain("7 days");
    // the reason is the hover text of the UNKNOWN word
    expect(card.innerHTML).toContain("in the last 14 days");
  });

  it("says one day in the singular", () => {
    render(<BackupDeviationCard deviations={deviations({ window_days: 1 })} />);
    expect(screen.getByText("Active major deviations").closest("[data-kpi]")!.textContent).toContain("last 1 day");
  });

  it("falls back to 7 only when an older answer carries no window", () => {
    render(<BackupDeviationCard deviations={deviations({ window_days: undefined })} />);
    expect(screen.getByText("Active major deviations").closest("[data-kpi]")!.textContent).toContain("last 7 days");
  });

  it("prints the window in the list heading", () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-11-23T06:00:00Z"));
    render(<MajorDeviationList deviations={deviations({ window_days: 14 })} />);
    expect(document.getElementById("major-deviations")!.textContent).toContain("Major configuration changes · last 14 days");
  });

  it("shows no window control without the screen's callback", () => {
    stubSettings(settings());
    render(<BackupDeviationCard deviations={deviations()} />);
    expect(screen.queryByTestId("deviation-window")).toBeNull();
  });
});

describe("the window control", () => {
  it("shows the default window, the one sentence and the admin controls", async () => {
    stubSettings(settings());
    render(<BackupDeviationWindowControl />);
    expect(await screen.findByTestId("deviation-window-current")).toHaveTextContent("Window: last 7 days (default)");
    expect(screen.getByTestId("deviation-window")).toHaveTextContent(WINDOW_SENTENCE);
    expect(screen.getByTestId("deviation-window-input")).toHaveValue(7);
    expect(screen.getByTestId("deviation-window-default")).toBeDisabled();
    expect(screen.getByTestId("deviation-window-default")).toHaveTextContent("Use the default 7 days");
  });

  it("saves a value, tells the screen to read the deviations again and shows the new window", async () => {
    const puts: unknown[] = [];
    stubSettings(settings(), puts);
    const onChanged = vi.fn();
    render(<BackupDeviationWindowControl onChanged={onChanged} />);
    fireEvent.change(await screen.findByTestId("deviation-window-input"), { target: { value: "14" } });
    fireEvent.click(screen.getByTestId("deviation-window-save"));
    await waitFor(() => expect(screen.getByTestId("deviation-window-notice")).toHaveTextContent("Saved."));
    expect(puts).toEqual([{ window_days: 14 }]);
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("deviation-window-current")).toHaveTextContent("Window: last 14 days (set by a security_admin)");
    expect(screen.getByTestId("deviation-window-default")).toBeEnabled();
  });

  it("returns to the default 7 days", async () => {
    const puts: unknown[] = [];
    stubSettings(settings({ window_days: 21, window_source: "SETTING" }), puts);
    render(<BackupDeviationWindowControl onChanged={vi.fn()} />);
    expect(await screen.findByTestId("deviation-window-current")).toHaveTextContent("Window: last 21 days (set by a security_admin)");
    fireEvent.click(screen.getByTestId("deviation-window-default"));
    await waitFor(() => expect(screen.getByTestId("deviation-window-current")).toHaveTextContent("Window: last 7 days (default)"));
    expect(puts).toEqual([{ window_days: 7 }]);
  });

  it("refuses an out-of-range or non-integer value on the client and sends nothing", async () => {
    const puts: unknown[] = [];
    stubSettings(settings(), puts);
    render(<BackupDeviationWindowControl />);
    const input = await screen.findByTestId("deviation-window-input");
    for (const bad of ["0", "31", "-2", "7.5", ""]) {
      fireEvent.change(input, { target: { value: bad } });
      expect(screen.getByTestId("deviation-window-save"), bad).toBeDisabled();
    }
    fireEvent.change(input, { target: { value: "31" } });
    expect(screen.getByTestId("deviation-window")).toHaveTextContent("Use a whole number of days from 1 to 30.");
    expect(puts).toEqual([]);
    expect(parseWindowDays("30", 1, 30)).toBe(30);
    expect(parseWindowDays("1", 1, 30)).toBe(1);
    expect(parseWindowDays("abc", 1, 30)).toBeNull();
  });

  it("shows the server's refusal in its own words", async () => {
    stubSettings(settings());
    render(<BackupDeviationWindowControl />);
    const input = await screen.findByTestId("deviation-window-input");
    // the value passes the client check but the server refuses the write (for example its bounds changed meanwhile)
    vi.stubGlobal("fetch", vi.fn(async (u: RequestInfo | URL) => String(u) === "/session/status"
      ? jsonReply(200, { csrf_token: "synthetic-token" })
      : jsonReply(400, { error: "INVALID_WINDOW_DAYS", message: "window_days must be a whole number of days from 1 to 30 (7 is the default)" })));
    fireEvent.change(input, { target: { value: "30" } });
    fireEvent.click(screen.getByTestId("deviation-window-save"));
    expect(await screen.findByTestId("deviation-window-error")).toHaveTextContent("from 1 to 30");
  });

  it("is read-only text for a caller who cannot set it", async () => {
    stubSettings(settings({ window_days: 14, window_source: "SETTING", can_set: false }));
    render(<BackupDeviationWindowControl />);
    expect(await screen.findByTestId("deviation-window-current")).toHaveTextContent("Window: last 14 days (set by a security_admin)");
    expect(screen.getByTestId("deviation-window-readonly")).toHaveTextContent("Only a security_admin can change this value.");
    expect(screen.queryByTestId("deviation-window-input")).toBeNull();
    expect(screen.queryByTestId("deviation-window-save")).toBeNull();
    expect(screen.queryByTestId("deviation-window-default")).toBeNull();
  });

  it("says the setting is unavailable when it cannot be read, never a default", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonReply(503, { error: "SETTINGS_UNAVAILABLE", message: "the Backups window setting could not be read" })));
    render(<BackupDeviationWindowControl />);
    expect(await screen.findByTestId("deviation-window-read-error")).toHaveTextContent("Window setting unavailable: the Backups window setting could not be read");
    expect(screen.queryByTestId("deviation-window-input")).toBeNull();
  });
});

describe("the card with the window control", () => {
  it("places the control under the card when the screen asks for it", async () => {
    stubSettings(settings({ window_days: 14, window_source: "SETTING" }));
    render(<BackupDeviationCard deviations={deviations()} onWindowChanged={vi.fn()} />);
    const control = await screen.findByTestId("deviation-window");
    expect(within(control).getByTestId("deviation-window-current")).toHaveTextContent("last 14 days");
    expect(screen.getByText("Active major deviations").closest("[data-kpi]")).not.toBeNull();
  });
});
