import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { EventTriggerTimingCard } from "../src/product-modules/operations/eventtrigger/EventTriggerTimingCard";
import {
  changedTiming, clockAsMinutes, minutesAsClock, readTiming, secondsWord, timingFieldsProblem, timingProblem, timingWord,
} from "../src/product-modules/operations/eventtrigger/eventTriggerTimingModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-09T12:00:00Z");
const REASON = "Tighten the timing during the pilot window";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

type Key = "blackout_start_minute" | "blackout_end_minute" | "guard_start_minute" | "quiet_debounce_seconds"
  | "max_debounce_wait_seconds" | "unit_cooldown_seconds" | "unit_hourly_cap" | "fleet_hourly_cap";

const SHAPE: Record<Key, { shipped: number; min: number; max: number; unit: string; stricter: "LOWER" | "HIGHER" }> = {
  blackout_start_minute: { shipped: 105, min: 0, max: 105, unit: "minutes after local midnight", stricter: "LOWER" },
  blackout_end_minute: { shipped: 180, min: 180, max: 360, unit: "minutes after local midnight", stricter: "HIGHER" },
  guard_start_minute: { shipped: 45, min: 30, max: 45, unit: "minute of the hour", stricter: "LOWER" },
  quiet_debounce_seconds: { shipped: 90, min: 90, max: 600, unit: "seconds", stricter: "HIGHER" },
  max_debounce_wait_seconds: { shipped: 600, min: 600, max: 3600, unit: "seconds", stricter: "HIGHER" },
  unit_cooldown_seconds: { shipped: 600, min: 600, max: 7200, unit: "seconds", stricter: "HIGHER" },
  unit_hourly_cap: { shipped: 6, min: 1, max: 6, unit: "triggers per hour", stricter: "LOWER" },
  fleet_hourly_cap: { shipped: 30, min: 1, max: 30, unit: "triggers per hour", stricter: "LOWER" },
};
const KEYS = Object.keys(SHAPE) as Key[];

function timing(values: Partial<Record<Key, number>> = {}, over: Record<string, unknown> = {}) {
  const settings: Record<string, unknown> = {};
  for (const key of KEYS) {
    const value = values[key] ?? SHAPE[key].shipped;
    settings[key] = { value, ...SHAPE[key], source: value === SHAPE[key].shipped ? "DEFAULT" : "SETTING" };
  }
  return { source: Object.keys(values).length ? "SETTING" : "DEFAULT", settings, updated_at: null, may_write: false, ...over };
}

interface Call { readonly method: string; readonly body: unknown }
interface Reply { readonly status: number; readonly body: unknown }

/** GET answers come from the queue (the last one repeats); a PUT answers with `put`. */
function stubServer(gets: readonly Reply[], put: Reply = { status: 200, body: {} }) {
  const calls: Call[] = [];
  let reads = 0;
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const json = (r: Reply) => Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status }));
    if (url === "/session/status") return json({ status: 200, body: { csrf_token: "csrf-test" } });
    if (url !== "/api/v2/event-trigger/timing") return json({ status: 404, body: {} });
    calls.push({ method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return method === "PUT" ? json(put) : json(gets[Math.min(reads++, gets.length - 1)]);
  }));
  return { calls, puts: () => calls.filter((c) => c.method === "PUT"), gets: () => calls.filter((c) => c.method === "GET") };
}

function mount() {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerTimingCard now={NOW} /></ThemeProvider>);
}

const ok = (t: Record<string, unknown>): Reply => ({ status: 200, body: { timing: t } });

async function openEditor() {
  fireEvent.click(await screen.findByRole("button", { name: "Edit timing" }));
  return screen.getByRole("dialog");
}

function setField(label: RegExp | string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("Event trigger timing card (read side)", () => {
  it("shows all eight values with the shipped value and the bound, local times as HH:MM, and says nothing is stored", async () => {
    stubServer([ok(timing())]);
    mount();
    await screen.findByTestId("timing-default");
    expect(screen.getByTestId("timing-default")).toHaveTextContent("ships with these values");
    expect(screen.getAllByTestId(/^timing-[a-z_]+$/).filter((el) => el.tagName === "TR")).toHaveLength(8);
    const start = screen.getByTestId("timing-blackout_start_minute");
    expect(within(start).getByTestId("timing-value")).toHaveTextContent("01:45");
    expect(within(start).getByTestId("timing-bound")).toHaveTextContent("00:00 (strictest) to 01:45 (shipped)");
    const end = screen.getByTestId("timing-blackout_end_minute");
    expect(within(end).getByTestId("timing-value")).toHaveTextContent("03:00");
    expect(within(end).getByTestId("timing-bound")).toHaveTextContent("06:00 (strictest) to 03:00 (shipped)");
    const quiet = screen.getByTestId("timing-quiet_debounce_seconds");
    expect(within(quiet).getByTestId("timing-value")).toHaveTextContent("90 s (1 min 30 s)");
    expect(within(quiet).getByTestId("timing-shipped")).toHaveTextContent("90 s (1 min 30 s)");
    expect(screen.getByTestId("timing-guard_start_minute")).toHaveTextContent("minute 45");
  });

  it("each caption says what the value changes in words", async () => {
    stubServer([ok(timing())]);
    mount();
    await screen.findByTestId("timing-quiet_debounce_seconds");
    expect(screen.getByTestId("timing-quiet_debounce_seconds")).toHaveTextContent("wait this long after the last event before one collection");
    expect(screen.getByTestId("timing-blackout_start_minute")).toHaveTextContent("No event-triggered collection starts between the blackout start and end");
  });

  it("a stored value is marked stored; an unreadable one is unknown, never the shipped value", async () => {
    const t = timing({ unit_hourly_cap: 3 }, { source: "UNKNOWN" });
    const settings = t.settings as Record<string, Record<string, unknown>>;
    settings.fleet_hourly_cap = { ...settings.fleet_hourly_cap, value: null, source: "UNKNOWN" };
    stubServer([ok(t)]);
    mount();
    const cap = await screen.findByTestId("timing-unit_hourly_cap");
    expect(within(cap).getByTestId("timing-value")).toHaveTextContent("3 (stored)");
    expect(within(screen.getByTestId("timing-fleet_hourly_cap")).getByTestId("timing-value")).toHaveTextContent("unknown");
    expect(screen.getByTestId("timing-unknown")).toHaveTextContent("nothing is claimed about it");
  });

  it("is read-only without may_write, with a sentence saying who changes it", async () => {
    stubServer([ok(timing({}, { may_write: false }))]);
    mount();
    await screen.findByTestId("timing-read-only");
    expect(screen.getByTestId("timing-read-only")).toHaveTextContent("Only a security administrator changes the timing.");
    expect(screen.queryByRole("button", { name: /edit timing/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /use the shipped values/i })).toBeNull();
  });

  it("a 404 reads 'not reported by this server' and offers no edit control", async () => {
    stubServer([{ status: 404, body: {} }]);
    mount();
    expect(await screen.findByTestId("timing-problem")).toHaveTextContent("The event trigger timing is not reported by this server.");
    expect(screen.queryByTestId("timing-quiet_debounce_seconds")).toBeNull();
    expect(screen.queryByRole("button", { name: /edit timing/i })).toBeNull();
  });

  it("a failed read is UNKNOWN: the server's own sentence, no table, no controls", async () => {
    stubServer([{ status: 500, body: { code: "X", message: "The setting store is unavailable." } }]);
    mount();
    expect(await screen.findByTestId("timing-problem")).toHaveTextContent("The setting store is unavailable.");
    expect(screen.queryByTestId("timing-default")).toBeNull();
    expect(screen.queryByRole("button", { name: /edit timing/i })).toBeNull();
  });

  it("an answer in another shape reads 'not reported'", async () => {
    stubServer([{ status: 200, body: {} }]);
    mount();
    expect(await screen.findByTestId("timing-problem")).toHaveTextContent("not reported");
  });
});

describe("Event trigger timing editor (security_admin)", () => {
  it("sends only the changed keys with the reason, shows the warning and re-reads the timing", async () => {
    const warning = "Event-triggered collections now wait or are skipped more often; the scheduled runs are not affected.";
    const after = timing({ blackout_start_minute: 60, unit_hourly_cap: 3 }, { may_write: true });
    const server = stubServer([ok(timing({}, { may_write: true })), ok(after)],
      { status: 200, body: { timing: { ...after, changed: true, warning } } });
    mount();
    await openEditor();
    setField(/Backup blackout starts/, "01:00");
    setField(/Collections per unit per hour/, "3");
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Save timing" }));
    await waitFor(() => expect(server.puts()).toHaveLength(1));
    expect(server.puts()[0].body).toEqual({ blackout_start_minute: 60, unit_hourly_cap: 3, reason: REASON });
    expect(await screen.findByTestId("timing-warning")).toHaveTextContent(warning);
    await waitFor(() => expect(server.gets().length).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(within(screen.getByTestId("timing-unit_hourly_cap")).getByTestId("timing-value")).toHaveTextContent("3 (stored)"));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("starts from the stored values, shows the caption, unit and bound under each field and blocks a looser value without sending", async () => {
    const server = stubServer([ok(timing({ quiet_debounce_seconds: 300 }, { may_write: true }))]);
    mount();
    await openEditor();
    expect((screen.getByLabelText(/Quiet time before a collection/) as HTMLInputElement).value).toBe("300");
    expect((screen.getByLabelText(/Backup blackout starts/) as HTMLInputElement).value).toBe("01:45");
    const help = within(screen.getByRole("dialog")).getByText(/wait this long after the last event before one collection/);
    expect(help).toHaveTextContent("Unit: seconds.");
    expect(help).toHaveTextContent("Allowed: 600 s (10 min) (strictest) to 90 s (1 min 30 s) (shipped).");
    setField("Reason", REASON);
    setField(/Quiet time before a collection/, "89");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("not looser than 90 s");
    expect(screen.getByRole("button", { name: "Save timing" })).toBeDisabled();
    setField(/Quiet time before a collection/, "601");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("allowed");
    setField(/Quiet time before a collection/, "300");
    setField(/Backup blackout starts/, "01:46");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("not looser than 01:45");
    setField(/Backup blackout starts/, "soon");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("enter a time as HH:MM");
    setField(/Backup blackout starts/, "01:45");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("Change at least one value");
    expect(server.puts()).toHaveLength(0);
  });

  it("blocks a fleet cap below the per-unit cap", async () => {
    stubServer([ok(timing({}, { may_write: true }))]);
    mount();
    await openEditor();
    setField(/Collections fleet-wide per hour/, "4");
    setField("Reason", REASON);
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("not below the per-unit cap");
    setField(/Collections per unit per hour/, "4");
    expect(screen.queryByTestId("save-blocked-reason")).toBeNull();
    expect(screen.getByRole("button", { name: "Save timing" })).toBeEnabled();
  });

  it("shows the server's refusal and its closed code and keeps the dialog open", async () => {
    stubServer([ok(timing({}, { may_write: true }))],
      { status: 400, body: { code: "TIMING_LOOSENING_NEEDS_PO", message: "fleet_hourly_cap cannot be set looser than the shipped value 30: loosening needs a Product Owner decision." } });
    mount();
    await openEditor();
    setField(/Collections fleet-wide per hour/, "10");
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Save timing" }));
    expect(await screen.findByTestId("write-failure")).toHaveTextContent("TIMING_LOOSENING_NEEDS_PO");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("'Use the shipped values' sends the default key with the reason and is offered only when a value is not shipped", async () => {
    const after = timing({}, { may_write: true });
    const server = stubServer([ok(timing({ unit_cooldown_seconds: 1200 }, { may_write: true })), ok(after)],
      { status: 200, body: { timing: { ...after, changed: true } } });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Use the shipped values" }));
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Write the shipped values" }));
    await waitFor(() => expect(server.puts()).toHaveLength(1));
    expect(server.puts()[0].body).toEqual({ default: true, reason: REASON });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(screen.queryByRole("button", { name: "Use the shipped values" })).toBeNull());
    expect(screen.getByTestId("timing-default")).toBeInTheDocument();
  });

  it("says when a write changed nothing", async () => {
    const same = timing({}, { may_write: true });
    stubServer([ok(same)], { status: 200, body: { timing: { ...same, changed: false } } });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Edit timing" }));
    setField(/Collections per unit per hour/, "5");
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Save timing" }));
    expect(await screen.findByTestId("timing-unchanged")).toHaveTextContent("nothing was changed");
  });
});

describe("timing model", () => {
  it("converts local times and words", () => {
    expect(minutesAsClock(105)).toBe("01:45");
    expect(minutesAsClock(360)).toBe("06:00");
    expect(clockAsMinutes("1:45")).toBe(105);
    expect(clockAsMinutes("24:00")).toBeNull();
    expect(clockAsMinutes("01:60")).toBeNull();
    expect(clockAsMinutes("1.45")).toBeNull();
    expect(secondsWord(90)).toBe("90 s (1 min 30 s)");
    expect(secondsWord(600)).toBe("600 s (10 min)");
    expect(secondsWord(45)).toBe("45 s");
    expect(timingWord("unit_hourly_cap", null)).toBe("not reported");
    expect(timingWord("guard_start_minute", 45)).toBe("minute 45");
  });

  it("readTiming accepts the server shape and refuses anything else", () => {
    expect(readTiming({ timing: timing() })).not.toBeNull();
    expect(readTiming({})).toBeNull();
    expect(readTiming({ timing: { ...timing(), may_write: "yes" } })).toBeNull();
    expect(readTiming({ timing: { ...timing(), source: "WHO KNOWS" } })).toBeNull();
    const broken = timing();
    delete (broken.settings as Record<string, unknown>).fleet_hourly_cap;
    expect(readTiming({ timing: broken })).toBeNull();
  });

  it("validates each draft against the bound and sends only changed keys", () => {
    const t = readTiming({ timing: timing({ unit_hourly_cap: 3 }) })!;
    expect(timingProblem("unit_hourly_cap", "3", t.settings.unit_hourly_cap)).toBeNull();
    expect(timingProblem("unit_hourly_cap", "7", t.settings.unit_hourly_cap)).toContain("not looser than 6");
    expect(timingProblem("unit_hourly_cap", "0", t.settings.unit_hourly_cap)).toContain("allowed");
    expect(timingProblem("unit_hourly_cap", "2.5", t.settings.unit_hourly_cap)).toContain("whole number");
    const drafts = {
      blackout_start_minute: "01:45", blackout_end_minute: "03:00", guard_start_minute: "45", quiet_debounce_seconds: "90",
      max_debounce_wait_seconds: "600", unit_cooldown_seconds: "600", unit_hourly_cap: "2", fleet_hourly_cap: "30",
    };
    expect(changedTiming(t, drafts)).toEqual({ unit_hourly_cap: 2 });
    expect(timingFieldsProblem(t, drafts)).toBeNull();
    expect(timingFieldsProblem(t, { ...drafts, unit_hourly_cap: "3" })).toBe("Change at least one value.");
  });
});
