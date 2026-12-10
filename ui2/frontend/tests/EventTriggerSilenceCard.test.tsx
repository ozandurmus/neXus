import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { EventTriggerSilenceCard } from "../src/product-modules/operations/eventtrigger/EventTriggerSilenceCard";
import { EventTriggerStatusPanel } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusPanel";
import {
  describeNoChangeEvents,
  describeSilenceTooltip,
  type EventTriggerKillSwitchSummary,
  type EventTriggerProjection,
  type ProjectedUnitRow,
} from "../src/product-modules/operations/eventtrigger/eventTriggerModel";
import {
  readSilenceSetting,
  silenceDaysProblem,
  silenceFieldsProblem,
} from "../src/product-modules/operations/eventtrigger/eventTriggerSilenceModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-05T12:00:00Z");
const REASON = "Quiet domain, shorter notice";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function setting(over: Record<string, unknown> = {}) {
  return { silence_days: 14, default: 14, min: 1, max: 90, warn_above: 30, source: "DEFAULT", updated_at: null, may_write: false, ...over };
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
    if (url !== "/api/v2/event-trigger/silence-days") return json({ status: 404, body: {} });
    calls.push({ method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return method === "PUT" ? json(put) : json(gets[Math.min(reads++, gets.length - 1)]);
  }));
  return { calls, puts: () => calls.filter((c) => c.method === "PUT"), gets: () => calls.filter((c) => c.method === "GET") };
}

const ok = (s: Record<string, unknown>, extra: Record<string, unknown> = {}): Reply => ({ status: 200, body: { silence_setting: s, ...extra } });

function mount() {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerSilenceCard now={NOW} /></ThemeProvider>);
}

async function openEditor() {
  fireEvent.click(await screen.findByRole("button", { name: "Change the notice days" }));
  return screen.getByRole("dialog");
}

describe("Silent source notice card (read side)", () => {
  it("says in words what it changes and shows value, shipped value and bounds", async () => {
    stubServer([ok(setting())]);
    mount();
    await screen.findByTestId("silence-value");
    expect(screen.getByTestId("silence-caption")).toHaveTextContent(
      "A source that has sent no policy-install event for this many days gets an informational notice; it never means the policy did not change.");
    expect(screen.getByTestId("silence-value")).toHaveTextContent("14 days");
    expect(screen.getByTestId("silence-facts")).toHaveTextContent("Shipped value 14 days; allowed 1 to 90 days.");
    expect(screen.getByTestId("silence-facts")).toHaveTextContent("No value is stored: the shipped value applies.");
  });

  it("a stored value shows its source and age", async () => {
    stubServer([ok(setting({ silence_days: 21, source: "STORED", updated_at: "2026-12-05T11:00:00Z" }))]);
    mount();
    await screen.findByTestId("silence-value");
    expect(screen.getByTestId("silence-value")).toHaveTextContent("21 days");
    expect(screen.getByTestId("silence-facts")).toHaveTextContent("A stored value applies.");
  });

  it("is read-only text without may_write", async () => {
    stubServer([ok(setting({ may_write: false }))]);
    mount();
    await screen.findByTestId("silence-value");
    expect(screen.getByTestId("silence-read-only")).toHaveTextContent("Only a Security Admin can change this value.");
    expect(screen.queryByRole("button", { name: "Change the notice days" })).toBeNull();
  });

  it("a failed read is UNKNOWN, never the shipped value", async () => {
    stubServer([{ status: 500, body: { code: "STORE_UNAVAILABLE" } }]);
    mount();
    expect(await screen.findByTestId("silence-problem")).toHaveTextContent("UNKNOWN");
    expect(screen.queryByTestId("silence-value")).toBeNull();
    expect(screen.queryByRole("button", { name: "Change the notice days" })).toBeNull();
  });

  it("a 404 reads 'not reported' and a malformed answer reads UNKNOWN", async () => {
    stubServer([{ status: 404, body: {} }]);
    const first = mount();
    expect(await screen.findByTestId("silence-problem")).toHaveTextContent("not reported by this server");
    first.unmount();
    stubServer([{ status: 200, body: { silence_setting: { silence_days: "14" } } }]);
    mount();
    expect(await screen.findByTestId("silence-problem")).toHaveTextContent("UNKNOWN");
  });
});

describe("Silent source notice editor (security_admin)", () => {
  it("sends the days with the reason, shows the warning above 30 and re-reads the setting", async () => {
    const warning = "A value above 30 days hides a silent source for longer before the notice appears.";
    const after = setting({ silence_days: 45, source: "STORED", may_write: true, updated_at: "2026-12-05T12:00:00Z" });
    const server = stubServer([ok(setting({ may_write: true })), ok(after)], { status: 200, body: { silence_setting: after, changed: true, warning } });
    mount();
    await openEditor();
    fireEvent.change(screen.getByLabelText(/Days without a policy-install event/), { target: { value: "45" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(server.puts()).toHaveLength(1));
    expect(server.puts()[0].body).toEqual({ silence_days: 45, reason: REASON });
    expect(await screen.findByTestId("silence-warning")).toHaveTextContent(warning);
    await waitFor(() => expect(screen.getByTestId("silence-value")).toHaveTextContent("45 days"));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("validates the days against the server's bounds and blocks saving without sending", async () => {
    const server = stubServer([ok(setting({ may_write: true }))]);
    mount();
    await openEditor();
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    const days = screen.getByLabelText(/Days without a policy-install event/);
    fireEvent.change(days, { target: { value: "91" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("At most 90 days.");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(days, { target: { value: "0" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("At least 1 day.");
    fireEvent.change(days, { target: { value: "ten" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("whole number of days from 1 to 90");
    fireEvent.change(days, { target: { value: "14" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("Change the value.");
    expect(server.puts()).toHaveLength(0);
  });

  it("'Use the shipped value' puts the default into the field", async () => {
    stubServer([ok(setting({ may_write: true, silence_days: 40, source: "STORED", updated_at: "2026-12-04T10:00:00Z" }))]);
    mount();
    await openEditor();
    const days = screen.getByLabelText(/Days without a policy-install event/) as HTMLInputElement;
    expect(days.value).toBe("40");
    fireEvent.click(screen.getByRole("button", { name: "Use the shipped value" }));
    expect(days.value).toBe("14");
  });

  it("gates the reason to 8 to 500 characters", async () => {
    stubServer([ok(setting({ may_write: true }))]);
    mount();
    await openEditor();
    fireEvent.change(screen.getByLabelText(/Days without a policy-install event/), { target: { value: "10" } });
    for (const [reason, enabled] of [["short", false], ["x".repeat(501), false], [REASON, true]] as const) {
      fireEvent.change(screen.getByLabelText("Reason"), { target: { value: reason } });
      if (enabled) expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
      else expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
  });

  it("shows the server's own refusal and leaves the dialog open", async () => {
    stubServer([ok(setting({ may_write: true }))],
      { status: 400, body: { code: "SILENCE_DAYS_ABOVE_CEILING", message: "The silence day count must be at most 90 days." } });
    mount();
    await openEditor();
    fireEvent.change(screen.getByLabelText(/Days without a policy-install event/), { target: { value: "60" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const failure = await screen.findByTestId("write-failure");
    expect(failure).toHaveTextContent("The silence day count must be at most 90 days.");
    expect(failure).toHaveTextContent("SILENCE_DAYS_ABOVE_CEILING");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });
});

describe("silence model", () => {
  const read = readSilenceSetting({ silence_setting: setting({ may_write: true }) })!;

  it("validates a draft and sends only a changed value", () => {
    expect(silenceDaysProblem("1", read)).toBeNull();
    expect(silenceDaysProblem("90", read)).toBeNull();
    expect(silenceDaysProblem("91", read)).toContain("At most 90");
    expect(silenceDaysProblem("0", read)).toContain("At least 1");
    expect(silenceDaysProblem("1.5", read)).toContain("whole number");
    expect(silenceDaysProblem("", read)).toContain("whole number");
    expect(silenceFieldsProblem("14", read)).toBe("Change the value.");
    expect(silenceFieldsProblem("15", read)).toBeNull();
  });

  it("refuses a malformed answer", () => {
    expect(readSilenceSetting({})).toBeNull();
    expect(readSilenceSetting({ silence_setting: { ...setting(), may_write: "yes" } })).toBeNull();
    expect(readSilenceSetting({ silence_setting: { ...setting(), source: "UNKNOWN" } })).toBeNull();
    expect(readSilenceSetting({ silence_setting: { ...setting(), silence_days: 0 } })).toBeNull();
  });
});

describe("the notice tooltip follows the server's threshold", () => {
  const KILL_SWITCH: EventTriggerKillSwitchSummary = { globalEnabled: true, haltedVendors: [], haltedSources: [], failClosedUnknown: false };
  const quiet: ProjectedUnitRow = {
    unitKind: "DOMAIN", displayName: "DOM-TANGO-04", vendor: "checkpoint", livenessState: "CONNECTED", livenessHealthy: true,
    lastDeviceEventAt: "2026-11-20T11:45:00Z", lastReceivedAt: "2026-11-20T11:46:00Z", lastPolicyCollectedAt: "2026-11-27T11:50:00Z",
    pendingDeferState: "NONE", pendingStatusText: null, triggerDueAt: null,
    noChangeEventsFlag: true, noChangeEventsCode: "NO_CHANGE_EVENTS_N_DAYS",
    noChangeEventsMessage: "No policy-install events received for 14 days", noChangeEventsAlarm: false,
  };
  const projection = (over: Partial<EventTriggerProjection> = {}): EventTriggerProjection => ({
    masked: true, projectedAt: NOW.toISOString(), units: [quiet], fleetCoverageByVendor: {}, ...over,
  });

  it("describeNoChangeEvents is unchanged at the default: same notice, informational, never 'no changes'", () => {
    expect(describeNoChangeEvents(quiet)).toEqual({
      code: "NO_CHANGE_EVENTS_N_DAYS",
      message: "No policy-install events received for 14 days",
      tone: "neutral",
      alarm: false,
    });
  });

  it("prints '(after N days)' from the answer and nothing of its own when the answer lacks it", () => {
    expect(describeSilenceTooltip(14)).toBe("NO_CHANGE_EVENTS_N_DAYS (after 14 days)");
    expect(describeSilenceTooltip(10)).toBe("NO_CHANGE_EVENTS_N_DAYS (after 10 days)");
    for (const bad of [undefined, null, 0, 91, 1.5, Number.NaN]) {
      expect(describeSilenceTooltip(bad)).toBe("NO_CHANGE_EVENTS_N_DAYS");
    }
  });

  it("the row carries the tooltip with the stored threshold", () => {
    const { rerender } = render(<EventTriggerStatusPanel projection={projection({ silenceThresholdDays: 10 })} killSwitch={KILL_SWITCH} now={NOW} />);
    expect(screen.getByTestId("no-change-events-info")).toHaveAttribute("title", "NO_CHANGE_EVENTS_N_DAYS (after 10 days)");
    rerender(<EventTriggerStatusPanel projection={projection()} killSwitch={KILL_SWITCH} now={NOW} />);
    expect(screen.getByTestId("no-change-events-info")).toHaveAttribute("title", "NO_CHANGE_EVENTS_N_DAYS");
  });
});
