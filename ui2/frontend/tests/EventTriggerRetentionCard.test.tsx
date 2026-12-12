import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { EventTriggerRetentionCards } from "../src/product-modules/operations/eventtrigger/EventTriggerRetentionCard";
import {
  COUNTER_RETENTION_WORDS,
  EVENT_RETENTION_WORDS,
  readRetentionSetting,
  retentionDaysProblem,
  retentionFieldsProblem,
  withClosedSentence,
} from "../src/product-modules/operations/eventtrigger/eventTriggerRetentionModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-05T12:00:00Z");
const REASON = "Shorter window for the pilot";
const EVENT_PATH = "/api/v2/event-trigger/event-retention";
const COUNTER_PATH = "/api/v2/event-trigger/counter-retention";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function eventSetting(over: Record<string, unknown> = {}) {
  return { days: 30, default: 30, min: 2, max: 90, source: "DEFAULT", updated_at: null, may_write: false, ...over };
}
function counterSetting(over: Record<string, unknown> = {}) {
  return { days: 30, default: 30, min: 14, max: 90, source: "DEFAULT", updated_at: null, may_write: false, ...over };
}

interface Call { readonly path: string; readonly method: string; readonly body: unknown }
interface Reply { readonly status: number; readonly body: unknown }

/** GET answers come from each path's queue (the last one repeats); a PUT answers with that path's `put`. */
function stubServer(gets: Record<string, readonly Reply[]>, puts: Record<string, Reply> = {}) {
  const calls: Call[] = [];
  const reads: Record<string, number> = {};
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const json = (r: Reply) => Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status }));
    if (url === "/session/status") return json({ status: 200, body: { csrf_token: "csrf-test" } });
    if (url !== EVENT_PATH && url !== COUNTER_PATH) return json({ status: 404, body: {} });
    calls.push({ path: url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (method === "PUT") return json(puts[url] ?? { status: 200, body: {} });
    const queue = gets[url] ?? [{ status: 404, body: {} }];
    const n = reads[url] ?? 0;
    reads[url] = n + 1;
    return json(queue[Math.min(n, queue.length - 1)]);
  }));
  return { calls, puts: (path: string) => calls.filter((c) => c.method === "PUT" && c.path === path) };
}

const okEvent = (s: Record<string, unknown>, extra: Record<string, unknown> = {}): Reply => ({ status: 200, body: { event_retention: s, ...extra } });
const okCounter = (s: Record<string, unknown>, extra: Record<string, unknown> = {}): Reply => ({ status: 200, body: { counter_retention: s, ...extra } });

function mount() {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerRetentionCards now={NOW} /></ThemeProvider>);
}
const eventCard = () => screen.getByTestId("event-trigger-event-retention");
const counterCard = () => screen.getByTestId("event-trigger-counter-retention");

describe("Retention cards (read side)", () => {
  it("each card says what its number governs and shows the effective days, default flag and range", async () => {
    stubServer({ [EVENT_PATH]: [okEvent(eventSetting())], [COUNTER_PATH]: [okCounter(counterSetting())] });
    mount();
    await screen.findByTestId("event-retention-value");
    await screen.findByTestId("counter-retention-value");
    expect(screen.getByTestId("event-retention-caption")).toHaveTextContent("durable direct-syslog events and the idle scopes");
    expect(screen.getByTestId("counter-retention-caption")).toHaveTextContent("hourly receiver counters");
    expect(screen.getByTestId("event-retention-value")).toHaveTextContent("30 days");
    expect(screen.getByTestId("event-retention-facts")).toHaveTextContent("Shipped value 30 days; allowed 2 to 90 days.");
    expect(screen.getByTestId("event-retention-facts")).toHaveTextContent("No value is stored: the shipped value applies.");
    expect(screen.getByTestId("counter-retention-facts")).toHaveTextContent("allowed 14 to 90 days.");
  });

  it("a stored value shows its source and when it was last changed", async () => {
    stubServer({
      [EVENT_PATH]: [okEvent(eventSetting({ days: 45, source: "STORED", updated_at: "2026-12-05T11:00:00Z" }))],
      [COUNTER_PATH]: [okCounter(counterSetting())],
    });
    mount();
    await screen.findByTestId("event-retention-value");
    expect(screen.getByTestId("event-retention-value")).toHaveTextContent("45 days");
    expect(screen.getByTestId("event-retention-facts")).toHaveTextContent("A stored value applies.");
    expect(screen.getByTestId("event-retention-updated")).toHaveTextContent("Stored value updated");
    expect(screen.queryByTestId("counter-retention-updated")).toBeNull();
  });

  it("without may_write (operator, aiview) both cards are read-only text with no edit control", async () => {
    stubServer({ [EVENT_PATH]: [okEvent(eventSetting())], [COUNTER_PATH]: [okCounter(counterSetting())] });
    mount();
    await screen.findByTestId("event-retention-value");
    await screen.findByTestId("counter-retention-value");
    expect(screen.getByTestId("event-retention-read-only")).toHaveTextContent("Only a Security Admin can change this value.");
    expect(screen.getByTestId("counter-retention-read-only")).toHaveTextContent("Only a Security Admin can change this value.");
    expect(screen.queryByRole("button", { name: /Change the .* retention days/ })).toBeNull();
    expect(screen.queryByText(/Reason/)).toBeNull();
  });

  it("an unreadable setting is UNKNOWN with a retry, never a number", async () => {
    const server = stubServer({
      [EVENT_PATH]: [{ status: 503, body: { code: "STORE_UNAVAILABLE" } }, okEvent(eventSetting({ days: 21, source: "STORED" }))],
      [COUNTER_PATH]: [okCounter(counterSetting())],
    });
    mount();
    expect(await within(eventCard()).findByTestId("event-retention-problem")).toHaveTextContent("UNKNOWN");
    expect(within(eventCard()).queryByTestId("event-retention-value")).toBeNull();
    expect(within(eventCard()).queryByRole("button", { name: "Change the event retention days" })).toBeNull();
    await screen.findByTestId("counter-retention-value");
    fireEvent.click(within(eventCard()).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByTestId("event-retention-value")).toHaveTextContent("21 days"));
    expect(server.calls.filter((c) => c.path === EVENT_PATH && c.method === "GET")).toHaveLength(2);
  });

  it("a 404 reads 'not reported' and a malformed answer reads UNKNOWN", async () => {
    stubServer({ [EVENT_PATH]: [{ status: 404, body: {} }], [COUNTER_PATH]: [{ status: 200, body: { counter_retention: { days: "30" } } }] });
    mount();
    expect(await within(eventCard()).findByTestId("event-retention-problem")).toHaveTextContent("not reported by this server");
    expect(await within(counterCard()).findByTestId("counter-retention-problem")).toHaveTextContent("UNKNOWN");
    expect(screen.queryByTestId("counter-retention-value")).toBeNull();
  });
});

describe("Retention editors (security_admin)", () => {
  it("event retention: sends days with the reason, shows the lowered-window warning verbatim and re-reads", async () => {
    const warning = "Events older than 20 days will be removed at the next clean-up; a lowered window cannot be undone.";
    const after = eventSetting({ days: 20, source: "STORED", may_write: true, updated_at: "2026-12-05T12:00:00Z" });
    const server = stubServer(
      { [EVENT_PATH]: [okEvent(eventSetting({ may_write: true })), okEvent(after)], [COUNTER_PATH]: [okCounter(counterSetting())] },
      { [EVENT_PATH]: { status: 200, body: { event_retention: after, changed: true, warning } } });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Change the event retention days" }));
    fireEvent.change(screen.getByLabelText("Days events are kept"), { target: { value: "20" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(server.puts(EVENT_PATH)).toHaveLength(1));
    expect(server.puts(EVENT_PATH)[0].body).toEqual({ days: 20, reason: REASON });
    expect(server.puts(COUNTER_PATH)).toHaveLength(0);
    expect(await screen.findByTestId("event-retention-warning")).toHaveTextContent(warning);
    await waitFor(() => expect(screen.getByTestId("event-retention-value")).toHaveTextContent("20 days"));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByTestId("counter-retention-warning")).toBeNull();
  });

  it("counter retention: sends to its own route and shows its warning", async () => {
    const warning = "Counters older than 21 days will be removed; the 14-day pilot record is still covered.";
    const after = counterSetting({ days: 21, source: "STORED", may_write: true, updated_at: "2026-12-05T12:00:00Z" });
    const server = stubServer(
      { [EVENT_PATH]: [okEvent(eventSetting())], [COUNTER_PATH]: [okCounter(counterSetting({ may_write: true })), okCounter(after)] },
      { [COUNTER_PATH]: { status: 200, body: { counter_retention: after, changed: true, warning } } });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Change the counter retention days" }));
    fireEvent.change(screen.getByLabelText("Days counters are kept"), { target: { value: "21" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(server.puts(COUNTER_PATH)).toHaveLength(1));
    expect(server.puts(COUNTER_PATH)[0].body).toEqual({ days: 21, reason: REASON });
    expect(server.puts(EVENT_PATH)).toHaveLength(0);
    expect(await screen.findByTestId("counter-retention-warning")).toHaveTextContent(warning);
    await waitFor(() => expect(screen.getByTestId("counter-retention-value")).toHaveTextContent("21 days"));
  });

  it("a PUT with changed=false says nothing was changed", async () => {
    const same = eventSetting({ may_write: true });
    stubServer({ [EVENT_PATH]: [okEvent(same)], [COUNTER_PATH]: [okCounter(counterSetting())] },
      { [EVENT_PATH]: { status: 200, body: { event_retention: same, changed: false } } });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Change the event retention days" }));
    fireEvent.change(screen.getByLabelText("Days events are kept"), { target: { value: "31" } });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByTestId("event-retention-unchanged")).toHaveTextContent("nothing was changed");
  });

  it("validates the days against the server's bounds and blocks saving without sending", async () => {
    const server = stubServer({ [EVENT_PATH]: [okEvent(eventSetting())], [COUNTER_PATH]: [okCounter(counterSetting({ may_write: true }))] });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Change the counter retention days" }));
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    const days = screen.getByLabelText("Days counters are kept");
    fireEvent.change(days, { target: { value: "91" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("At most 90 days.");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(days, { target: { value: "13" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("At least 14 days.");
    fireEvent.change(days, { target: { value: "ten" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("whole number of days from 14 to 90");
    fireEvent.change(days, { target: { value: "30" } });
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("Change the value.");
    expect(server.puts(COUNTER_PATH)).toHaveLength(0);
  });

  it("'Use the shipped value' puts the default into the field and the reason is gated to 8 to 500 characters", async () => {
    stubServer({ [EVENT_PATH]: [okEvent(eventSetting({ may_write: true, days: 60, source: "STORED", updated_at: "2026-12-04T10:00:00Z" }))],
      [COUNTER_PATH]: [okCounter(counterSetting())] });
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Change the event retention days" }));
    const days = screen.getByLabelText("Days events are kept") as HTMLInputElement;
    expect(days.value).toBe("60");
    fireEvent.click(screen.getByRole("button", { name: "Use the shipped value" }));
    expect(days.value).toBe("30");
    fireEvent.change(days, { target: { value: "10" } });
    for (const [reason, enabled] of [["short", false], ["x".repeat(501), false], [REASON, true]] as const) {
      fireEvent.change(screen.getByLabelText("Reason"), { target: { value: reason } });
      if (enabled) expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
      else expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    }
  });

  const EVENT_REFUSALS: readonly (readonly [number, string, string])[] = [
    [403, "EVENT_TRIGGER_NOT_PERMITTED", "Changing the event retention needs the Security Admin role; the aiview persona never changes it."],
    [400, "BODY_INVALID", "The request body is not in the expected shape."],
    [400, "RETENTION_NOT_A_WHOLE_NUMBER", "The number of days must be a whole number."],
    [400, "RETENTION_BELOW_MINIMUM", "The number of days must be at least 2."],
    [400, "RETENTION_ABOVE_CEILING", "The number of days must be at most 90; a longer window needs a Product Owner decision."],
    [400, "REASON_TOO_SHORT", "The reason must be at least 8 characters."],
    [400, "REASON_TOO_LONG", "The reason must be at most 500 characters."],
    [503, "STORE_UNAVAILABLE", "The setting store is unavailable; nothing was changed."],
  ];

  it.each(EVENT_REFUSALS)("event retention refusal %i %s shows its fixed sentence, with or without the server's message", async (status, code, sentence) => {
    for (const withMessage of [true, false]) {
      stubServer({ [EVENT_PATH]: [okEvent(eventSetting({ may_write: true }))], [COUNTER_PATH]: [okCounter(counterSetting())] },
        { [EVENT_PATH]: { status, body: withMessage ? { code, message: sentence } : { code } } });
      const view = mount();
      fireEvent.click(await screen.findByRole("button", { name: "Change the event retention days" }));
      fireEvent.change(screen.getByLabelText("Days events are kept"), { target: { value: "40" } });
      fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      const failure = await screen.findByTestId("write-failure");
      expect(failure).toHaveTextContent(sentence);
      expect(failure).toHaveTextContent(code);
      expect(screen.getByRole("dialog")).toBeInTheDocument();
      view.unmount();
      vi.unstubAllGlobals();
    }
  });

  it("counter retention refusals use the counter controller's own sentences", () => {
    const refusal = (code: string) => (withClosedSentence({ status: 400, body: { code } }, COUNTER_RETENTION_WORDS) as { body: { message: string } }).body.message;
    expect(refusal("RETENTION_NOT_A_WHOLE_NUMBER")).toBe("The retention must be a whole number of days.");
    expect(refusal("RETENTION_BELOW_MINIMUM")).toBe("The retention must be at least 14 days: the 14-day pilot record needs 14 days of counters.");
    expect(refusal("RETENTION_ABOVE_CEILING")).toBe("The retention must be at most 90 days; a longer history needs a Product Owner decision.");
    expect(refusal("EVENT_TRIGGER_NOT_PERMITTED")).toBe("Changing the event trigger needs the Security Admin role; the aiview persona never changes it.");
    expect(refusal("STORE_UNAVAILABLE")).toBe("The setting store is unavailable; nothing was changed.");
  });
});

describe("retention model", () => {
  const read = readRetentionSetting({ event_retention: eventSetting({ may_write: true }) }, EVENT_RETENTION_WORDS)!;

  it("validates a draft and sends only a changed value", () => {
    expect(retentionDaysProblem("2", read)).toBeNull();
    expect(retentionDaysProblem("90", read)).toBeNull();
    expect(retentionDaysProblem("91", read)).toContain("At most 90");
    expect(retentionDaysProblem("1", read)).toContain("At least 2");
    expect(retentionDaysProblem("1.5", read)).toContain("whole number");
    expect(retentionDaysProblem("", read)).toContain("whole number");
    expect(retentionFieldsProblem("30", read)).toBe("Change the value.");
    expect(retentionFieldsProblem("31", read)).toBeNull();
  });

  it("refuses a malformed answer and an answer under the other setting's key", () => {
    expect(readRetentionSetting({}, EVENT_RETENTION_WORDS)).toBeNull();
    expect(readRetentionSetting({ event_retention: { ...eventSetting(), may_write: "yes" } }, EVENT_RETENTION_WORDS)).toBeNull();
    expect(readRetentionSetting({ event_retention: { ...eventSetting(), source: "UNKNOWN" } }, EVENT_RETENTION_WORDS)).toBeNull();
    expect(readRetentionSetting({ event_retention: { ...eventSetting(), days: 0 } }, EVENT_RETENTION_WORDS)).toBeNull();
    expect(readRetentionSetting({ counter_retention: counterSetting() }, EVENT_RETENTION_WORDS)).toBeNull();
  });

  it("leaves an unknown code and a server message untouched", () => {
    const unknown = { status: 400, body: { code: "SOMETHING_NEW" } };
    expect(withClosedSentence(unknown, EVENT_RETENTION_WORDS)).toBe(unknown);
    const withMessage = { status: 400, body: { code: "BODY_INVALID", message: "Own words." } };
    expect(withClosedSentence(withMessage, EVENT_RETENTION_WORDS)).toBe(withMessage);
  });
});
