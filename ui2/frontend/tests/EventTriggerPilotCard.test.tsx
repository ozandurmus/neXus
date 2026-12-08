import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { EventTriggerPilotCard } from "../src/product-modules/operations/eventtrigger/EventTriggerPilotCard";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-05T12:00:00Z");
const SOURCE_REF = ["EVSRC", "TANGO", "04"].join("-");
const OTHER_REF = ["EVSRC", "JULIET", "06"].join("-");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** The UTC date `offset` days before the pinned today. */
function dayOf(offset: number): string {
  return new Date(NOW.getTime() - offset * 86_400_000).toISOString().slice(0, 10);
}

const FRAMES = { UNKNOWN_SOURCE: 2, NOT_ALLOWLISTED: 1, DUPLICATE: 0, ACCEPTED: 9 };

/** One answer shaped like the server's: today is the last row and partial; the day before today is complete; older days vary. */
function pilotBody(days: number, over: Record<string, unknown> = {}) {
  const rows = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const base = { date: dayOf(i), partial: i === 0, hours_expected: i === 0 ? 12 : 24 };
    if (i === 0) {
      rows.push({ ...base, hours_recorded: 12, hours_missing: 0, state: "COMPLETE", frames_by_outcome: { ACCEPTED: 4, DUPLICATE: 0 }, accepted_share_percent: null,
        source_frames_by_outcome: [], sources_omitted: 0, unenrolled_frames_by_outcome: { UNKNOWN_SOURCE: 0 } });
    } else if (i === 1) {
      rows.push({ ...base, hours_recorded: 24, hours_missing: 0, state: "COMPLETE", frames_by_outcome: FRAMES, accepted_share_percent: 75.5,
        source_frames_by_outcome: [{ source_ref: SOURCE_REF, frames_by_outcome: { ACCEPTED: 9, DUPLICATE: 0 } }, { source_ref: OTHER_REF, frames_by_outcome: { ACCEPTED: 0, DUPLICATE: 0 } }],
        sources_omitted: 4, unenrolled_frames_by_outcome: { UNKNOWN_SOURCE: 2, ACCEPTED: 0 } });
    } else if (i === 2) {
      rows.push({ ...base, hours_recorded: 20, hours_missing: 4, state: "INCOMPLETE", frames_by_outcome: { ACCEPTED: 3, DUPLICATE: 0 }, accepted_share_percent: null,
        source_frames_by_outcome: [], sources_omitted: 0, unenrolled_frames_by_outcome: { UNKNOWN_SOURCE: 0 } });
    } else {
      rows.push({ ...base, hours_recorded: 0, hours_missing: 24, state: "NOT_RECORDED", frames_by_outcome: null, accepted_share_percent: null,
        source_frames_by_outcome: null, sources_omitted: null, unenrolled_frames_by_outcome: null });
    }
  }
  return {
    generated_at: new Date(NOW.getTime() - 5 * 60_000).toISOString(), window_days: days, window_first_date: dayOf(days - 1), window_last_date: dayOf(0),
    time_basis: "UTC_DAY_OF_THE_HOUR_THE_COUNTS_WERE_STORED", retention_days: 14,
    frames_by_outcome_note: "Frames the direct syslog receiver counted, by closed outcome word, for all senders.",
    days: rows, ...over,
  };
}

interface Reply { readonly status: number; readonly body: unknown }

function stubPilot(reply: (days: number) => Reply) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
    const url = String(input);
    urls.push(url);
    const days = Number(new URL(url, "http://x.invalid").searchParams.get("days"));
    const r = reply(days);
    return Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status }));
  }));
  return urls;
}

function mount() {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerPilotCard now={NOW} /></ThemeProvider>);
}

describe("Event trigger pilot table", () => {
  it("prints recorded days with plain labels, collapses consecutive not-recorded days, and marks today 'so far' (M7, M9)", async () => {
    const urls = stubPilot((days) => ({ status: 200, body: pilotBody(days) }));
    mount();
    await screen.findByTestId(`pilot-day-${dayOf(1)}`);
    expect(urls[0]).toBe("/api/v2/event-trigger/pilot-measurement?days=14");
    // 11 consecutive NOT_RECORDED days collapse into one summary row + 3 recorded days = 4 rows.
    expect(screen.getAllByTestId(/^pilot-day-\d{4}-\d{2}-\d{2}$/)).toHaveLength(3);
    const run = screen.getByTestId(`pilot-not-recorded-run-${dayOf(13)}-${dayOf(3)}`);
    expect(run).toHaveAttribute("data-day-state", "NOT_RECORDED");
    expect(run).toHaveAttribute("data-day-count", "11");
    expect(run).toHaveTextContent(`Not recorded: ${dayOf(13)} → ${dayOf(3)}, unknown, not zero`);
    expect(run.textContent ?? "").not.toContain("NOT_RECORDED");

    const complete = screen.getByTestId(`pilot-day-${dayOf(1)}`);
    expect(complete).toHaveAttribute("data-day-state", "COMPLETE");
    expect(complete).toHaveTextContent("Complete");
    expect(within(complete).getByTestId("pilot-day-share")).toHaveTextContent("75.5%");
    expect(complete).not.toHaveTextContent("so far");

    const incomplete = screen.getByTestId(`pilot-day-${dayOf(2)}`);
    expect(incomplete).toHaveAttribute("data-day-state", "INCOMPLETE");
    expect(incomplete).toHaveTextContent("Incomplete");
    expect(incomplete).toHaveTextContent("20 of 24 hours recorded; counts are a lower bound");
    expect(within(incomplete).getByTestId("pilot-day-share")).toHaveTextContent("—");
    expect(within(incomplete).getByTestId("pilot-day-frames")).toHaveTextContent("DUPLICATE: 0");

    const today = screen.getByTestId(`pilot-day-${dayOf(0)}`);
    expect(within(today).getByTestId("pilot-so-far")).toHaveTextContent("so far");
    expect(within(today).getByTestId("pilot-day-share")).toHaveTextContent("—");
  });

  it("collapses 14 identical NOT_RECORDED days into one row, never prints a zero, has no expander, and strips FLUSH_TICK from the note (M7, M9)", async () => {
    const allUnrecorded = Array.from({ length: 14 }, (_, idx) => {
      const i = 13 - idx;
      return {
        date: dayOf(i), partial: i === 0, hours_expected: i === 0 ? 12 : 24,
        hours_recorded: 0, hours_missing: i === 0 ? 12 : 24, state: "NOT_RECORDED",
        frames_by_outcome: null, accepted_share_percent: null,
        source_frames_by_outcome: null, sources_omitted: null, unenrolled_frames_by_outcome: null,
      };
    });
    stubPilot((days) => ({
      status: 200,
      body: pilotBody(days, {
        days: allUnrecorded,
        frames_by_outcome_note: "An hour counts as recorded only when its heartbeat (FLUSH_TICK) was stored; a day without one has null counts, which is unknown, never zero.",
      }),
    }));
    mount();
    const run = await screen.findByTestId(`pilot-not-recorded-run-${dayOf(13)}-${dayOf(0)}`);
    expect(screen.getAllByRole("row")).toHaveLength(2); // header + 1 collapsed row
    expect(run).toHaveAttribute("data-day-state", "NOT_RECORDED");
    expect(run).toHaveAttribute("data-day-count", "14");
    expect(run).toHaveTextContent(`Not recorded: ${dayOf(13)} → ${dayOf(0)}, unknown, not zero`);
    expect(run).not.toHaveTextContent(/: 0\b/);
    expect(run).not.toHaveTextContent(/\b0\b/);
    expect(within(run).queryByRole("button")).toBeNull();
    expect(screen.getByTestId("pilot-note").textContent ?? "").not.toContain("FLUSH_TICK");
    expect(screen.getByTestId("pilot-note")).toHaveTextContent("An hour counts as recorded only when its heartbeat was stored; a day without one is unknown, never zero.");
  });

  it("orders the outcome words ACCEPTED first, then alphabetically, and prints a recorded zero as 0", async () => {
    stubPilot((days) => ({ status: 200, body: pilotBody(days) }));
    mount();
    const frames = within(await screen.findByTestId(`pilot-day-${dayOf(1)}`)).getByTestId("pilot-day-frames");
    expect(frames.textContent).toBe("ACCEPTED: 9DUPLICATE: 0NOT_ALLOWLISTED: 1UNKNOWN_SOURCE: 2");
  });

  it("says what is counted, the time basis, the retention and the age of the read", async () => {
    stubPilot((days) => ({ status: 200, body: pilotBody(days) }));
    mount();
    await screen.findByTestId("pilot-header");
    expect(screen.getByTestId("pilot-note")).toHaveTextContent("Frames the direct syslog receiver counted, by closed outcome word, for all senders.");
    expect(screen.getByTestId("pilot-basis")).toHaveTextContent("UTC day of the hour the counts were stored");
    expect(screen.getByTestId("pilot-basis")).toHaveTextContent("kept for 14 days");
    expect(screen.getByTestId("pilot-generated")).toHaveTextContent("5 min ago");
  });

  it("the window selector re-fetches with the chosen number of days", async () => {
    const urls = stubPilot((days) => ({ status: 200, body: pilotBody(days) }));
    mount();
    await screen.findByTestId(`pilot-day-${dayOf(1)}`);
    fireEvent.change(screen.getByLabelText("Window (days)"), { target: { value: "3" } });
    await waitFor(() => expect(screen.getAllByTestId(/^pilot-day-\d{4}-\d{2}-\d{2}$/)).toHaveLength(3));
    expect(urls.at(-1)).toBe("/api/v2/event-trigger/pilot-measurement?days=3");
    const options = Array.from((screen.getByLabelText("Window (days)") as HTMLSelectElement).options).map((o) => o.value);
    expect(options).toEqual(Array.from({ length: 14 }, (_, i) => String(i + 1)));
  });

  it("the expander lists the opaque source references, '+N more' and the senders that are not enrolled", async () => {
    stubPilot((days) => ({ status: 200, body: pilotBody(days) }));
    mount();
    await screen.findByTestId(`pilot-day-${dayOf(1)}`);
    expect(screen.queryByTestId(`pilot-sources-${dayOf(1)}`)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: `Show sources ${dayOf(1)}` }));
    const panel = screen.getByTestId(`pilot-sources-${dayOf(1)}`);
    const refs = within(panel).getAllByTestId("pilot-source-row").map((r) => r.textContent);
    expect(refs[0]).toContain(SOURCE_REF);
    expect(refs[1]).toContain(OTHER_REF);
    expect(within(panel).getByTestId("pilot-sources-more")).toHaveTextContent("+4 more sources not shown");
    expect(within(panel).getByTestId("pilot-unenrolled-frames")).toHaveTextContent("UNKNOWN_SOURCE: 2");
    fireEvent.click(screen.getByRole("button", { name: `Hide sources ${dayOf(1)}` }));
    expect(screen.queryByTestId(`pilot-sources-${dayOf(1)}`)).toBeNull();
  });

  it("accepts the wrapped { masked, body } answer too", async () => {
    stubPilot((days) => ({ status: 200, body: { masked: true, body: pilotBody(days) } }));
    mount();
    expect(await screen.findByTestId(`pilot-day-${dayOf(1)}`)).toBeInTheDocument();
  });

  it("a 503 counter failure is unknown, not an empty table", async () => {
    stubPilot(() => ({ status: 503, body: { code: "COUNTERS_UNREADABLE", message: "The stored receiver counters cannot be read now." } }));
    mount();
    const problem = await screen.findByTestId("pilot-problem");
    expect(problem).toHaveTextContent("The stored counters cannot be read now: unknown, not empty.");
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("a server without the route (404) reads 'not reported', never an empty or zero table", async () => {
    stubPilot(() => ({ status: 404, body: {} }));
    mount();
    expect(await screen.findByTestId("pilot-problem")).toHaveTextContent("Not reported by this server.");
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("a body in another shape reads 'not reported' (no crash, no table)", async () => {
    stubPilot(() => ({ status: 200, body: {} }));
    mount();
    expect(await screen.findByTestId("pilot-problem")).toHaveTextContent("not reported");
    expect(screen.queryByRole("table")).toBeNull();
  });
});
