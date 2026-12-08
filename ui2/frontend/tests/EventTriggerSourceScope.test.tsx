import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus } from "../src/auth/adminApi";
import { EventTriggerStatusBody } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import {
  describeEventsStored,
  describePilotDay,
  describePilotError,
  describeScope,
  describeTimeBasis,
  orderedOutcomes,
  readPilotMeasurement,
} from "../src/product-modules/operations/eventtrigger/eventTriggerPilotModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-05T12:00:00Z");
const SOURCE_REF = ["EVSRC", "TANGO", "04"].join("-");
const NOTE = "This build starts no collection: the scope is shown for the pilot only.";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
  // The pilot and limits cards read their own routes; a server without them answers 404 here.
  vi.stubGlobal("fetch", vi.fn().mockImplementation(() => Promise.resolve(new Response("{}", { status: 404 }))));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function status(sources: EventTriggerStatus["sources"]): EventTriggerStatus {
  return {
    masked: false, generatedAt: NOW.toISOString(),
    killSwitch: { globalEnabled: false, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
    sourceStatusAvailable: true, eventSourceConfigured: true, emptyStateMessage: null,
    fallbackMessage: "Scheduled collection remains the fallback.",
    sources, sourcesMore: 0,
    projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
    unitsMore: 0, traffic: null, receiver: null,
  };
}

const BASE = { sourceRef: SOURCE_REF, vendor: "check_point", transport: "UDP_SYSLOG", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
  lastEventAt: "2026-12-05T11:55:00Z", lastHeartbeatAt: null, domainLabel: null, countsSinceStart: null } as const;

function mount(sources: EventTriggerStatus["sources"]) {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerStatusBody data={status(sources)} now={NOW} /></ThemeProvider>);
}

describe("Event sources table: stored events and debounce scope", () => {
  it("prints the stored count, the scope word, the due times and the server note", () => {
    mount([{ ...BASE, eventsStoredTotal24h: 1234,
      scope: { state: "DEBOUNCING", triggerDueAt: "2026-12-05T12:05:00Z", maxDueAt: "2026-12-05T12:30:00Z", note: NOTE, reason: null } }]);
    const row = screen.getByTestId("event-trigger-source-0");
    expect(screen.getByText("Events stored (24 h)")).toBeInTheDocument();
    expect(screen.getByText("Debounce scope")).toBeInTheDocument();
    expect(within(row).getByTestId("source-events-stored")).toHaveTextContent("1,234");
    const scope = within(row).getByTestId("source-scope");
    expect(scope).toHaveAttribute("data-scope-state", "DEBOUNCING");
    expect(scope).toHaveTextContent("DEBOUNCING");
    expect(scope).toHaveTextContent("Due");
    expect(scope).toHaveTextContent("Latest due");
    expect(within(row).getByTestId("source-scope-note")).toHaveTextContent("This build starts no collection");
  });

  it("an IDLE scope has no due time; an UNKNOWN scope carries its reason and is not IDLE", () => {
    mount([
      { ...BASE, eventsStoredTotal24h: 0, scope: { state: "IDLE", triggerDueAt: null, maxDueAt: null, note: NOTE, reason: null } },
      { ...BASE, sourceRef: "EVSRC-JULIET-06", eventsStoredTotal24h: null, scope: { state: "UNKNOWN", triggerDueAt: null, maxDueAt: null, note: NOTE, reason: "STORE_UNREADABLE" } },
    ]);
    const idle = screen.getByTestId("event-trigger-source-0");
    expect(within(idle).getByTestId("source-scope")).toHaveAttribute("data-scope-state", "IDLE");
    expect(within(idle).getByTestId("source-scope")).not.toHaveTextContent("Due");
    expect(within(idle).getByTestId("source-events-stored")).toHaveTextContent("0");
    const unknown = screen.getByTestId("event-trigger-source-1");
    expect(within(unknown).getByTestId("source-scope")).toHaveAttribute("data-scope-state", "UNKNOWN");
    expect(within(unknown).getByTestId("source-scope")).toHaveTextContent("Reason: STORE_UNREADABLE");
    expect(within(unknown).getByTestId("source-events-stored")).toHaveTextContent("not reported");
  });

  it("an older server (fields absent) reads 'not reported', never 0 or IDLE", () => {
    mount([BASE]);
    const row = screen.getByTestId("event-trigger-source-0");
    expect(within(row).getByTestId("source-events-stored")).toHaveTextContent("not reported");
    expect(within(row).getByTestId("source-scope-not-reported")).toHaveTextContent("not reported");
    expect(row).not.toHaveTextContent("IDLE");
  });
});

describe("pilot model", () => {
  it("describes the three day states", () => {
    const day = { date: "2026-12-04", partial: false, hours_recorded: 24, hours_expected: 24, hours_missing: 0, state: "COMPLETE" as const,
      frames_by_outcome: { B: 1, ACCEPTED: 2 }, accepted_share_percent: 66.67 };
    expect(describePilotDay(day)).toMatchObject({ stateWord: "COMPLETE", share: "66.67%", detail: null, recorded: true });
    expect(describePilotDay(day).outcomes).toEqual([["ACCEPTED", 2], ["B", 1]]);
    expect(describePilotDay({ ...day, state: "INCOMPLETE", hours_recorded: 5, hours_missing: 19, accepted_share_percent: null }))
      .toMatchObject({ stateWord: "INCOMPLETE", share: null, detail: "5 of 24 hours recorded; counts are a lower bound" });
    expect(describePilotDay({ ...day, state: "NOT_RECORDED", frames_by_outcome: null, hours_recorded: 0 }))
      .toMatchObject({ stateWord: "NOT_RECORDED", recorded: false, outcomes: null, share: null, detail: "not recorded - unknown, not zero" });
  });

  it("orders outcomes and keeps null as null", () => {
    expect(orderedOutcomes(null)).toBeNull();
    expect(orderedOutcomes({ Z: 1, A: 2, ACCEPTED: 0 })?.map(([w]) => w)).toEqual(["ACCEPTED", "A", "Z"]);
  });

  it("rejects a malformed day and unwraps the { masked, body } form", () => {
    const body = { generated_at: "2026-12-05T11:00:00Z", window_days: 1, window_first_date: "2026-12-05", window_last_date: "2026-12-05",
      time_basis: "X", retention_days: 14, frames_by_outcome_note: "n", days: [] };
    expect(readPilotMeasurement(body)).not.toBeNull();
    expect(readPilotMeasurement({ masked: false, body })).not.toBeNull();
    expect(readPilotMeasurement({ ...body, days: [{ date: "2026-12-05", state: "COMPLETE" }] })).toBeNull();
    expect(readPilotMeasurement({ ...body, days: [{ date: "2026-12-05", partial: false, hours_recorded: 1, hours_expected: 1, hours_missing: 0, state: "FINE", frames_by_outcome: null }] })).toBeNull();
    expect(readPilotMeasurement(null)).toBeNull();
  });

  it("words the errors, the basis, the stored events and the scope", () => {
    expect(describePilotError({ status: 404, body: {} })).toBe("Not reported by this server.");
    expect(describePilotError({ status: 503, body: { code: "COUNTERS_UNREADABLE" } })).toBe("The stored counters cannot be read now: unknown, not empty.");
    expect(describePilotError({ status: 400, body: { message: "days must be a whole number from 1 to 14." } })).toBe("days must be a whole number from 1 to 14.");
    expect(describeTimeBasis("UTC_DAY_OF_THE_HOUR_THE_COUNTS_WERE_STORED")).toBe("UTC day of the hour the counts were stored");
    expect(describeTimeBasis("OTHER")).toBe("OTHER");
    expect(describeEventsStored(0)).toBe("0");
    expect(describeEventsStored(null)).toBeNull();
    expect(describeEventsStored(undefined)).toBeNull();
    expect(describeEventsStored(-1)).toBeNull();
    expect(describeScope(undefined)).toBeNull();
    expect(describeScope(null)).toBeNull();
  });
});
