import { render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus } from "../src/auth/adminApi";
import { EventTriggerStatusBody } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-12T12:00:00Z");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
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

const BASE = { sourceRef: ["EVSRC", "TANGO", "04"].join("-"), vendor: "check_point", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
  lastEventAt: "2026-12-12T11:55:00Z", lastHeartbeatAt: null, domainLabel: null, countsSinceStart: null } as const;

function mount(sources: EventTriggerStatus["sources"]) {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerStatusBody data={status(sources)} now={NOW} /></ThemeProvider>);
}

describe("Event sources table: the Transport column", () => {
  it("prints the effective transport word and UNKNOWN as the server sends them", () => {
    mount([
      { ...BASE, transport: "TCP" },
      { ...BASE, sourceRef: "EVSRC-JULIET-06", transport: "UNKNOWN" },
    ]);
    expect(within(screen.getByTestId("event-trigger-source-0")).getByTestId("source-transport")).toHaveTextContent(/^TCP$/);
    expect(within(screen.getByTestId("event-trigger-source-1")).getByTestId("source-transport")).toHaveTextContent(/^UNKNOWN$/);
  });

  it("a row of another feed keeps its transport token, and a missing transport reads UNKNOWN", () => {
    mount([
      { ...BASE, transport: "RELAY_HTTPS" },
      { ...BASE, sourceRef: "EVSRC-JULIET-06", transport: null as unknown as string },
    ]);
    expect(within(screen.getByTestId("event-trigger-source-0")).getByTestId("source-transport")).toHaveTextContent(/^RELAY_HTTPS$/);
    expect(within(screen.getByTestId("event-trigger-source-1")).getByTestId("source-transport")).toHaveTextContent(/^UNKNOWN$/);
  });
});
