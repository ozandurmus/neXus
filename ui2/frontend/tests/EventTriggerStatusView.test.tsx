import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus, EventTriggerStatusUnitRow } from "../src/auth/adminApi";
import { tabFromUrl } from "../src/product-modules/operations/OperationsScreen";
import { EventTriggerStatusBody, EventTriggerStatusView, moreLine } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { describeKillSwitchBanner } from "../src/product-modules/operations/eventtrigger/eventTriggerModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-01T12:00:00Z");
const NO_SOURCE_SENTENCE = "No event source is configured; policy is collected on the 6-hourly schedule only";
const FALLBACK = "The scheduled collection at 00:00, 06:00, 12:00 and 18:00 (Europe/Istanbul) remains the fallback: an event only starts an earlier collection and never replaces a scheduled one.";

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

function unit(over: Partial<EventTriggerStatusUnitRow> = {}): EventTriggerStatusUnitRow {
  return {
    unitKind: "DOMAIN", displayName: "DOM-TANGO-04", vendor: "checkpoint", livenessState: "CONNECTED", livenessHealthy: true,
    lastDeviceEventAt: "2026-12-01T11:45:00Z", lastReceivedAt: "2026-12-01T11:46:00Z", lastPolicyCollectedAt: "2026-12-01T11:50:00Z",
    pendingDeferState: "NONE", pendingStatusText: null, triggerDueAt: null,
    noChangeEventsFlag: false, noChangeEventsCode: null, noChangeEventsMessage: null, noChangeEventsAlarm: false, ...over,
  };
}

function status(over: Partial<EventTriggerStatus> = {}): EventTriggerStatus {
  return {
    masked: true,
    generatedAt: NOW.toISOString(),
    killSwitch: { globalEnabled: true, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
    sourceStatusAvailable: true,
    eventSourceConfigured: true,
    emptyStateMessage: null,
    fallbackMessage: FALLBACK,
    sources: [
      { sourceRef: "EVSRC-0A1B2C3D4E", vendor: "checkpoint", transport: "TLS_MUTUAL", livenessState: "CONNECTED", livenessHealthy: true, lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: null },
    ],
    sourcesMore: 0,
    projection: {
      masked: true,
      projectedAt: NOW.toISOString(),
      units: [unit()],
      fleetCoverageByVendor: { checkpoint: { vendor: "checkpoint", healthyLiveUnits: 1, totalUnits: 1 } },
    },
    unitsMore: 0,
    traffic: { countedSince: "2026-12-01T06:00:00Z", unenrolledRfc1918: 12, unenrolledOtherIpv4: 3, unenrolledIpv6: 0, refusedRateLimited: 7, refusedQueueFull: 1, refusedFloodFuse: 0 },
    ...over,
  };
}

function stubStatus(body: unknown, code = 200) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(body), { status: code }))));
}

afterEach(() => { vi.unstubAllGlobals(); });

describe("Operations > Event trigger", () => {
  it("is the seventh Operations tab and opens at tab=event-trigger", () => {
    expect(tabFromUrl("event-trigger")).toEqual({ tab: 6, pill: null });
  });

  it("fresh install: reads the fail-closed, no-source state in words and shows nothing green", async () => {
    stubStatus(status({
      killSwitch: { globalEnabled: false, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: true },
      eventSourceConfigured: false,
      emptyStateMessage: NO_SOURCE_SENTENCE,
      sources: [],
      projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
      traffic: null,
    }));
    const { container } = render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByText(NO_SOURCE_SENTENCE)).toBeInTheDocument();
    const banner = screen.getByTestId("event-trigger-kill-switch-banner");
    expect(banner).toHaveAttribute("data-kill-switch-state", "UNKNOWN");
    expect(banner).toHaveTextContent("Kill-switch settings unavailable: the trigger is fail-closed");
    expect(banner).not.toHaveTextContent(/\benabled\b/i);
    expect(container.querySelector("[data-pill='ok']")).toBeNull();
    expect(screen.getByText("Refused and unenrolled traffic not measured")).toBeInTheDocument();
    expect(screen.getByTestId("event-trigger-fallback")).toHaveTextContent(FALLBACK);
  });

  it("a permitting kill switch with no event source is neutral, never the green ACTIVE", async () => {
    stubStatus(status({ eventSourceConfigured: false, emptyStateMessage: NO_SOURCE_SENTENCE, sources: [],
      projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} } }));
    const { container } = render(withTheme(<EventTriggerStatusView now={NOW} />));
    await screen.findByText(NO_SOURCE_SENTENCE);
    const banner = screen.getByTestId("event-trigger-kill-switch-banner");
    expect(banner).toHaveTextContent("No event source");
    expect(banner).toHaveTextContent("Event-triggered collection is off");
    expect(banner.querySelector("[data-pill='ok']")).toBeNull();
    expect(container.querySelector("[data-pill='ok']")).toBeNull();
  });

  it("unconfigured off state shows neutral banner, one empty state, and rate caps collapsed under the receiver card (M6, M8, M10)", async () => {
    stubStatus(status({
      killSwitch: { globalEnabled: false, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
      eventSourceConfigured: false,
      emptyStateMessage: NO_SOURCE_SENTENCE,
      sources: [],
      projection: { masked: true, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
      traffic: null,
      receiver: { configured: { transport: null, port: null }, effective: { transport: null, port: null }, listening: false, problem: "NOT_CONFIGURED", warnings: [], mayWrite: false },
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    await screen.findByText(NO_SOURCE_SENTENCE);
    const banner = screen.getByTestId("event-trigger-kill-switch-banner");
    expect(banner).toHaveTextContent("Event-triggered collection is off");
    expect(banner.querySelector("[data-pill='neutral']")).not.toBeNull();
    expect(banner.querySelector("[data-pill='bad']")).toBeNull();
    // M8: only the single "No event source" empty state is shown, not fleet coverage or units empty notices.
    expect(screen.queryByTestId("event-trigger-fleet-coverage")).toBeNull();
    expect(screen.queryByText("No vendor fleet coverage reported.")).toBeNull();
    expect(screen.queryByText("No event-trigger units tracked.")).toBeNull();
    // M10: rate caps table is collapsed inside a disclosure under the Event receiver card while not listening.
    const receiverCard = screen.getByTestId("event-trigger-receiver");
    const disclosure = within(receiverCard).getByTestId("receiver-rate-caps-disclosure") as HTMLDetailsElement;
    expect(disclosure.open).toBe(false);
    expect(screen.queryByTestId("event-trigger-limits")).toBeNull();
    disclosure.open = true;
    fireEvent(disclosure, new Event("toggle"));
    expect(await within(receiverCard).findByTestId("event-trigger-limits")).toBeInTheDocument();
  });

  it("mounts the silent-source, event retention and counter retention setting cards under the sources", async () => {
    stubStatus(status({
      receiver: { configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 }, listening: true, problem: "NONE", warnings: [], mayWrite: false },
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByTestId("event-trigger-silence")).toBeInTheDocument();
    expect(screen.getByTestId("event-trigger-event-retention")).toBeInTheDocument();
    expect(screen.getByTestId("event-trigger-counter-retention")).toBeInTheDocument();
  });

  it("renders rate caps expanded as a standalone card when the receiver is listening (M10)", () => {
    stubStatus({}, 404);
    render(withTheme(<EventTriggerStatusBody data={status({
      receiver: { configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 }, listening: true, problem: "NONE", warnings: [], mayWrite: false },
    })} now={NOW} />));
    expect(screen.queryByTestId("receiver-rate-caps-disclosure")).toBeNull();
    expect(screen.getByTestId("event-trigger-limits")).toBeInTheDocument();
  });

  it("an unreadable event source status is UNKNOWN: no 'not configured' claim and no green", async () => {
    stubStatus(status({ sourceStatusAvailable: false, eventSourceConfigured: false, sources: [],
      projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} } }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByText("Event source status unavailable")).toBeInTheDocument();
    expect(screen.queryByText(NO_SOURCE_SENTENCE)).toBeNull();
    expect(screen.getByTestId("event-trigger-kill-switch-banner")).toHaveTextContent("Source status unknown");
  });

  it("renders every liveness state of the event sources with its words and the age of the evidence", () => {
    const states: ReadonlyArray<readonly [string, string]> = [
      ["CONNECTED", "Connected"],
      ["HEARTBEAT_OK", "Heartbeat OK"],
      ["DISCONNECTED", "Disconnected"],
      ["HEARTBEAT_STALE", "Heartbeat stale"],
      ["PASSIVE_NO_HEARTBEAT", "Passive (no heartbeat)"],
      ["DEGRADED", "Degraded"],
      ["UNKNOWN", "UNKNOWN"],
    ];
    const sources = states.map(([state], i) => ({
      sourceRef: `EVSRC-00000000${i}`, vendor: "checkpoint", transport: "RELAY_HTTPS", livenessState: state,
      livenessHealthy: state === "CONNECTED" || state === "HEARTBEAT_OK",
      lastEventAt: "2026-12-01T11:00:00Z", lastHeartbeatAt: state === "HEARTBEAT_STALE" ? "2026-12-01T10:00:00Z" : null,
    }));
    render(withTheme(<EventTriggerStatusBody data={status({ sources })} now={NOW} />));
    states.forEach(([state, label], i) => {
      const row = screen.getByTestId(`event-trigger-source-${i}`);
      const cell = row.querySelector("td[data-liveness-state]");
      expect(cell).toHaveAttribute("data-liveness-state", state);
      expect(cell).toHaveTextContent(label);
    });
    const stale = screen.getByTestId("event-trigger-source-3");
    expect(stale).toHaveTextContent("Event pipeline stalled");
    expect(stale).toHaveTextContent("2 h ago");
    expect(stale.querySelector("[data-pill='ok']")).toBeNull();
    // UNKNOWN is never rendered like healthy.
    const unknown = screen.getByTestId("event-trigger-source-6");
    expect(unknown.querySelector("[data-pill='ok']")).toBeNull();
    expect(unknown).toHaveTextContent("Event pipeline liveness unknown");
    expect(screen.getByTestId("event-trigger-source-4")).toHaveTextContent("No heartbeat configured");
  });

  it("shows the per-unit state words: debouncing, dispatched, deferred reasons and cooling down", () => {
    const rows = [
      unit({ displayName: "DOM-A-01", pendingDeferState: "DEBOUNCING", pendingStatusText: "Change detected — collection debouncing" }),
      unit({ displayName: "DOM-A-02", pendingDeferState: "DISPATCHED" }),
      unit({ displayName: "DOM-A-03", pendingDeferState: "DEFERRED_BACKUP_WINDOW" }),
      unit({ displayName: "DOM-A-04", pendingDeferState: "DEFERRED_SOURCE_BUSY" }),
      unit({ displayName: "DOM-A-05", pendingDeferState: "COOLING_DOWN" }),
      unit({ displayName: "DOM-A-06" }),
      unit({ displayName: "DOM-A-07", pendingDeferState: "SOMETHING_NEW" as never }),
    ];
    render(withTheme(<EventTriggerStatusBody data={status({ projection: {
      masked: true, projectedAt: NOW.toISOString(), units: rows, fleetCoverageByVendor: { checkpoint: { vendor: "checkpoint", healthyLiveUnits: 7, totalUnits: 7 } } } })} now={NOW} />));
    const expected = ["DEBOUNCING", "DISPATCHED", "DEFERRED_BACKUP_WINDOW", "DEFERRED_SOURCE_BUSY", "COOLING_DOWN", "NONE", "UNKNOWN"];
    expected.forEach((state, i) => {
      const cell = screen.getByTestId(`event-trigger-row-${i}`).querySelector("td[data-pending-state]");
      expect(cell).toHaveAttribute("data-pending-state", state);
    });
    expect(screen.getByTestId("event-trigger-row-2")).toHaveTextContent("Held for 01:45–03:00 backup window");
    expect(screen.getByTestId("event-trigger-row-4")).toHaveTextContent("Cooling down");
    expect(screen.getByTestId("event-trigger-row-5")).toHaveTextContent("Idle");
  });

  it("says what every traffic count counts and writes an unreadable count UNKNOWN", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ traffic: { countedSince: "2026-12-01T06:00:00Z", unenrolledRfc1918: 12, unenrolledOtherIpv4: 3,
      unenrolledIpv6: -1, refusedRateLimited: 7, refusedQueueFull: 1, refusedFloodFuse: 0 } })} now={NOW} />));
    const card = screen.getByTestId("event-trigger-traffic");
    expect(card).toHaveTextContent("Counted since");
    expect(screen.getByTestId("traffic-unenrolled-rfc1918")).toHaveTextContent("12Dropped from unenrolled senders with a private (RFC 1918) address");
    expect(screen.getByTestId("traffic-refused-rate")).toHaveTextContent("7Frames refused by the rate limit");
    expect(screen.getByTestId("traffic-refused-flood")).toHaveTextContent("0Frames refused while the flood fuse was tripped");
    expect(screen.getByTestId("traffic-unenrolled-ipv6")).toHaveTextContent("UNKNOWN");
  });

  it("shows the events per decision outcome of the last 24 hours, says what it counts and never shows a missing count as 0", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ decisionOutcomes: { countedSince: "2026-12-01T06:00:00Z",
      last24h: { SUBMIT: 4, DEFERRED_BACKUP_WINDOW: 2, DEFERRED_WINDOW_GUARD: 0, DEBOUNCED: 9 } } })} now={NOW} />));
    expect(screen.getByTestId("event-trigger-decisions")).toHaveTextContent("Events decided in the last 24 hours, counted since");
    expect(screen.getByTestId("decision-SUBMIT")).toHaveTextContent("4Submitted for collection");
    expect(screen.getByTestId("decision-DEFERRED_BACKUP_WINDOW")).toHaveTextContent("2Held for the backup window");
    expect(screen.getByTestId("decision-DEFERRED_WINDOW_GUARD")).toHaveTextContent("0Held before a scheduled");
    expect(screen.getByTestId("decision-DEFERRED_SOURCE_BUSY")).toHaveTextContent("UNKNOWN");
    expect(screen.getByTestId("decision-DEBOUNCED")).toHaveTextContent("9Merged into an earlier event");
  });

  it("says the decision counts are not measured when the server sends none", () => {
    render(withTheme(<EventTriggerStatusBody data={status()} now={NOW} />));
    expect(screen.getByText("Event decisions not measured")).toBeInTheDocument();
    expect(screen.queryByTestId("event-trigger-decisions")).toBeNull();
  });

  it("prints +N more for capped lists and in the halted kill-switch lists", () => {
    expect(moreLine(0, "units")).toBeNull();
    expect(moreLine(null, "units")).toBeNull();
    expect(moreLine(13, "units")).toBe("+13 more units not shown");
    render(withTheme(<EventTriggerStatusBody data={status({
      sourcesMore: 4, unitsMore: 13,
      killSwitch: { globalEnabled: true, haltedVendors: ["paloalto"], haltedVendorsMore: 2, haltedSources: ["EVSRC-1"], haltedSourcesMore: 5, failClosedUnknown: false },
    })} now={NOW} />));
    expect(screen.getByTestId("event-trigger-sources-more")).toHaveTextContent("+4 more event sources not shown");
    expect(screen.getByTestId("event-trigger-units-more")).toHaveTextContent("+13 more units not shown");
    const banner = screen.getByTestId("event-trigger-kill-switch-banner");
    expect(banner).toHaveTextContent("+2 more");
    expect(banner).toHaveTextContent("+5 more");
    expect(banner).toHaveAttribute("data-kill-switch-state", "PARTIAL_HALTED");
  });

  it("a global halt is worded as halted", () => {
    const banner = describeKillSwitchBanner({ globalEnabled: false, haltedVendors: [], haltedSources: [], failClosedUnknown: false });
    expect(banner.status).toBe("GLOBAL_HALTED");
  });

  it("states: loading, error with Retry, restricted, malformed", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(() => new Promise(() => {})));
    const first = render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(screen.getByText("Reading event trigger status…")).toBeInTheDocument();
    first.unmount();

    stubStatus({ code: "BOOM", message: "The store is down." }, 503);
    const second = render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByText("Event trigger status is unavailable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
    second.unmount();

    stubStatus({ error: "ACTION_REFUSED" }, 403);
    const third = render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByText("Event trigger status is not available for this role")).toBeInTheDocument();
    third.unmount();

    stubStatus({ unexpected: true });
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    await waitFor(() => expect(screen.getByText("Event trigger status is unavailable")).toBeInTheDocument());
  });
});

describe("Sources table liveness window", () => {
  it("names the window that decided the state, with the age of its evidence, and prints nothing where no window applies", async () => {
    stubStatus(status({
      sources: [
        { sourceRef: "EVSRC-0A1B2C3D4E", vendor: "checkpoint", transport: "RELAY_HTTPS", livenessState: "HEARTBEAT_STALE", livenessHealthy: false,
          lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: "2026-12-01T11:40:00Z", livenessWindowNote: "No heartbeat for 20 min, window 15 min" },
        { sourceRef: "EVSRC-1A2B3C4D5E", vendor: "checkpoint", transport: "UDP", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
          lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: null, livenessWindowNote: null },
      ],
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    const notes = await screen.findAllByTestId("source-liveness-window");
    expect(notes).toHaveLength(1);
    expect(notes[0]).toHaveTextContent("No heartbeat for 20 min, window 15 min");
  });

  it("says that the shipped default is in use when the server could not read the setting", async () => {
    stubStatus(status({
      sources: [
        { sourceRef: "EVSRC-0A1B2C3D4E", vendor: "checkpoint", transport: "RELAY_HTTPS", livenessState: "HEARTBEAT_STALE", livenessHealthy: false,
          lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: "2026-12-01T11:40:00Z",
          livenessWindowNote: "No heartbeat for 20 min, window 15 min; default in use (setting unreadable)" },
      ],
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByTestId("source-liveness-window")).toHaveTextContent("default in use (setting unreadable)");
  });
});

describe("DEGRADED lookback in the status", () => {
  const degradedSource = (note: string | null) => ({
    sourceRef: "EVSRC-0A1B2C3D4E", vendor: "checkpoint", transport: "UDP", livenessState: "DEGRADED", livenessHealthy: false,
    lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: null, livenessWindowNote: note,
  });

  it("prints the live number in the DEGRADED wording and in the Sources table detail", async () => {
    stubStatus(status({
      degradedLookbackDays: 14, degradedLookbackLimitedByRetention: false, degradedLookbackSettingUnreadable: false,
      sources: [degradedSource("Dropped or unmatched frames in the last 14 days")],
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    const note = await screen.findByTestId("source-liveness-window");
    expect(note).toHaveTextContent("Dropped or unmatched frames in the last 14 days");
    const row = screen.getByTestId("event-trigger-source-0");
    expect(row.querySelector("td[data-liveness-state]")).toHaveTextContent("frames in the last 14 days); see source counters.");
    expect(screen.queryByTestId("event-trigger-lookback-limited")).toBeNull();
  });

  it("says 'lookback limited by counter retention' when the retention cut the lookback", async () => {
    stubStatus(status({
      degradedLookbackDays: 10, degradedLookbackLimitedByRetention: true, degradedLookbackSettingUnreadable: false,
      sources: [degradedSource("Dropped or unmatched frames in the last 10 days; lookback limited by counter retention")],
    }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    expect(await screen.findByTestId("event-trigger-lookback-limited")).toHaveTextContent("Lookback limited by counter retention. Degraded is read over the last 10 days only.");
    expect(screen.getByTestId("source-liveness-window")).toHaveTextContent("lookback limited by counter retention");
  });

  it("an older server without the number claims none", async () => {
    stubStatus(status({ sources: [degradedSource(null)] }));
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    const row = await screen.findByTestId("event-trigger-source-0");
    expect(row.querySelector("td[data-liveness-state]")).toHaveTextContent("in the lookback window");
    expect(row.querySelector("td[data-liveness-state]")?.textContent ?? "").not.toMatch(/\d+ days?\)/);
  });
});
