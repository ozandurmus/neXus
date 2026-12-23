import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus } from "../src/auth/adminApi";
import { EventTriggerKillSwitchControls, HALT_ROWS_CAP } from "../src/product-modules/operations/eventtrigger/EventTriggerKillSwitchControls";
import { EventTriggerStatusBody } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-01T12:00:00Z");
const REASON = "Halt this vendor while the change ticket is open";
const VENDOR_A = ["check", "point"].join("_");
const VENDOR_B = ["palo", "alto"].join("_");
const SRC_1 = ["EVSRC", "TANGO", "01"].join("-");
const SRC_2 = ["EVSRC", "TANGO", "02"].join("-");
const SRC_3 = ["EVSRC", "TANGO", "03"].join("-");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

const ON = { globalEnabled: true, haltedVendors: [] as string[], haltedVendorsMore: 0, haltedSources: [] as string[], haltedSourcesMore: 0, failClosedUnknown: false };

function source(sourceRef: string, vendor: string) {
  return { sourceRef, vendor, transport: "UDP_SYSLOG", livenessState: "CONNECTED", livenessHealthy: true, lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: null };
}

function status(over: Partial<EventTriggerStatus> = {}, mayWrite = true): EventTriggerStatus {
  return {
    masked: false, generatedAt: NOW.toISOString(), killSwitch: ON, sourceStatusAvailable: true, eventSourceConfigured: true,
    emptyStateMessage: null, fallbackMessage: "Scheduled collection remains the fallback.",
    sources: [source(SRC_1, VENDOR_A), source(SRC_2, VENDOR_A), source(SRC_3, VENDOR_B)], sourcesMore: 0,
    projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
    unitsMore: 0, traffic: null,
    receiver: { configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 }, listening: true, problem: "NONE", warnings: [], mayWrite },
    ...over,
  };
}

function stubWrites() {
  const writes: { url: string; method: string; body: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    if (url === "/session/status") return json({ csrf_token: "csrf-test" });
    if (method !== "GET") writes.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return json({});
  }));
  return writes;
}

function renderBody(data: EventTriggerStatus, onChanged?: () => void) {
  render(withTheme(<EventTriggerStatusBody data={data} now={NOW} onChanged={onChanged} />));
}

describe("Event trigger kill-switch controls: halt a switch that is on", () => {
  it("lists halt rows for running vendors and sources only, none for the already halted ones", () => {
    renderBody(status({ killSwitch: { ...ON, haltedVendors: [VENDOR_B], haltedSources: [SRC_2] } }));
    const section = screen.getByTestId("kill-switch-halt-section");
    expect(screen.getByRole("button", { name: "Halt vendor Check Point" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Halt vendor Palo Alto" })).toBeNull();
    expect(screen.getByRole("button", { name: `Halt source ${SRC_1}` })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: `Halt source ${SRC_3}` })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: `Halt source ${SRC_2}` })).toBeNull();
    expect(section).toHaveTextContent("1 vendors and 2 sources are on, counted from the 3 enrolled event sources");
  });

  it("halting a vendor opens the confirm dialog, needs a reason and sends the pinned body", async () => {
    const writes = stubWrites();
    const onChanged = vi.fn();
    renderBody(status(), onChanged);
    fireEvent.click(screen.getByRole("button", { name: "Halt vendor Check Point" }));
    const dialog = await screen.findByRole("dialog");
    expect(writes).toHaveLength(0);
    const wording = screen.getByTestId("kill-switch-confirm-wording");
    expect(wording).toHaveTextContent("Halting stops events of this vendor from starting a collection. Scheduled collection continues as the fallback.");
    expect(dialog).not.toHaveTextContent(/safe/i);
    expect(screen.getByRole("button", { name: "Turn off" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Turn off" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
    expect(writes).toEqual([{ url: "/api/v2/event-trigger/kill-switch", method: "PUT", body: { level: "VENDOR", key: VENDOR_A, enabled: false, reason: REASON } }]);
  });

  it("halting a source sends level EVENT_SOURCE with the source ref as key", async () => {
    const writes = stubWrites();
    renderBody(status());
    fireEvent.click(screen.getByRole("button", { name: `Halt source ${SRC_3}` }));
    await screen.findByRole("dialog");
    expect(screen.getByTestId("kill-switch-confirm-wording")).toHaveTextContent("events of this source");
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Turn off" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0].body).toEqual({ level: "EVENT_SOURCE", key: SRC_3, enabled: false, reason: REASON });
  });

  it("cancelling the dialog sends nothing", async () => {
    const writes = stubWrites();
    renderBody(status());
    fireEvent.click(screen.getByRole("button", { name: "Halt vendor Palo Alto" }));
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(writes).toHaveLength(0);
  });

  it("a read-only session sees no halt rows", () => {
    renderBody(status({}, false));
    expect(screen.queryByTestId("event-trigger-kill-switch-controls")).toBeNull();
    expect(screen.queryByTestId("kill-switch-halt-section")).toBeNull();
    expect(screen.queryByRole("button", { name: /^Halt / })).toBeNull();
  });

  it("an unknown or fail-closed status shows no halt rows", () => {
    renderBody(status({ killSwitch: { ...ON, globalEnabled: false, failClosedUnknown: true } }));
    expect(screen.getByTestId("event-trigger-kill-switch-controls")).toHaveTextContent("UNKNOWN");
    expect(screen.queryByTestId("kill-switch-halt-section")).toBeNull();
    expect(screen.queryByRole("button", { name: /^Halt / })).toBeNull();
  });

  it("caps the source rows at 20 and prints +N more with the CLI verb", () => {
    const many = Array.from({ length: HALT_ROWS_CAP + 5 }, (_, i) => source(`EVSRC-TANGO-${String(i + 10)}`, VENDOR_A));
    renderBody(status({ sources: many }));
    expect(screen.getAllByRole("button", { name: /^Halt source / })).toHaveLength(HALT_ROWS_CAP);
    expect(screen.getByTestId("kill-switch-halt-sources-more")).toHaveTextContent("+5 more (use the CLI verb event-trigger-kill-switch)");
  });

  it("counts the sources the server left out of the list in +N more", () => {
    render(withTheme(<EventTriggerKillSwitchControls killSwitch={ON} sources={[source(SRC_1, VENDOR_A)]} sourcesMore={3} />));
    expect(screen.getByTestId("kill-switch-halt-sources-more")).toHaveTextContent("+3 more (use the CLI verb event-trigger-kill-switch)");
  });
});

describe("Event trigger kill-switch controls: record-only vendors", () => {
  it("lists no vendor switch as on for a vendor without a trigger and says its events are recorded only", () => {
    render(withTheme(<EventTriggerKillSwitchControls killSwitch={ON}
      sources={[source(SRC_1, "CHECK_POINT"), source(SRC_2, "PALO_ALTO"), source(SRC_3, "CISCO_ASA")]} />));
    expect(screen.getByRole("button", { name: "Halt vendor CHECK_POINT" })).toBeInTheDocument();
    expect(screen.queryByTestId("kill-switch-halt-vendor-PALO_ALTO")).toBeNull();
    expect(screen.queryByTestId("kill-switch-halt-vendor-CISCO_ASA")).toBeNull();
    expect(screen.getByTestId("kill-switch-record-only-vendors")).toHaveTextContent(
      "No trigger exists for Palo Alto firewall, Cisco ASA: their events are recorded and start no collection");
    expect(screen.getByTestId("kill-switch-halt-section")).toHaveTextContent("1 vendors and 3 sources are on");
  });
});
