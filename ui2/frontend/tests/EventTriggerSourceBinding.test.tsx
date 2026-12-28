import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus } from "../src/auth/adminApi";
import { EventTriggerStatusBody } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-28T12:00:00Z");
const REASON = "Bind the pilot source to its manager";

afterEach(() => vi.unstubAllGlobals());

const ROW = {
  sourceRef: "EVSRC-TANGO-04", vendor: "CHECK_POINT", transport: "UDP", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
  lastEventAt: "2026-12-28T11:55:00Z", lastHeartbeatAt: null,
  scope: { state: "DEBOUNCING", triggerDueAt: "2026-12-28T11:57:00Z", maxDueAt: "2026-12-28T12:05:00Z", note: "note", reason: "NO_BINDING" },
  trigger: { binding: null, latestRead: { jobId: "job-1", state: "SUCCEEDED", submittedAt: "2026-12-28T10:00:00Z" } },
} as const;

function status(sources: EventTriggerStatus["sources"]): EventTriggerStatus {
  return {
    masked: false, generatedAt: NOW.toISOString(),
    killSwitch: { globalEnabled: false, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
    sourceStatusAvailable: true, eventSourceConfigured: true, emptyStateMessage: null, fallbackMessage: "Scheduled collection remains the fallback.",
    sources, sourcesMore: 0,
    projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
    unitsMore: 0, traffic: null,
    receiver: { configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 }, listening: true, problem: "NONE", warnings: [], mayWrite: true },
    managerOptions: [{ managerDeviceId: "mgr-1", name: "FW-TANGO-04", domains: [{ domainRef: "dom-1", name: "Domain-TANGO" }] }],
  };
}

describe("Event source binding", () => {
  it("shows why nothing started and the newest read an event started", () => {
    render(<ThemeProvider theme={m3Theme}><EventTriggerStatusBody data={status([ROW])} now={NOW} /></ThemeProvider>);
    const row = screen.getByTestId("event-trigger-source-0");
    expect(within(row).getByTestId("source-scope")).toHaveTextContent("NO_BINDING");
    expect(within(row).getByTestId("source-triggered-read")).toHaveTextContent("Last read started by an event: SUCCEEDED");
  });

  it("sets the management server and domain of a source with a reason", async () => {
    const writes: { url: string; body: unknown }[] = [];
    vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/session/status") return Promise.resolve(new Response(JSON.stringify({ csrf_token: "csrf-test" })));
      if (init?.method === "POST") {
        writes.push({ url, body: JSON.parse(String(init.body)) });
        return Promise.resolve(new Response(JSON.stringify({ bound: true })));
      }
      return Promise.resolve(new Response("{}", { status: 404 }));
    }));
    render(<ThemeProvider theme={m3Theme}><EventTriggerStatusBody data={status([ROW])} now={NOW} /></ThemeProvider>);
    await waitFor(() => expect(screen.getByRole("button", { name: "Set server EVSRC-TANGO-04" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Set server EVSRC-TANGO-04" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Management server"), { target: { value: "mgr-1" } });
    fireEvent.change(within(dialog).getByLabelText("Domain of the server"), { target: { value: "dom-1" } });
    fireEvent.change(within(dialog).getByLabelText("Reason"), { target: { value: REASON } });
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(writes).toEqual([{ url: "/api/v2/event-trigger/sources/EVSRC-TANGO-04/binding",
      body: { managerId: "mgr-1", managerDomainRef: "dom-1", reason: REASON } }]));
  });
});
