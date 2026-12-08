import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyLocalGatewayList } from "../src/product-modules/policy/PolicyLocalGatewayList";
import { PolicyHygieneFleet, missingGatewaysSentence } from "../src/product-modules/policy/PolicyHygieneFleet";
import { evidenceAge, localGatewayView, reasonSentence } from "../src/product-modules/policy/policyLocalGatewayModel";
import type { PolicyLocalGatewayCoverageResponse } from "../src/auth/adminApi";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

// Time-safe: only Date is faked, so waitFor / findBy keep their real timers.
const NOW = new Date("2026-11-23T10:00:00Z");
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(NOW); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const READY: PolicyLocalGatewayCoverageResponse = {
  state: "READY",
  vendors: {
    cisco_asa: {
      state: "READY", enrolled: 6, listed: 3, noStoredConfiguration: 2, notReadable: 1, more: 0,
      gateways: [
        { name: "FW-TANGO-04", reason: "STORED_CONFIGURATION_NOT_READABLE", lastRunAt: "2026-11-23T06:50:00Z" },
        { name: "FW-JULIET-06", reason: "NO_STORED_CONFIGURATION", lastRunAt: null },
        { name: "FW-BRAVO-02", reason: "NO_STORED_CONFIGURATION", lastRunAt: null },
      ],
    },
    fortinet: { state: "NOT_READ_YET" },
  },
};

function stubFetch(status: number, body: unknown) {
  const fetchMock = vi.fn(async (_url?: RequestInfo | URL) => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const mount = () => render(<ThemeProvider theme={m3Theme}><PolicyLocalGatewayList now={new Date()} /></ThemeProvider>);

it("fetches nothing until opened, then lists each gateway with its reason and the age of the evidence", async () => {
  const fetchMock = stubFetch(200, READY);
  const { container } = mount();
  expect(fetchMock).not.toHaveBeenCalled();
  expect(screen.queryByLabelText("Gateways missing from the policy counts")).not.toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  await screen.findByRole("table", { name: "Gateways missing from the policy counts" });
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(String(fetchMock.mock.calls[0][0])).toContain("/api/v2/policy/local-gateways/coverage");
  expect(container).toHaveTextContent("Cisco ASA: 6 enrolled, 3 in the policy list, 2 with no stored configuration, 1 with a stored configuration that could not be read");
  expect(container).toHaveTextContent("FortiGate: not read yet (UNKNOWN)");
  expect(container).toHaveTextContent("FW-TANGO-04");
  expect(container).toHaveTextContent("FW-JULIET-06");
  expect(container).toHaveTextContent("No stored configuration yet");
  expect(container).toHaveTextContent("A stored configuration exists but could not be read; last stored 2026-11-23 09:50 GMT+3");
  // 10:00Z now, stored 06:50Z: 3 h 10 min.
  expect(container).toHaveTextContent("stored 3 h 10 min ago");
  expect(container).toHaveTextContent("no stored evidence");
  expect(container).not.toHaveTextContent("more not listed");
  expect(container.textContent ?? "").not.toMatch(/healthy|\bOK\b|no findings/i);
  // Closing and reopening does not fetch again.
  fireEvent.click(screen.getByRole("button", { name: "Hide which gateways" }));
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it("prints +N more when the list is capped", async () => {
  const gateways = Array.from({ length: 50 }, (_, i) => ({ name: `FW-ROMEO-${String(i).padStart(2, "0")}`, reason: "NO_STORED_CONFIGURATION", lastRunAt: null }));
  stubFetch(200, { state: "READY", vendors: { fortinet: { state: "READY", enrolled: 80, listed: 5, noStoredConfiguration: 75, notReadable: 0, more: 25, gateways }, cisco_asa: { state: "NOT_READ_YET" } } });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  await screen.findByRole("table", { name: "Gateways missing from the policy counts" });
  expect(container).toHaveTextContent("FortiGate: +25 more not listed here");
  expect(screen.getAllByRole("row")).toHaveLength(51);
});

it("shows masked names exactly as sent", async () => {
  stubFetch(200, READY);
  mount();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  const table = await screen.findByRole("table", { name: "Gateways missing from the policy counts" });
  expect(table).toHaveTextContent("FW-BRAVO-02");
  expect(table).not.toHaveTextContent("planted");
});

it("says not read yet, never zero, when no vendor was read", async () => {
  stubFetch(200, { state: "NOT_READ_YET", vendors: { cisco_asa: { state: "NOT_READ_YET" }, fortinet: { state: "NOT_READ_YET" } } });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  await waitFor(() => expect(container).toHaveTextContent("Gateway list: not read yet (UNKNOWN)"));
  expect(screen.queryByRole("table")).toBeNull();
  expect(container).not.toHaveTextContent("No enrolled gateway");
});

it("says UNKNOWN with a retry on a 503, then lists the gateways when the retry answers", async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(new Response(JSON.stringify({ error: "SERVICE_UNAVAILABLE" }), { status: 503 }))
    .mockResolvedValueOnce(new Response(JSON.stringify(READY), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  await waitFor(() => expect(container).toHaveTextContent("Gateway list: UNKNOWN (cannot be read)"));
  expect(screen.queryByRole("table")).toBeNull();
  expect(container).not.toHaveTextContent("No enrolled gateway");
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await screen.findByRole("table", { name: "Gateways missing from the policy counts" });
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

it("says UNKNOWN on an answer it cannot parse, not an empty list", async () => {
  stubFetch(200, { unexpected: true });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show which gateways" }));
  await waitFor(() => expect(container).toHaveTextContent("Gateway list: UNKNOWN (cannot be read)"));
});

it("prints a reason this build does not know as the word, and a missing time as UNKNOWN, never 0", () => {
  expect(reasonSentence("NEW_WORD", null)).toBe("NEW_WORD");
  expect(reasonSentence("STORED_CONFIGURATION_NOT_READABLE", null)).toContain("last stored UNKNOWN");
  expect(evidenceAge("STORED_CONFIGURATION_NOT_READABLE", null, NOW)).toBe("age UNKNOWN");
  expect(evidenceAge("STORED_CONFIGURATION_NOT_READABLE", "not a time", NOW)).toBe("age UNKNOWN");
  expect(evidenceAge("STORED_CONFIGURATION_NOT_READABLE", "2026-11-23T10:00:00Z", NOW)).toBe("stored under 1 min ago");
  expect(localGatewayView({ state: "READY", vendors: { cisco_asa: { state: "READY", enrolled: 1 } } }, NOW)).toBeNull();
  expect(localGatewayView(null, NOW)).toBeNull();
});

it("mounts under the missing-gateways sentence of the fleet view and fetches only after opening", async () => {
  const counts = { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 0, broad: 0, unknown: 0 };
  const summary = { containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 9, counts }],
    totals: counts, rules: 9, pending: 0, days: 90, haPairsCountedOnce: 0, haPairsDivergent: 0, haPairsUnknown: 0,
    localGateways: { cisco_asa: { enrolled: 6, listed: 3, noStoredConfiguration: 2, notReadable: 1 } } };
  expect(missingGatewaysSentence(summary.localGateways)).not.toBeNull();
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => new Response(JSON.stringify(String(url).includes("local-gateways") ? READY : summary), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const rows = [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: "2026-11-23T08:00:00Z", policyIds: ["p1"], gateways: ["FW-TANGO-04"] }] as unknown as ContainerSummary[];
  render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={NOW} /></ThemeProvider>);
  const open = await screen.findByRole("button", { name: "Show which gateways" });
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes("local-gateways"))).toBe(false);
  fireEvent.click(open);
  await screen.findByRole("table", { name: "Gateways missing from the policy counts" });
  expect(fetchMock.mock.calls.filter(([url]) => String(url).includes("local-gateways"))).toHaveLength(1);
});
