import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyHaPairsList } from "../src/product-modules/policy/PolicyHaPairsList";
import { PolicyHygieneFleet } from "../src/product-modules/policy/PolicyHygieneFleet";
import { ageWords, haPairsView, memberLabels, orderRows } from "../src/product-modules/policy/policyHaPairsModel";
import type { PolicyHaPairRow } from "../src/auth/adminApi";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

// Opaque values are built at runtime so the test can prove they are never rendered.
const ref = (n: number) => `pair-${n}-${"x".repeat(8)}`;
const dev = (n: number) => `dev-${n}-${"y".repeat(8)}`;
const row = (n: number, over: Partial<PolicyHaPairRow> = {}): PolicyHaPairRow => ({
  pairRef: ref(n), vendor: "FGT", haContext: "DOM-ROMEO-01", haOutcome: "SAME", haReason: null,
  memberDevices: [{ deviceId: dev(2 * n), name: "FW-ROMEO-01" }, { deviceId: dev(2 * n + 1), name: "FW-ROMEO-02" }],
  newerSnapshotAgeSeconds: 600, olderSnapshotAgeSeconds: 11400, ...over });

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("orders DIVERGENT, UNKNOWN, then SAME, then pair reference", () => {
  const ordered = orderRows([row(3), row(2, { haOutcome: "UNKNOWN" }), row(5, { haOutcome: "HA_POLICY_DIVERGENT" }), row(1), row(4, { haOutcome: "HA_POLICY_DIVERGENT" })]);
  expect(ordered.map(r => r.pairRef)).toEqual([ref(4), ref(5), ref(2), ref(1), ref(3)]);
});
it("prints a null age as age UNKNOWN, never 0, and a known age in hours and minutes", () => {
  expect(ageWords(null)).toBe("age UNKNOWN");
  expect(ageWords(undefined)).toBe("age UNKNOWN");
  expect(ageWords(0)).toBe("under 1 min");
  expect(ageWords(11400)).toBe("3 h 10 min");
  const view = haPairsView({ pairCount: 1, contextRowCount: 1, contextRowsByOutcome: {}, contextRows: [row(1, { olderSnapshotAgeSeconds: null })] });
  expect(view?.rows[0].ages).toBe("older member snapshot age UNKNOWN; newer member snapshot 10 min old");
  expect(haPairsView({ pairCount: 1, contextRowCount: 1, contextRowsByOutcome: {}, contextRows: [row(1)] })?.rows[0].ages).toContain("older member snapshot 3 h 10 min old");
});
it("prints an unknown outcome or reason word as the word and never as identical", () => {
  const view = haPairsView({ pairCount: 1, contextRowCount: 1, contextRowsByOutcome: {}, contextRows: [row(1, { haOutcome: "NEW_WORD", haReason: "OTHER_WORD" })] });
  expect(view?.rows[0].outcome).toBe("NEW_WORD");
  expect(view?.rows[0].tone).toBe("unknown");
  expect(view?.rows[0].reasonSentence).toBe("OTHER_WORD");
  expect(view?.rows[0].outcomeSentence).not.toContain("Identical");
  expect(view?.counts).toContain("1 NEW_WORD");
});
it("shows an empty context as default and a missing name as member N", () => {
  const view = haPairsView({ pairCount: 1, contextRowCount: 1, contextRowsByOutcome: {}, contextRows: [row(1, { haContext: "", memberDevices: [{ deviceId: dev(1) }, { deviceId: dev(2), name: "FW-ROMEO-02" }] })] });
  expect(view?.rows[0].context).toBe("default");
  expect(view?.rows[0].members).toEqual(["member 1", "FW-ROMEO-02"]);
  expect(memberLabels({ memberDevices: [] })).toEqual(["member 1", "member 2"]);
});
it("is null (UNKNOWN) for an answer that is not a list of rows", () => {
  expect(haPairsView(null)).toBeNull();
  expect(haPairsView({ pairCount: 0 })).toBeNull();
  expect(haPairsView({ pairCount: 1, contextRows: ["x"] })).toBeNull();
});

function stubFetch(status: number, body: unknown) {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const mount = () => render(<ThemeProvider theme={m3Theme}><PolicyHaPairsList /></ThemeProvider>);

it("fetches nothing until opened, then lists the rows with outcome words and the never-merged sentence", async () => {
  const fetchMock = stubFetch(200, { pairCount: 3, contextRowCount: 3, contextRowsByOutcome: { SAME: 1, HA_POLICY_DIVERGENT: 1, UNKNOWN: 1 }, contextRows: [
    row(1), row(2, { haOutcome: "HA_POLICY_DIVERGENT", vendor: "ASA", haContext: "single" }), row(3, { haOutcome: "UNKNOWN", haReason: "CONTEXT_SET_DIFFERS" })] });
  const { container } = mount();
  expect(fetchMock).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Show HA pair details" }));
  await screen.findByLabelText("HA pair contexts");
  expect(fetchMock).toHaveBeenCalledTimes(1);
  expect(container).toHaveTextContent("3 contexts: 1 identical, 1 divergent, 1 not compared");
  expect(container).toHaveTextContent("One row per ASA context or FortiGate VDOM of an enrolled HA pair.");
  expect(container).toHaveTextContent("Policies differ: both members are counted separately and never merged");
  expect(container).toHaveTextContent("This context exists on one member only");
  expect(container).toHaveTextContent("Cisco ASA");
  expect(container).toHaveTextContent("FW-ROMEO-02");
  const body = container.textContent ?? "";
  for (const n of [1, 2, 3]) { expect(body).not.toContain(ref(n)); expect(body).not.toContain(dev(2 * n)); expect(body).not.toContain(dev(2 * n + 1)); }
  // Closing and reopening does not fetch again.
  fireEvent.click(screen.getByRole("button", { name: "Hide HA pair details" }));
  fireEvent.click(screen.getByRole("button", { name: "Show HA pair details" }));
  expect(fetchMock).toHaveBeenCalledTimes(1);
});
it("says UNKNOWN (cannot be read) on a 503 and shows no table", async () => {
  stubFetch(503, { error: "STORE_UNREADABLE" });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show HA pair details" }));
  await waitFor(() => expect(container).toHaveTextContent("HA pair details: UNKNOWN (cannot be read)"));
  expect(screen.queryByLabelText("HA pair contexts")).toBeNull();
  expect(container).not.toHaveTextContent("No enrolled");
});
it("says UNKNOWN on an answer it cannot parse, not an empty list", async () => {
  stubFetch(200, { unexpected: true });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show HA pair details" }));
  await waitFor(() => expect(container).toHaveTextContent("HA pair details: UNKNOWN (cannot be read)"));
});
it("states a zero pair count as a count", async () => {
  stubFetch(200, { pairCount: 0, contextRowCount: 0, contextRowsByOutcome: { SAME: 0, HA_POLICY_DIVERGENT: 0, UNKNOWN: 0 }, contextRows: [] });
  const { container } = mount();
  fireEvent.click(screen.getByRole("button", { name: "Show HA pair details" }));
  await waitFor(() => expect(container).toHaveTextContent("No enrolled ASA or FortiGate HA pair"));
  expect(screen.queryByLabelText("HA pair contexts")).toBeNull();
});

it("mounts under the divergent sentence of the fleet view and fetches ha-pairs only after opening", async () => {
  const counts = { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 0, broad: 0, unknown: 0 };
  const summary = { containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 9, counts }],
    totals: counts, rules: 9, pending: 0, days: 90, haPairsCountedOnce: 0, haPairsDivergent: 1, haPairsUnknown: 0 };
  const pairs = { pairCount: 1, contextRowCount: 1, contextRowsByOutcome: { SAME: 0, HA_POLICY_DIVERGENT: 1, UNKNOWN: 0 }, contextRows: [row(1, { haOutcome: "HA_POLICY_DIVERGENT" })] };
  const fetchMock = vi.fn(async (url: RequestInfo | URL) => new Response(JSON.stringify(String(url).includes("ha-pairs") ? pairs : summary), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const rows = [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "ASA", containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: "2026-11-23T08:00:00Z", policyIds: ["p1"], gateways: ["FW-TANGO-04"] }] as unknown as ContainerSummary[];
  render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={new Date("2026-11-23T10:00:00Z")} /></ThemeProvider>);
  const open = await screen.findByRole("button", { name: "Show HA pair details" });
  expect(fetchMock.mock.calls.some(([url]) => String(url).includes("ha-pairs"))).toBe(false);
  fireEvent.click(open);
  await screen.findByLabelText("HA pair contexts");
  expect(fetchMock.mock.calls.filter(([url]) => String(url).includes("ha-pairs"))).toHaveLength(1);
});
