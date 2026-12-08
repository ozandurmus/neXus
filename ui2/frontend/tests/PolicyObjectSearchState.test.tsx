import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyObjectSearch } from "../src/product-modules/policy/PolicyObjectSearch";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

const container = { key: "src1:c1", sourceId: "src1", sourceName: "MGR-BRAVO-01", containerId: "c1", containerName: "DG-TANGO-04" } as unknown as ContainerSummary;
const sched = (end: string, known: boolean) => ({ kind: "one-time", start: null, end, windows: [], timezone: "UTC", timezoneKnown: known });
const timeObject = (id: string, name: string, status: string, end: string, known: boolean) => ({
  id, uid: id, name, type: "time", values: [], members: [], schedule: sched(end, known),
  scheduleState: { status, expiring: false, daysLeft: null, timezoneKnown: known, asOf: "2026-12-01T12:00:00Z" } });
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); });

it("shows the same state word, the as-of time and the 26 h sentence in the cross-container search", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ objects: [
    timeObject("t1", "TIME-EXPIRED-01", "expired", "2026-11-28T12:00", true),
    timeObject("t2", "TIME-ZONE-02", "unknown", "2026-11-30T11:00", false),
    { id: "h1", uid: "h1", name: "TIME-HOST-03", type: "host", values: ["ip-netmask: 192.0.2.10"], members: [] },
  ], total: 3, page: 0, pageSize: 200, types: [] }), { status: 200 })));
  render(<ThemeProvider theme={m3Theme}><PolicyObjectSearch containers={[container]} open={() => undefined} /></ThemeProvider>);
  fireEvent.change(screen.getByLabelText("Search all containers"), { target: { value: "TIME-" } });
  const table = await screen.findByRole("table", { name: "Objects matching across containers" }, { timeout: 3000 });
  const row = (name: string) => within(table).getByText(name).closest("tr") as HTMLElement;
  await waitFor(() => expect(row("TIME-EXPIRED-01")).toHaveTextContent("Expired 28 Nov 2026 · as of 1 Dec 2026 12:00 UTC"));
  expect(row("TIME-ZONE-02")).toHaveTextContent("Unknown schedule");
  expect(row("TIME-ZONE-02")).toHaveTextContent("time zone unknown: expiry is shown only 26 h after the end");
  expect(row("TIME-HOST-03").querySelector("[data-schedule-state]")).toBeNull();
});
