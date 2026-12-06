import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { ChangeFeedPanel } from "../src/screens/ChangeFeedPanel";
import { downloadText } from "../src/screens/DeviceShared";
import type { ChangeFeedEvent, ChangeFeedPage } from "../src/auth/adminApi";

vi.mock("../src/screens/DeviceShared", async (original) => ({ ...(await original<typeof import("../src/screens/DeviceShared")>()), downloadText: vi.fn() }));

const PINNED = "2026-11-30T12:00:00.000Z";
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(PINNED)); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.mocked(downloadText).mockClear(); });

const event = (key: string): ChangeFeedEvent => ({
  key, kind: "USER", source: "policy_rule_history", time: "2026-11-30T09:00:00Z", time_basis: "UTC", device_time: null, vendor: "check_point", device_id: "d1",
  device_name: "FW-TANGO-04", actor: "USR-0123456789", what: `modified rule ${key}`, detail: null, tone: "NEUTRAL", diff: [{ op: "+", text: "EXPORT-DIFF-MARKER" }],
  links: { device: null, policy_id: null, rule_id: null, job_id: null, job_type: null },
});
const feedPage = (keys: string[], next: string): ChangeFeedPage => ({
  events: keys.map(event), next_cursor: next, range_start: "2026-11-29T09:00:00Z", range_end: "2026-11-30T09:00:00Z", kinds: ["USER", "NEXUS_JOB", "DEVICE_EVENT"],
  vendor: null, device_id: null, masked: true, ordering_note: "note", coverage: [{ source: "policy_rule_history", kind: "USER", state: "OK", note: "", events: keys.length }],
});
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
function stub(feed: (params: URLSearchParams) => Response | Promise<Response>) {
  const calls: URLSearchParams[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/devices") return json({ devices: [] });
    const params = new URL(url, "http://localhost").searchParams;
    calls.push(params);
    return feed(params);
  }));
  return calls;
}
const mount = () => render(<ThemeProvider theme={m3Theme}><ChangeFeedPanel /></ThemeProvider>);
const exportButton = () => screen.getByRole("button", { name: /Export CSV|Exporting/ });

describe("Change feed CSV export", () => {
  it("is disabled until the first load succeeds, with the reason as hover text", async () => {
    let release: (r: Response) => void = () => undefined;
    stub(() => new Promise<Response>((resolve) => { release = resolve; }));
    mount();
    expect(exportButton()).toBeDisabled();
    expect(exportButton().parentElement).toHaveAttribute("title", "The change feed is still loading.");
    release(json(feedPage(["a"], "")));
    await waitFor(() => expect(exportButton()).toBeEnabled());
    expect(screen.getByText(/The file lists the events of the chosen range and filters \(up to 2,000\)/)).toBeInTheDocument();
  });

  it("follows next_cursor across two pages at limit 200 and downloads one file; the panel stays on its own page", async () => {
    const calls = stub((p) => {
      if (p.get("limit") === "50") return json(feedPage(["a"], "panel-next"));
      return json(p.get("cursor") ? feedPage(["c", "d"], "") : feedPage(["a", "b"], "export-next"));
    });
    mount();
    await waitFor(() => expect(exportButton()).toBeEnabled());
    fireEvent.click(exportButton());
    await waitFor(() => expect(downloadText).toHaveBeenCalledTimes(1));
    const exportCalls = calls.filter((p) => p.get("limit") === "200");
    expect(exportCalls.map((p) => p.get("cursor"))).toEqual([null, "export-next"]);
    expect(exportCalls[0].get("from")).toBe("2026-11-29T09:00:00Z");
    const [name, text] = vi.mocked(downloadText).mock.calls[0];
    expect(name).toBe("change-feed-2026-11-29-to-2026-11-30.csv");
    expect(text).toContain("modified rule a");
    expect(text).toContain("modified rule d");
    expect(text.split("\r\n").filter(Boolean)).toHaveLength(5);
    expect(text).not.toContain("EXPORT-DIFF-MARKER");
    expect(text).not.toContain("INCOMPLETE");
    await waitFor(() => expect(exportButton()).toBeEnabled());
    // The panel's own page and cursor did not move: still page 1, still the 50-event read, no extra panel request.
    expect(screen.getByText(/page 1/)).toBeInTheDocument();
    expect(calls.filter((p) => p.get("limit") === "50")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Newer changes" })).toBeDisabled();
  });

  it("writes the INCOMPLETE row and says so on the panel when ten pages leave a cursor open", async () => {
    stub((p) => json(p.get("limit") === "50" ? feedPage(["a"], "x") : feedPage(["a"], `more-${p.get("cursor") ?? ""}x`)));
    mount();
    await waitFor(() => expect(exportButton()).toBeEnabled());
    fireEvent.click(exportButton());
    await waitFor(() => expect(downloadText).toHaveBeenCalledTimes(1));
    const text = vi.mocked(downloadText).mock.calls[0][1];
    const lines = text.split("\r\n").filter(Boolean);
    expect(lines).toHaveLength(12);
    expect(lines[11]).toMatch(/^"INCOMPLETE: first 2,000 events of the range; narrow the range or the filters",/);
    expect(await screen.findByTestId("change-feed-export-note")).toHaveTextContent("INCOMPLETE: first 2,000 events of the range; narrow the range or the filters");
  });

  it("stops on a failing second page without a download and shows the error", async () => {
    stub((p) => {
      if (p.get("limit") === "50") return json(feedPage(["a"], ""));
      return p.get("cursor") ? json({ error: "boom", message: "synthetic failure" }, 500) : json(feedPage(["a"], "export-next"));
    });
    mount();
    await waitFor(() => expect(exportButton()).toBeEnabled());
    fireEvent.click(exportButton());
    const note = await screen.findByTestId("change-feed-export-note");
    expect(note).toHaveTextContent("Export stopped, no file written: Could not load the change feed");
    expect(downloadText).not.toHaveBeenCalled();
    await waitFor(() => expect(exportButton()).toBeEnabled());
  });
});
