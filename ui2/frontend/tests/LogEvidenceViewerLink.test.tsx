import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import type { SystemLogChunk, SystemLogSource, SystemLogSources, SystemLogTextPage } from "../src/auth/adminApi";

const mocks = vi.hoisted(() => ({
  text: vi.fn(), chunks: vi.fn(), sources: vi.fn(),
}));
vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/auth/adminApi")>()),
  getSystemLogText: mocks.text,
  getSystemLogChunks: mocks.chunks,
  getSystemLogSources: mocks.sources,
  getSystemLogGaps: async (deviceId: string) => ({ device_id: deviceId, truncated: false, gaps: [] }),
  getSystemLogCrashFiles: async (deviceId: string) => ({
    device_id: deviceId, new_window_days: 7, counts: { NEW: 0, PRESENT: 0, PRESENT_BEFORE_MONITORING: 0, REMOVED: 0 }, truncated: false, files: [], alerts: [],
  }),
  getSystemLogHcp: async (deviceId: string) => ({ device_id: deviceId, member_listing: "NOT_AVAILABLE", files: [] }),
  listJobs: async () => ({ items: [], total: 0, page: 1, page_size: 1 }),
}));

import { DeviceLogsPanel } from "../src/product-modules/inventory/DeviceLogsPanel";
import { LogFindingEvidenceLines } from "../src/product-modules/inventory/LogFindingEvidenceLines";
import { LogViewerFocusScope } from "../src/ui-kit/LogViewerFocus";

// Synthetic data only: FW-TANGO-04 style names and documentation addresses; every page is the masked view.
const A = "dev-a";
const B = "dev-b";

function source(key: string): SystemLogSource {
  return {
    source_key: key, status: "OK", last_outcome: "COLLECTED", last_run_at: "2026-10-17T09:00:00Z", last_job_id: "job-1",
    last_bytes_read: 100, last_bytes_stored: 100, pending_bytes: 0, fast_rotating: false, retention_horizon_seconds: null,
    cursor: null, stored: { chunks: 2, bytes: 8192, lines: 80, newest_chunk_at: "2026-10-17T09:00:00Z" },
  };
}
const summary = (deviceId: string): SystemLogSources => ({
  device_id: deviceId, collection_state: "COLLECTED", can_view_unmasked: false, default_page_bytes: 65536, max_page_bytes: 262144,
  last_job: { job_id: "job-1", at: "2026-10-17T09:00:00Z", outcomes: { COLLECTED: 2 }, window_from: "2026-10-17 08:00:00", window_to: "2026-10-17 08:59:59", window_time_basis: "DEVICE_LOCAL" },
  sources: [source("cp_messages"), source("cp_fwk_elg")],
});
function chunk(id: string, sourceKey: string, day: string, at: string, over: Partial<SystemLogChunk> = {}): SystemLogChunk {
  return {
    chunk_id: id, source_key: sourceKey, job_id: "job-1", collected_at: at, log_day: day, start_offset: 0, end_offset: 100, bytes: 100, lines: 4,
    first_line_time: null, last_line_time: null, line_time_basis: "DEVICE_LOCAL", redaction_count: 0, redaction_rule_set: null, flags: [],
    stored_bytes: 60, outcome: "COLLECTED", pruned: false, prune_reason: null, ...over,
  };
}
const page = (text: string, over: Partial<SystemLogTextPage> = {}): SystemLogTextPage => ({
  text, masked_text: null, masked: true, source: "cp_messages", offset: 0, next_offset: text.length, eof: true, lines: 1, mask_rules: "logmask-v8", ...over,
});

// Device A: the default source (cp_messages) holds m-1; the finding's source (cp_fwk_elg) holds f-old (day 1) and f-new (day 2), f-gone is pruned.
const CHUNKS: Record<string, Record<string, SystemLogChunk[]>> = {
  [A]: {
    cp_messages: [chunk("m-1", "cp_messages", "2026-10-17", "2026-10-17T09:00:00Z")],
    cp_fwk_elg: [
      chunk("f-new", "cp_fwk_elg", "2026-10-17", "2026-10-17T09:00:00Z"),
      chunk("f-old", "cp_fwk_elg", "2026-10-16", "2026-10-16T09:00:00Z"),
      chunk("f-gone", "cp_fwk_elg", "2026-10-15", "2026-10-15T09:00:00Z", { pruned: true, prune_reason: "RETENTION" }),
    ],
  },
  [B]: {
    cp_messages: [chunk("b-1", "cp_messages", "2026-10-17", "2026-10-17T09:00:00Z")],
    cp_fwk_elg: [chunk("b-f", "cp_fwk_elg", "2026-10-17", "2026-10-17T09:00:00Z")],
  },
};

const scrollIntoView = vi.fn();
beforeEach(() => {
  scrollIntoView.mockReset();
  (Element.prototype as unknown as { scrollIntoView: unknown }).scrollIntoView = scrollIntoView;
  mocks.text.mockReset();
  mocks.sources.mockImplementation(async (deviceId: string) => summary(deviceId));
  mocks.chunks.mockImplementation(async (deviceId: string, src: string) => ({
    device_id: deviceId, source: src, day: null, truncated: false, chunks: CHUNKS[deviceId]?.[src] ?? [],
  }));
  mocks.text.mockImplementation(async (chunkId: string, opts: { offset?: number }) => {
    const offset = opts.offset ?? 0;
    if (offset === 0) return page(`first line of ${chunkId}\nsecond line of ${chunkId}\n`);
    return page(`evidence line at ${offset} on FW-TANGO-04 192.0.2.7\nneighbour after ${offset}\n`, { offset });
  });
});
afterEach(() => { vi.clearAllMocks(); });

/** The viewer's reads of a chunk (the pointer reader of the evidence lines always sends a limit). */
const viewerReads = (chunkId: string) => mocks.text.mock.calls.filter((c) => c[0] === chunkId && c[1].limit === undefined);

const pointer = (chunkId: string, offset: number) => ({ chunk_id: chunkId, offset, length: 40 });

function Tab({ deviceId, pointers, sourceKey }: { deviceId: string; pointers: ReturnType<typeof pointer>[]; sourceKey: string }) {
  return (
    <LogViewerFocusScope>
      {({ focus, onFocusHandled }) => (
        <div data-testid={`tab-${deviceId}`}>
          <LogFindingEvidenceLines pointers={pointers} source={sourceKey} />
          <DeviceLogsPanel deviceId={deviceId} vendorHint="check_point" focus={focus} onFocusHandled={onFocusHandled} />
        </div>
      )}
    </LogViewerFocusScope>
  );
}
const renderTabs = (tabs: Parameters<typeof Tab>[0][]) => render(
  <ThemeProvider theme={m3Theme}>
    <JobWindowContext.Provider value={{ open: true, label: null }}>
      {tabs.map((t) => <Tab key={t.deviceId} {...t} />)}
    </JobWindowContext.Provider>
  </ThemeProvider>);

/** Reads the evidence lines of the tab and returns its first "Open in log viewer" button. */
async function openButtons(tab: HTMLElement) {
  fireEvent.click(within(tab).getByText("Show evidence lines"));
  await waitFor(() => expect(within(tab).getAllByTestId("finding-evidence-line").every((r) => r.getAttribute("data-state") === "line")).toBe(true));
  return within(tab).getAllByRole("button", { name: "Open in log viewer" });
}

describe("Open in log viewer", () => {
  it("selects the source, day and chunk of the evidence line and reads the page at its offset, masked, with the line highlighted", async () => {
    renderTabs([{ deviceId: A, pointers: [pointer("f-old", 300)], sourceKey: "cp_fwk_elg" }]);
    const tab = screen.getByTestId(`tab-${A}`);
    await within(tab).findByText("first line of m-1");
    const [open] = await openButtons(tab);
    // The CLI command and its copy button stay.
    expect(within(tab).getByText("syslog-view f-old offset=300 limit=1024")).toBeInTheDocument();
    expect(within(tab).getByRole("button", { name: "Copy command" })).toBeInTheDocument();
    fireEvent.click(open);

    await waitFor(() => expect(mocks.text).toHaveBeenCalledWith("f-old", { offset: 300, unmasked: false }));
    expect(viewerReads("f-old")).toEqual([["f-old", { offset: 300, unmasked: false }]]);
    await waitFor(() => expect(tab.querySelector('[data-testid="log-line"][data-focus="true"]')).not.toBeNull());
    const focused = tab.querySelector('[data-testid="log-line"][data-focus="true"]') as HTMLElement;
    expect(focused.textContent).toContain("evidence line at 300 on FW-TANGO-04 192.0.2.7");
    // The neighbour after it is on the page, not highlighted.
    const lines = within(tab).getAllByTestId("log-line");
    expect(lines).toHaveLength(2);
    expect(lines[1].textContent).toContain("neighbour after 300");
    expect(lines[1].getAttribute("data-focus")).toBeNull();
    // Source, day and run are the chunk's.
    expect((within(tab).getByLabelText("Source") as HTMLSelectElement).value).toBe("cp_fwk_elg");
    expect((within(tab).getByLabelText("Day") as HTMLSelectElement).value).toBe("2026-10-16");
    expect((within(tab).getByLabelText("Run") as HTMLSelectElement).value).toBe("f-old");
    expect(within(tab).getByTestId("focus-note")).toBeInTheDocument();
    expect(scrollIntoView).toHaveBeenCalled();
    for (const call of mocks.text.mock.calls) expect(call[1].unmasked).toBe(false);
  });

  it("says the evidence expired when the chunk is not in the stored list, instead of an empty viewer", async () => {
    renderTabs([{ deviceId: A, pointers: [pointer("f-lost", 120)], sourceKey: "cp_fwk_elg" }]);
    const tab = screen.getByTestId(`tab-${A}`);
    await within(tab).findByText("first line of m-1");
    const [open] = await openButtons(tab);
    fireEvent.click(open);
    const miss = await within(tab).findByTestId("focus-miss");
    expect(miss.textContent).toContain("Evidence expired");
    expect(miss.textContent).toContain("retention removed it");
    // The evidence line's own reader sends a limit; the viewer never read this chunk.
    expect(viewerReads("f-lost")).toHaveLength(0);
    expect(tab.querySelector('[data-focus="true"]')).toBeNull();
  });

  it("shows the existing removed-by-retention wording for a chunk whose bytes were pruned", async () => {
    renderTabs([{ deviceId: A, pointers: [pointer("f-gone", 120)], sourceKey: "cp_fwk_elg" }]);
    const tab = screen.getByTestId(`tab-${A}`);
    await within(tab).findByText("first line of m-1");
    const [open] = await openButtons(tab);
    fireEvent.click(open);
    expect(await within(tab).findByText("Removed by retention")).toBeInTheDocument();
    expect(viewerReads("f-gone")).toHaveLength(0);
  });

  it("focuses again on a second click, even on the same line", async () => {
    renderTabs([{ deviceId: A, pointers: [pointer("f-new", 200), pointer("f-old", 300)], sourceKey: "cp_fwk_elg" }]);
    const tab = screen.getByTestId(`tab-${A}`);
    await within(tab).findByText("first line of m-1");
    const buttons = await openButtons(tab);
    fireEvent.click(buttons[0]);
    await waitFor(() => expect(tab.querySelector('[data-focus="true"]')?.textContent).toContain("evidence line at 200"));
    const scrolls = scrollIntoView.mock.calls.length;
    const reads = viewerReads("f-new").filter((c) => c[1].offset === 200).length;

    fireEvent.click(buttons[0]);
    await waitFor(() => expect(viewerReads("f-new").filter((c) => c[1].offset === 200).length).toBe(reads + 1));
    await waitFor(() => expect(scrollIntoView.mock.calls.length).toBeGreaterThan(scrolls));

    fireEvent.click(buttons[1]);
    await waitFor(() => expect(tab.querySelector('[data-focus="true"]')?.textContent).toContain("evidence line at 300"));
    expect((within(tab).getByLabelText("Run") as HTMLSelectElement).value).toBe("f-old");
  });

  it("does not move the viewer of another device's Logs tab", async () => {
    renderTabs([
      { deviceId: A, pointers: [pointer("f-old", 300)], sourceKey: "cp_fwk_elg" },
      { deviceId: B, pointers: [pointer("b-f", 50)], sourceKey: "cp_fwk_elg" },
    ]);
    const tabA = screen.getByTestId(`tab-${A}`);
    const tabB = screen.getByTestId(`tab-${B}`);
    await within(tabA).findByText("first line of m-1");
    await within(tabB).findByText("first line of b-1");
    const [open] = await openButtons(tabA);
    fireEvent.click(open);
    await waitFor(() => expect(tabA.querySelector('[data-focus="true"]')).not.toBeNull());
    expect(tabB.querySelector('[data-focus="true"]')).toBeNull();
    expect((within(tabB).getByLabelText("Source") as HTMLSelectElement).value).toBe("cp_messages");
    expect(["b-1", "b-f"].flatMap(viewerReads).filter((c) => c[1].offset !== 0)).toHaveLength(0);
    expect(within(tabB).queryByTestId("focus-note")).toBeNull();
  });

  it("applies a request made while the viewer is still loading as soon as its chunk list has arrived", async () => {
    let release: (v: SystemLogSources) => void = () => undefined;
    mocks.sources.mockImplementation(() => new Promise<SystemLogSources>((resolve) => { release = resolve; }));
    renderTabs([{ deviceId: A, pointers: [pointer("f-old", 300)], sourceKey: "cp_fwk_elg" }]);
    const tab = screen.getByTestId(`tab-${A}`);
    expect(within(tab).getByText("Loading…")).toBeInTheDocument();
    const [open] = await openButtons(tab);
    fireEvent.click(open);
    expect(viewerReads("f-old")).toHaveLength(0);
    release(summary(A));
    await waitFor(() => expect(tab.querySelector('[data-testid="log-line"][data-focus="true"]')?.textContent).toContain("evidence line at 300"));
    expect((within(tab).getByLabelText("Run") as HTMLSelectElement).value).toBe("f-old");
  });

  it("offers no button where no log viewer is mounted beside the pointer", async () => {
    mocks.text.mockResolvedValue(page("line one\n"));
    render(
      <ThemeProvider theme={m3Theme}>
        <LogFindingEvidenceLines pointers={[pointer("f-old", 300)]} />
      </ThemeProvider>);
    fireEvent.click(screen.getByText("Show evidence lines"));
    await screen.findByText("line one");
    expect(screen.queryByRole("button", { name: "Open in log viewer" })).toBeNull();
    expect(screen.getByRole("button", { name: "Copy command" })).toBeInTheDocument();
  });
});
