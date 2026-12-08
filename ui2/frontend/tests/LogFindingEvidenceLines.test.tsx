import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import type { SystemLogTextPage } from "../src/auth/adminApi";

const mocks = vi.hoisted(() => ({ read: vi.fn() }));
vi.mock("../src/auth/adminApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/auth/adminApi")>()),
  getSystemLogText: mocks.read,
}));

import { LogFindingEvidenceLines, cliCommand, firstLine, pageLimit } from "../src/product-modules/inventory/LogFindingEvidenceLines";

/** Masked synthetic lines only (FW-TANGO-04, 192.0.2.x). */
const page = (text: string, over: Partial<SystemLogTextPage> = {}): SystemLogTextPage => ({
  text, masked_text: null, masked: true, source: "cp_messages", offset: 0, next_offset: text.length, eof: true, lines: 1, mask_rules: "logmask-v8", ...over,
});
const apiError = (status: number, error: string) => ({ status, body: { error } });
const pointers = (n: number) => Array.from({ length: n }, (_, i) => ({ chunk_id: `chunk-${i + 1}`, offset: 100 * (i + 1), length: 80 }));

const view = (p: ReturnType<typeof pointers>) => render(
  <ThemeProvider theme={m3Theme}>
    <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingEvidenceLines pointers={p} /></JobWindowContext.Provider>
  </ThemeProvider>);
const click = () => fireEvent.click(screen.getByText("Show evidence lines"));

beforeEach(() => { mocks.read.mockReset(); });

describe("LogFindingEvidenceLines", () => {
  it("fetches nothing before the click, then reads each pointer masked and shows only the first line", async () => {
    mocks.read.mockImplementation(async (chunk: string) => page(`kernel: EDAC MC0 CE on FW-TANGO-04 (${chunk}) 192.0.2.7\nnext line of the page\n`));
    view(pointers(2));
    expect(mocks.read).not.toHaveBeenCalled();
    click();
    await screen.findByText("kernel: EDAC MC0 CE on FW-TANGO-04 (chunk-1) 192.0.2.7");
    await screen.findByText("kernel: EDAC MC0 CE on FW-TANGO-04 (chunk-2) 192.0.2.7");
    expect(document.body.textContent).not.toContain("next line of the page");
    expect(mocks.read).toHaveBeenCalledTimes(2);
    expect(mocks.read).toHaveBeenCalledWith("chunk-1", { offset: 100, limit: 1024, unmasked: false });
    expect(mocks.read).toHaveBeenCalledWith("chunk-2", { offset: 200, limit: 1024, unmasked: false });
    expect(screen.getByTestId("finding-evidence-summary").textContent).toContain("2 lines shown of 2 pointers");
  });

  it("never requests the unmasked view", async () => {
    mocks.read.mockResolvedValue(page("line one\n"));
    view(pointers(3));
    click();
    await waitFor(() => expect(screen.getAllByTestId("finding-evidence-line").every((r) => r.getAttribute("data-state") === "line")).toBe(true));
    for (const call of mocks.read.mock.calls) expect(call[1].unmasked).toBe(false);
  });

  it("refuses a page the server did not mask", async () => {
    mocks.read.mockResolvedValue(page("raw-looking line\n", { masked: false }));
    view(pointers(1));
    click();
    await screen.findByText("MASKING_NOT_APPLIED: could not be read");
    expect(document.body.textContent).not.toContain("raw-looking line");
  });

  it("shows 'evidence expired' for a pruned chunk while the other pointers render", async () => {
    mocks.read.mockImplementation(async (chunk: string) => {
      if (chunk === "chunk-2") throw apiError(410, "SYSTEM_LOG_CHUNK_PRUNED");
      return page(`line of ${chunk}\n`);
    });
    view(pointers(3));
    click();
    await screen.findByText("line of chunk-1");
    await screen.findByText("line of chunk-3");
    expect(screen.getByText(/evidence expired \(the chunk was removed by retention\); the finding keeps its numbers/)).toBeTruthy();
    expect(screen.getByTestId("finding-evidence-summary").textContent).toContain("2 lines shown of 3 pointers");
  });

  it("says the masked view is unavailable and shows nothing for it", async () => {
    mocks.read.mockRejectedValue(apiError(503, "SYSTEM_LOG_MASKING_UNAVAILABLE"));
    view(pointers(1));
    click();
    await screen.findByText("masked view unavailable, nothing is shown");
    expect(screen.getByTestId("finding-evidence-summary").textContent).toContain("0 lines shown of 1 pointer");
  });

  it("names any other error code per pointer and handles an empty page", async () => {
    mocks.read.mockImplementation(async (chunk: string) => {
      if (chunk === "chunk-1") throw apiError(400, "OFFSET_NOT_ON_LINE_BOUNDARY");
      if (chunk === "chunk-2") return page("");
      return page("fine line\n");
    });
    view(pointers(3));
    click();
    await screen.findByText("OFFSET_NOT_ON_LINE_BOUNDARY: could not be read");
    await screen.findByText("line not found at this offset");
    await screen.findByText("fine line");
  });

  it("reads at most 40 pointers, at most 5 at a time, and says '+N more'", async () => {
    let active = 0;
    let peak = 0;
    mocks.read.mockImplementation(async () => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 2));
      active--;
      return page("a line\n");
    });
    view(pointers(43));
    click();
    await waitFor(() => expect(screen.getByTestId("finding-evidence-summary").textContent).toContain("40 lines shown of 43 pointers"));
    expect(screen.getByTestId("finding-evidence-summary").textContent).toContain("+3 more pointers not read");
    expect(mocks.read).toHaveBeenCalledTimes(40);
    expect(peak).toBeLessThanOrEqual(5);
    expect(peak).toBeGreaterThan(1);
  });

  it("truncates a long line at 500 characters and counts the rest", async () => {
    mocks.read.mockResolvedValue(page(`${"x".repeat(620)}\n`));
    view(pointers(1));
    click();
    await screen.findByText(`${"x".repeat(500)} … +120 characters`);
  });

  it("renders nothing for a finding with no pointers", () => {
    view([]);
    expect(screen.queryByText("Show evidence lines")).toBeNull();
    expect(mocks.read).not.toHaveBeenCalled();
  });

  it("offers the CLI command for each pointer", async () => {
    mocks.read.mockResolvedValue(page("a line\n"));
    view(pointers(1));
    click();
    await screen.findByText("a line");
    expect(screen.getByText("syslog-view chunk-1 offset=100 limit=1024")).toBeTruthy();
  });

  it("sizes the page and splits the first line", () => {
    expect(pageLimit(10)).toBe(1024);
    expect(pageLimit(2000)).toBe(2048);
    expect(pageLimit(10_000_000)).toBe(256 * 1024);
    expect(firstLine("a\r\nb")).toBe("a");
    expect(firstLine("a\rb")).toBe("a");
    expect(firstLine("only")).toBe("only");
    expect(cliCommand({ chunk_id: "c", offset: 5, length: 3 })).toBe("syslog-view c offset=5 limit=1024");
  });
});

describe("LogFindingEvidenceLines evidence state (design 8.5)", () => {
  const stated = (p: ReturnType<typeof pointers>, state: "AVAILABLE" | "EXPIRED" | "UNKNOWN" | undefined) => render(
    <ThemeProvider theme={m3Theme}>
      <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingEvidenceLines pointers={p} evidenceState={state} /></JobWindowContext.Provider>
    </ThemeProvider>);

  it("says the evidence expired and that the counts are kept, with or without pointers, and reads nothing by itself", () => {
    stated(pointers(2), "EXPIRED");
    expect(screen.getByTestId("finding-evidence-expired").textContent).toBe("Evidence expired; the counts above are kept");
    expect(mocks.read).not.toHaveBeenCalled();
  });

  it("shows the expiry sentence even when the finding holds no pointer", () => {
    stated([], "EXPIRED");
    expect(screen.getByTestId("finding-evidence-expired").textContent).toBe("Evidence expired; the counts above are kept");
  });

  it("an unreadable evidence state reads UNKNOWN and never the expiry sentence", () => {
    stated(pointers(1), "UNKNOWN");
    expect(screen.getByTestId("finding-evidence-unknown").textContent).toContain("UNKNOWN");
    expect(screen.queryByTestId("finding-evidence-expired")).toBeNull();
    expect(document.body.textContent).not.toContain("Evidence expired");
  });

  it("an available or unstated state shows no state sentence and nothing for no pointers", () => {
    const first = stated(pointers(1), "AVAILABLE");
    expect(screen.queryByTestId("finding-evidence-expired")).toBeNull();
    expect(screen.queryByTestId("finding-evidence-unknown")).toBeNull();
    first.unmount();
    const second = stated([], undefined);
    expect(second.container.textContent).toBe("");
  });
});
