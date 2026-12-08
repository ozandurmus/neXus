import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { LogPipelineStatus } from "../src/auth/adminApi";
import { LogDetectionPipelinePanel } from "../src/app-shell/admin/settings/LogDetectionPipelinePanel";
import { m3Theme } from "../src/theme/m3Theme";

/**
 * Administration > Notifications and logging > Log detection pipeline (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.4).
 * Synthetic counts only: no device id, no log line.
 */
const api = vi.hoisted(() => ({ get: vi.fn() }));

vi.mock("../src/auth/adminApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/auth/adminApi")>();
  return { ...actual, getLogPipelineStatus: api.get };
});

const MEANINGS: Record<string, string> = {
  MASKING_UNAVAILABLE: "The masking rule set could not be applied, so the chunk was not read.",
  UNREADABLE: "The stored bytes of the chunk could not be read or decoded.",
  STORE_UNAVAILABLE: "The chunk store could not be reached when the chunk was read.",
  LINE_TOO_LONG: "A line of the chunk is longer than the indexer reads, so the whole chunk was refused.",
  LINE_COUNT_MISMATCH: "The masked text has a different number of lines than the stored bytes.",
  UNSUPPORTED: "The source of the chunk is not analysed in phase P1, so the chunk is not read.",
  PRUNED: "The chunk was removed from the store before it was indexed, so its evidence is gone.",
  NOT_APPLICABLE: "The device does not produce this log, so there is nothing to index.",
};

const statuses = (counts: Record<string, number>) =>
  Object.keys(MEANINGS).map((status) => ({ status, chunks: counts[status] ?? 0, meaning: MEANINGS[status] }));

const SOURCES = [
  { source_key: "cp_messages", lines: 1000, unparsed_lines: 20, unparsed_share: 0.02, over_limit: false, sentence: "20 lines of 1000 indexed lines" },
  { source_key: "pan_system", lines: 400, unparsed_lines: 100, unparsed_share: 0.25, over_limit: true, sentence: "100 lines of 400 indexed lines have no readable device-local time (25.0%). That is above the 5.0% limit." },
];

const base: LogPipelineStatus = {
  marker_list_version: "markers-p1-2", masking_rule_set: "logmask-v8", pass_chunks: 40, pass_minutes: 5, enabled: true, shadow: true,
  shadow_until: "2026-12-09T00:00:00Z",
  switch_sentence: "The log detection switch is on. The shadow period ends 2026-12-09T00:00:00Z: until then findings are stored, not alerting.",
  state: "INDEXING", headline: "Indexing is not finished: 7 chunks of 10 stored chunks are indexed and 3 chunks are waiting.",
  chunks: { stored: 10, indexed: 7, pending: 3, not_indexed: 0, statuses: statuses({}) },
  estimate: { passes: 1, minutes: 5, estimate: true, sentence: "Estimate: about 5 minutes for 3 waiting chunks at 40 chunks per 5-minute pass." },
  sources: SOURCES, newest_indexed_at: "2026-12-02T08:55:00Z", newest_indexed_age_minutes: 5,
  findings: { total: 3, devices: 2, by_severity: { CRITICAL: 1, ATTENTION: 2, INFO: 0, UNKNOWN: 0 } },
  findings_sentence: "3 findings on 2 devices so far. Indexing is not finished, so this is not a complete count and says nothing about the device-days still waiting.",
};

const off: LogPipelineStatus = {
  ...base, enabled: false, shadow: false, shadow_until: null, switch_sentence: "The log detection switch is off.", state: "OFF",
  headline: "Log detection is off: nothing is analysed.", chunks: null, estimate: null, sources: null, newest_indexed_at: null,
  newest_indexed_age_minutes: null, findings: null, findings_sentence: null,
};

const complete: LogPipelineStatus = {
  ...base, shadow: false, state: "COMPLETE",
  switch_sentence: "The log detection switch is on and the shadow period is over, so findings are alerting.",
  headline: "Every stored chunk was tried: 8 chunks indexed, 2 chunks not indexed (see the statuses below).",
  chunks: { stored: 10, indexed: 8, pending: 0, not_indexed: 2, statuses: statuses({ LINE_TOO_LONG: 1, UNREADABLE: 1 }) },
  estimate: null,
  findings_sentence: "3 findings on 2 devices produced so far.",
};

const unknown: LogPipelineStatus = {
  ...base, state: "UNKNOWN", headline: "The index state could not be read: whether findings are missing because there is nothing or because indexing is not finished is UNKNOWN.",
  chunks: null, estimate: null, sources: null, newest_indexed_at: null, newest_indexed_age_minutes: null, findings: null, findings_sentence: null,
};

function renderPanel() {
  return render(<ThemeProvider theme={m3Theme}><LogDetectionPipelinePanel /></ThemeProvider>);
}

describe("LogDetectionPipelinePanel", () => {
  beforeEach(() => { api.get.mockReset(); });
  afterEach(() => { vi.useRealTimers(); });

  it("off: says nothing is analysed and shows no finding count or chunk table", async () => {
    api.get.mockResolvedValue(off);
    renderPanel();
    expect(await screen.findByTestId("pipeline-headline")).toHaveTextContent("Log detection is off: nothing is analysed.");
    expect(screen.getByTestId("log-pipeline-panel")).toHaveAttribute("data-state", "OFF");
    expect(screen.getByTestId("pipeline-findings-sentence")).toHaveTextContent("nothing is analysed, so there is no finding count to read");
    expect(screen.queryByTestId("pipeline-chunks")).toBeNull();
    expect(screen.queryByTestId("pipeline-severity")).toBeNull();
    expect(screen.queryByTestId("pipeline-newest")).toBeNull();
    expect(document.body.textContent?.toLowerCase()).not.toContain("no problems");
  });

  it("indexing: shows stored, indexed and waiting chunks, the labelled estimate and the unparsed share per source", async () => {
    api.get.mockResolvedValue(base);
    renderPanel();
    await screen.findByTestId("pipeline-chunks");
    expect(screen.getByTestId("pipeline-stored")).toHaveTextContent("10 chunks");
    expect(screen.getByTestId("pipeline-indexed")).toHaveTextContent("7 chunks");
    expect(screen.getByTestId("pipeline-pending")).toHaveTextContent("3 chunks");
    expect(screen.getByTestId("pipeline-estimate")).toHaveTextContent(/^Estimate: about 5 minutes for 3 waiting chunks at 40 chunks per 5-minute pass/);
    expect(screen.getByTestId("pipeline-chunks")).toHaveTextContent("markers-p1-2");
    expect(screen.getByTestId("pipeline-chunks")).toHaveTextContent("logmask-v8");
    expect(within(screen.getByTestId("pipeline-source-cp_messages")).getByText("20 of 1,000 lines (2.0%)")).toBeInTheDocument();
    const pan = screen.getByTestId("pipeline-source-pan_system");
    expect(pan).toHaveTextContent("100 of 400 lines (25.0%)");
    expect(pan).toHaveTextContent("above the limit");
    expect(screen.getByTestId("pipeline-switch")).toHaveTextContent("stored, not alerting");
    expect(screen.getByTestId("pipeline-findings-sentence")).toHaveTextContent("not a complete count");
    expect(screen.getByTestId("pipeline-severity")).toHaveTextContent("3 findings on 2 devices · CRITICAL 1 · ATTENTION 2 · INFO 0 · UNKNOWN 0");
    expect(screen.getByTestId("pipeline-newest")).toHaveTextContent("indexed 5 minutes ago");
    expect(screen.getByTestId("log-pipeline-panel")).toHaveAttribute("data-state", "INDEXING");
  });

  it("complete with problems: lists every non-indexed status with its meaning and flags the ones that hold chunks", async () => {
    api.get.mockResolvedValue(complete);
    renderPanel();
    await screen.findByTestId("pipeline-statuses");
    for (const status of Object.keys(MEANINGS)) {
      const row = screen.getByTestId(`pipeline-status-${status}`);
      expect(row).toHaveTextContent(MEANINGS[status]);
    }
    expect(screen.getByTestId("pipeline-status-LINE_TOO_LONG")).toHaveTextContent("1");
    expect(screen.getByTestId("pipeline-status-PRUNED")).toHaveTextContent("0");
    expect(screen.getByTestId("pipeline-not-indexed")).toHaveTextContent("2 chunks");
    expect(screen.queryByTestId("pipeline-estimate")).toBeNull();
    expect(screen.getByTestId("pipeline-headline")).toHaveTextContent("2 chunks not indexed");
    expect(screen.getByTestId("pipeline-findings-sentence")).toHaveTextContent("3 findings on 2 devices produced so far.");
  });

  it("a source with no indexed line shows UNKNOWN, not 0%", async () => {
    api.get.mockResolvedValue({
      ...base,
      sources: [{ source_key: "cp_messages", lines: 0, unparsed_lines: 0, unparsed_share: null, over_limit: false, sentence: "UNKNOWN" }],
    });
    renderPanel();
    const row = await screen.findByTestId("pipeline-source-cp_messages");
    expect(row).toHaveTextContent("UNKNOWN");
    expect(row).not.toHaveTextContent("0.0%");
  });

  it("unreadable store: says UNKNOWN and shows no count", async () => {
    api.get.mockResolvedValue(unknown);
    renderPanel();
    expect(await screen.findByTestId("pipeline-headline")).toHaveTextContent("UNKNOWN");
    expect(screen.getByTestId("pipeline-unknown")).toHaveTextContent("none of them is zero");
    expect(screen.queryByTestId("pipeline-chunks")).toBeNull();
    expect(screen.getByTestId("pipeline-findings-sentence")).toHaveTextContent("UNKNOWN");
  });

  it("a failed request says UNKNOWN and offers a retry that asks again", async () => {
    api.get.mockRejectedValueOnce({ status: 500, body: { error: "LOG_PIPELINE_FAILED" } }).mockResolvedValueOnce(base);
    renderPanel();
    expect(await screen.findByText(/could not be read/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("UNKNOWN");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByTestId("log-pipeline-panel")).toBeInTheDocument());
    expect(api.get).toHaveBeenCalledTimes(2);
  });
});
