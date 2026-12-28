import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerStatus, EventTriggerStatusOutcomeWindow } from "../src/auth/adminApi";
import { EventTriggerStatusBody } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { describeLiveness } from "../src/product-modules/operations/eventtrigger/eventTriggerModel";
import {
  OUTCOME_CHIPS_SHOWN,
  OUTCOME_WORD_SENTENCES,
  describeOutcomeWindow,
  describeOutcomeWord,
  isIdentityOnlyWindow,
} from "../src/product-modules/operations/eventtrigger/eventTriggerOutcomeWords";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-12T10:20:00Z");

/** The closed `ReceiveOutcome` words of the receiver (DirectSyslogReceiver.ReceiveOutcome), pinned here. */
const WORDS = [
  "ACCEPTED", "DUPLICATE", "OVERSIZE", "UNKNOWN_SOURCE", "RATE_LIMITED_SOURCE", "RATE_LIMITED_GLOBAL", "QUEUE_FULL", "FLOOD_FUSE",
  "CONNECTION_LIMIT", "FRAMING_ERROR", "UNPARSABLE", "NOT_ALLOWLISTED", "NOT_EVALUABLE", "VENDOR_MISMATCH", "RECORD_FAILED", "PUBLISH_MESSAGE", "CHANGE_MESSAGE",
] as const;

function zeros(over: Record<string, number> = {}): Record<string, number> {
  return { ...Object.fromEntries(WORDS.map((w) => [w, 0])), ...over };
}

function win(over: Partial<EventTriggerStatusOutcomeWindow> = {}, counts: Record<string, number> = {}): EventTriggerStatusOutcomeWindow {
  return { days: 7, counts: zeros(counts), measured: true, newestHourCounted: "2026-12-12T10:00:00Z", ...over };
}

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

function status(outcomeWindow: EventTriggerStatusOutcomeWindow | null | undefined, over: Record<string, unknown> = {}): EventTriggerStatus {
  return {
    masked: true,
    generatedAt: NOW.toISOString(),
    killSwitch: { globalEnabled: true, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
    sourceStatusAvailable: true,
    eventSourceConfigured: true,
    emptyStateMessage: null,
    fallbackMessage: "fallback",
    sources: [{
      sourceRef: "EVSRC-0A1B2C3D4E", vendor: "checkpoint", transport: "UDP", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
      lastEventAt: null, lastHeartbeatAt: null, countsSinceStart: null, outcomeWindow,
      ...over,
    }],
    sourcesMore: 0,
    projection: { masked: true, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
    unitsMore: 0,
    traffic: null,
    degradedLookbackDays: 7,
  } as EventTriggerStatus;
}

describe("outcome words", () => {
  it("has a plain sentence for every closed receiver outcome word and nothing else", () => {
    expect(Object.keys(OUTCOME_WORD_SENTENCES).sort()).toEqual([...WORDS].sort());
    for (const word of WORDS) {
      expect(describeOutcomeWord(word).length).toBeGreaterThan(10);
      expect(describeOutcomeWord(word)).not.toContain("unknown outcome word");
    }
    expect(describeOutcomeWord("OVERSIZE")).toContain("8192-byte");
  });

  it("prints a word it does not know as 'unknown outcome word' with the word, never dropped", () => {
    expect(describeOutcomeWord("SOMETHING_NEW")).toBe("unknown outcome word SOMETHING_NEW");
    const meta = describeOutcomeWindow(win({}, { SOMETHING_NEW: 4 }));
    expect(meta.chips.map((c) => c.word)).toEqual(["SOMETHING_NEW"]);
    expect(meta.chips[0].title).toBe("unknown outcome word SOMETHING_NEW");
    expect(meta.verdict).toContain("unknown outcome word SOMETHING_NEW");
  });
});

describe("describeOutcomeWindow verdicts", () => {
  it("events recorded when ACCEPTED is above 0", () => {
    const meta = describeOutcomeWindow(win({}, { ACCEPTED: 12, NOT_ALLOWLISTED: 3 }));
    expect(meta.shape).toBe("RECORDED");
    expect(meta.verdict).toBe("12 events recorded");
    expect(describeOutcomeWindow(win({}, { ACCEPTED: 1 })).verdict).toBe("1 event recorded");
  });

  it("frames arrived but none became an event: the largest non-accepted word in words", () => {
    const meta = describeOutcomeWindow(win({}, { NOT_ALLOWLISTED: 40, UNPARSABLE: 2 }));
    expect(meta.shape).toBe("FRAMES_NO_EVENT");
    expect(meta.verdict).toBe(`Frames arrived but none became an event: most were ${OUTCOME_WORD_SENTENCES.NOT_ALLOWLISTED}`);
    expect(describeOutcomeWindow(win({}, { NOT_ALLOWLISTED: 5, UNPARSABLE: 5, OVERSIZE: 5 })).verdict).toContain("the largest group was");
  });

  it("no frame counted when everything is 0 and measured", () => {
    const meta = describeOutcomeWindow(win({ days: 14 }));
    expect(meta.shape).toBe("NO_FRAMES");
    expect(meta.verdict).toBe("No frame from this source was counted in the last 14 days (the exporter is not sending, or sends from an address that is not enrolled; unenrolled senders are counted in the traffic card)");
    expect(meta.chips).toEqual([]);
  });

  it("a null, malformed or unmeasured window is 'Not measured', never zeros", () => {
    for (const bad of [null, undefined, { days: 7, measured: true, counts: null, newestHourCounted: null }, { days: 7, measured: "yes", counts: {}, newestHourCounted: null }]) {
      const meta = describeOutcomeWindow(bad as unknown as EventTriggerStatusOutcomeWindow);
      expect(meta.shape).toBe("NOT_MEASURED");
      expect(meta.verdict).toBe("Not measured");
      expect(meta.chips).toEqual([]);
    }
    const unmeasured = describeOutcomeWindow(win({ measured: false, newestHourCounted: null }));
    expect(unmeasured.verdict).toBe("Not measured");
    expect(unmeasured.notMeasuredReason).toContain("last 7 days");
  });

  it("caps the chips and says '+N more'; the chips carry the sentence in the title", () => {
    const counts = Object.fromEntries(WORDS.map((w, i) => [w, 100 - i]));
    const meta = describeOutcomeWindow(win({}, counts));
    expect(meta.chips).toHaveLength(OUTCOME_CHIPS_SHOWN);
    expect(meta.more).toBe(WORDS.length - OUTCOME_CHIPS_SHOWN);
    expect(meta.chips[0]).toMatchObject({ word: "ACCEPTED", text: "ACCEPTED: 100", title: OUTCOME_WORD_SENTENCES.ACCEPTED });
  });

  it("identity only means an identity word and no dropped or lost frame", () => {
    expect(isIdentityOnlyWindow(win({}, { VENDOR_MISMATCH: 1 }))).toBe(true);
    expect(isIdentityOnlyWindow(win({}, { NOT_EVALUABLE: 1, ACCEPTED: 5 }))).toBe(true);
    expect(isIdentityOnlyWindow(win({}, { NOT_EVALUABLE: 1, QUEUE_FULL: 1 }))).toBe(false);
    expect(isIdentityOnlyWindow(win())).toBe(false);
    expect(isIdentityOnlyWindow(null)).toBe(false);
    expect(describeLiveness("DEGRADED", 7, true).wording).toContain("frames that did not match the enrolled vendor or could not be evaluated in the last 7 days");
    expect(describeLiveness("DEGRADED", 7, false).wording).toContain("dropped or unmatched frames in the last 7 days");
  });
});

describe("Sources row: frames in the last N days", () => {
  it("shows the heading with N, the verdict, the chips, the age and the flush caption", () => {
    render(withTheme(<EventTriggerStatusBody data={status(win({ days: 7 }, { NOT_ALLOWLISTED: 9 }))} now={NOW} />));
    const row = screen.getByTestId("event-trigger-source-0");
    const cell = within(row).getByTestId("source-outcome-window");
    expect(cell).toHaveAttribute("data-outcome-shape", "FRAMES_NO_EVENT");
    expect(within(cell).getByTestId("source-outcome-heading")).toHaveTextContent("Frames in the last 7 days");
    expect(within(cell).getByTestId("source-outcome-verdict")).toHaveTextContent("Frames arrived but none became an event");
    const chip = within(cell).getByText("NOT_ALLOWLISTED: 9");
    expect(chip).toHaveAttribute("title", OUTCOME_WORD_SENTENCES.NOT_ALLOWLISTED);
    expect(within(cell).getByTestId("source-outcome-age")).toHaveTextContent("20 min ago");
    expect(screen.getByTestId("event-trigger-outcome-caption")).toHaveTextContent("every 30 seconds");
    expect(screen.getByText("since the pod started (not stored)")).toBeInTheDocument();
  });

  it("a null window prints 'Not measured' and no zero", () => {
    render(withTheme(<EventTriggerStatusBody data={status(null)} now={NOW} />));
    const cell = screen.getByTestId("source-outcome-window");
    expect(cell).toHaveAttribute("data-outcome-shape", "NOT_MEASURED");
    expect(within(cell).getByTestId("source-outcome-verdict")).toHaveTextContent("Not measured");
    expect(cell).not.toHaveTextContent(/: 0\b/);
    expect(within(cell).queryByTestId("source-outcome-age")).toBeNull();
  });

  it("names the identity problem in the degraded sentence of a source degraded by identity alone", () => {
    render(withTheme(<EventTriggerStatusBody
      data={status(win({}, { VENDOR_MISMATCH: 2 }), { livenessState: "DEGRADED" })} now={NOW} />));
    expect(screen.getByTestId("event-trigger-source-0")).toHaveTextContent("frames that did not match the enrolled vendor or could not be evaluated");
  });

  it("shows '+N more' beside the chips when more words are non-zero than fit", () => {
    const counts = Object.fromEntries(WORDS.map((w, i) => [w, 100 - i]));
    render(withTheme(<EventTriggerStatusBody data={status(win({}, counts))} now={NOW} />));
    expect(screen.getByTestId("source-outcome-more")).toHaveTextContent(`+${WORDS.length - OUTCOME_CHIPS_SHOWN} more`);
  });
});
