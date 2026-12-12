import { describe, expect, it } from "vitest";

import { intakeWords, showIntakeBadge } from "../src/product-modules/policy/changeFeedIntakeWords";

describe("intakeWords", () => {
  it("says halted as an attention word, not an error", () => {
    const words = intakeWords({ enabled: true, halted: true, active_sources_count: 3 });
    expect(words).toMatchObject({ text: "Event-driven pull: halted", tone: "warn", state: "halted" });
  });
  it("says on with the number of healthy sources, singular and plural", () => {
    expect(intakeWords({ enabled: true, halted: false, active_sources_count: 3 })).toMatchObject({ text: "Event-driven pull: on · 3 sources healthy", tone: "neutral", state: "on" });
    expect(intakeWords({ enabled: true, halted: false, active_sources_count: 1 }).text).toBe("Event-driven pull: on · 1 source healthy");
  });
  it("never says on-and-fine for zero healthy sources", () => {
    expect(intakeWords({ enabled: true, halted: false, active_sources_count: 0 })).toMatchObject({ text: "Event-driven pull: on · no source healthy", tone: "warn" });
  });
  it("prints no count when the count is unreadable, and says what it counts in the tooltip", () => {
    expect(intakeWords({ enabled: true, halted: false, active_sources_count: null }).text).toBe("Event-driven pull: on");
    expect(intakeWords({ enabled: true, halted: false, active_sources_count: 2 }).title).toMatch(/enrolled event sources whose liveness is healthy/);
  });
  it("says off for the global switch, also when the server also reports halted", () => {
    expect(intakeWords({ enabled: false, halted: false, active_sources_count: 2 }).text).toBe("Event-driven pull: off (scheduled reads continue)");
    expect(intakeWords({ enabled: false, halted: true, active_sources_count: 2 })).toMatchObject({ text: "Event-driven pull: off (scheduled reads continue)", state: "off" });
  });
  it("says UNKNOWN for null fields, a null summary and an absent summary, never on, off or 0", () => {
    for (const summary of [{ enabled: null, halted: null, active_sources_count: null }, null, undefined]) {
      expect(intakeWords(summary)).toMatchObject({ text: "Event-driven pull: UNKNOWN", tone: "unknown", state: "unknown" });
    }
  });
  it("says UNKNOWN for enabled with an unreadable halted state and for an unreadable switch", () => {
    expect(intakeWords({ enabled: true, halted: null, active_sources_count: 3 }).text).toBe("Event-driven pull: UNKNOWN");
    expect(intakeWords({ enabled: null, halted: false, active_sources_count: 3 }).text).toBe("Event-driven pull: UNKNOWN");
  });
  it("still says halted when only the switch is unreadable but halted is known", () => {
    expect(intakeWords({ enabled: null, halted: true, active_sources_count: null }).text).toBe("Event-driven pull: halted");
  });
});

describe("showIntakeBadge", () => {
  it("hides the line only for an older server that sends neither the summary nor the automatic reads", () => {
    expect(showIntakeBadge({})).toBe(false);
    expect(showIntakeBadge({ automatic_reads: null })).toBe(false);
    expect(showIntakeBadge({ event_trigger_summary: null })).toBe(true);
    expect(showIntakeBadge({ event_trigger_summary: { enabled: true, halted: false, active_sources_count: 1 } })).toBe(true);
    expect(showIntakeBadge({ automatic_reads: { as_of: "2026-12-01T09:00:00Z", items: [], note: "" } })).toBe(true);
  });
});
