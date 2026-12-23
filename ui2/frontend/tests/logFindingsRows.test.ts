import { describe, expect, it } from "vitest";

import { drawnBars, barTitle } from "../src/product-modules/inventory/LogFindingsTimeline";
import { acknowledgeable, findingRows, incidentsOf, rawText, rowKey, stateWords, whatHappened } from "../src/product-modules/inventory/logFindingsRows";
import type { TimelineBar } from "../src/product-modules/inventory/logFindingsTimelineModel";
import type { LogFinding } from "../src/auth/adminApi";
import { logFindingsFixture } from "../e2e/logFindingsFixture";

const all = logFindingsFixture("2026-11-24");
const one = (over: Partial<LogFinding> = {}): LogFinding => ({ ...all[0], ...over });

describe("findingRows", () => {
  it("gives ten rows for 33 findings of ten kinds, keeping every occurrence, worst and newest first", () => {
    const rows = findingRows(all);
    expect(all).toHaveLength(33);
    expect(rows).toHaveLength(10);
    expect(rows.flatMap((r) => r.occurrences)).toHaveLength(33);
    expect(rows.map((r) => r.severity)).toEqual(["CRITICAL", "CRITICAL", ...Array(7).fill("ATTENTION"), "INFO"]);
    const seen = rows.slice(2, 9).map((r) => r.lastSeen as string);
    expect(seen).toEqual([...seen].sort().reverse());
    for (const r of rows) {
      const ends = r.occurrences.map((f) => f.window_end);
      expect(ends).toEqual([...ends].sort().reverse());
      expect(r.lines).toBe(r.occurrences.reduce((n, f) => n + f.counts.lines, 0));
    }
  });

  it("never merges another marker, template, source or severity into a row", () => {
    const base = one();
    expect(rowKey(base)).toBe(rowKey(one({ finding_id: "x", window_day: "2026-11-20", incident_group: "other", key_token: "auth-fail" })));
    for (const other of [{ marker_id: "sev.pan.high" }, { source_key: "cp_messages" }, { severity: "ATTENTION" as const }]) {
      expect(rowKey(one(other))).not.toBe(rowKey(base));
    }
    const template = all.find((f) => f.layer === "B") as LogFinding;
    expect(rowKey(template)).not.toBe(rowKey({ ...template, layer_b: { ...template.layer_b!, template_id: "t-other" } }));
  });

  it("puts a severity word it does not know above INFO, never below it", () => {
    expect(findingRows([one({ severity: "INFO" }), one({ severity: "UNKNOWN" })]).map((r) => r.severity)).toEqual(["UNKNOWN", "INFO"]);
  });

  it("reads an unreadable time as no last-seen time", () => {
    expect(findingRows([one({ window_end: "not a time" })])[0].lastSeen).toBeNull();
  });
});

describe("whatHappened", () => {
  it("says what the source reported for the vendor severities, with every type counted", () => {
    expect(whatHappened([one()])).toBe("PAN-OS system log reported a critical event, type general");
    expect(whatHappened([one({ key_token: "" })])).toBe("PAN-OS system log reported a critical event, type not recorded");
    expect(whatHappened([one(), one({ key_token: "auth-fail" }), one({ key_token: "tls" })])).toBe("PAN-OS system log reported a critical event, types general, auth-fail, +1 more");
    expect(whatHappened([one({ marker_id: "sev.pan.informational" })])).toContain("reported an informational event");
    expect(whatHappened([one({ marker_id: "sev.cp.err", key_token: "kernel" })])).toBe("Gaia syslog reported an error message, program kernel");
  });

  it("has a sentence for every closed hardware marker and says so for a marker it has none for, without a cause", () => {
    const markers = ["hw.edac.ce", "hw.edac.ue", "hw.mce", "kern.panic", "kern.oops", "kern.oom", "io.error", "fs.readonly",
      "disk.medium", "disk.ata", "disk.offline", "disk.smart", "raid.degraded", "raid.ctrl"];
    for (const marker of markers) {
      const text = whatHappened([one({ marker_id: marker, key_token: "" })]);
      expect(text, marker).not.toContain("no description");
      expect(text, marker).not.toMatch(/because|caused by|healthy/i);
    }
    expect(whatHappened([one({ marker_id: "new.marker", key_token: "" })])).toBe("A log line matched marker new.marker; there is no description for it yet");
  });

  it("words a template finding by its kinds and keeps the vocabulary form as the raw text", () => {
    const template = all.find((f) => f.layer === "B") as LogFinding;
    expect(whatHappened([template])).toBe("A message logged far more often than usual");
    expect(rawText([template])).toBe("system:general:informational <W> session table check <NUM>");
  });

  it("keeps the raw marker, and counts different keys instead of showing one of them", () => {
    expect(rawText([one({ marker_id: "io.error", key_token: "sda" })])).toBe("io.error on sda");
    expect(rawText([one({ marker_id: "io.error", key_token: "sda" }), one({ marker_id: "io.error", key_token: "sdb" })])).toBe("io.error (2 different keys)");
  });
});

describe("state and acknowledgement", () => {
  it("says one state, or how many of each", () => {
    expect(stateWords([one(), one()])).toBe("Open");
    expect(stateWords([one({ review_state: "ACKNOWLEDGED" }), one(), one()])).toBe("2 open, 1 acknowledged");
  });

  it("acknowledges open findings above INFO only", () => {
    expect(acknowledgeable(one())).toBe(true);
    expect(acknowledgeable(one({ severity: "INFO" }))).toBe(false);
    expect(acknowledgeable(one({ review_state: "ACKNOWLEDGED" }))).toBe(false);
  });
});

describe("incidents and timeline bars", () => {
  it("finds several incidents in the 33-finding case", () => {
    const incidents = incidentsOf(all);
    expect(incidents.length).toBeGreaterThanOrEqual(7);
    expect(incidents.every((i) => i.members.length > 1)).toBe(true);
  });

  const bar = (id: string, startPct: number, widthPct: number, tone: TimelineBar["tone"]): TimelineBar => ({
    key: id, findingId: id, startPct, widthPct, row: 0, title: `title ${id}`, severity: tone === "bad" ? "CRITICAL" : "ATTENTION", tone,
    continuesBefore: false, continuesAfter: false,
  });

  it("draws overlapping findings of one severity as one bar and keeps severities apart, worst on top", () => {
    const drawn = drawnBars([bar("a", 10, 10, "warn"), bar("b", 15, 20, "warn"), bar("c", 12, 4, "bad"), bar("d", 60, 5, "warn")]);
    expect(drawn.bands).toEqual([0, 1]);
    expect(drawn.bars.map((b) => [b.band, b.findingIds, b.startPct, b.widthPct])).toEqual([
      [0, ["c"], 12, 4], [1, ["a", "b"], 10, 25], [1, ["d"], 60, 5],
    ]);
    expect(barTitle(drawn.bars[1])).toBe("2 findings at this time: title a; title b");
    expect(barTitle(drawn.bars[0])).toBe("title c");
  });

  it("names three findings of a long merged bar and counts the rest", () => {
    const drawn = drawnBars(["a", "b", "c", "d", "e"].map((id) => bar(id, 10, 10, "warn")));
    expect(barTitle(drawn.bars[0])).toBe("5 findings at this time: title a; title b; title c; +2 more");
  });
});
