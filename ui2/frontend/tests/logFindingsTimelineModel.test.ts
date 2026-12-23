import { describe, expect, it } from "vitest";

import type { LogCoverageAnswer, LogFinding, LogScenarioCard } from "../src/auth/adminApi";
import { findingTitle } from "../src/product-modules/inventory/logFindingsModel";
import { addDays, buildTimeline, cardNamesByFinding, clock, parseLocal, serverToday, windowSpan } from "../src/product-modules/inventory/logFindingsTimelineModel";

/** The device timeline's pure part: lane placement, clipping at midnight, boot anchors, and UNKNOWN days. Synthetic state only. */
const TODAY = "2026-11-24";
const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
const summary = { windows_total: 0, windows_evaluated: 0, by_state: {}, counts: "recorded windows" };

const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "", window_day: TODAY, window_start: "2026-11-24T06:00:00", window_end: "2026-11-24T12:00:00",
  time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "EVALUATED",
  evidence_pointers: [], versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
  review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null, ...over,
});
const window = (day: string, state: string, source = "cp_messages") => ({ source_key: source, job_id: `job-${day}-${state}`, window_day: day, state, reason: "R", history_days: 30 });
const coverage = (over: Partial<LogCoverageAnswer> = {}): LogCoverageAnswer => ({
  ...envelope, device_id: "FW-TANGO-04", window_days: 7, summary, sources: [], windows: [], ...over,
});
const build = (findings: LogFinding[], cov: LogCoverageAnswer) => buildTimeline(findings, cov, findingTitle, TODAY);
const lane = (t: ReturnType<typeof build>, day: string) => t.lanes.find((l) => l.day === day)!;

describe("logFindingsTimelineModel", () => {
  it("draws seven lanes, newest first, ending on today", () => {
    const t = build([], coverage());
    expect(t.lanes.map((l) => l.day)).toEqual(["2026-11-24", "2026-11-23", "2026-11-22", "2026-11-21", "2026-11-20", "2026-11-19", "2026-11-18"]);
  });

  it("places a finding bar by its time of day on the 24-hour axis", () => {
    const bar = lane(build([finding()], coverage()), TODAY).bars[0];
    expect(bar.startPct).toBeCloseTo(25, 5);
    expect(bar.widthPct).toBeCloseTo(25, 5);
    expect(bar.continuesBefore).toBe(false);
    expect(bar.continuesAfter).toBe(false);
    expect(bar.title).toBe("ATTENTION hw.edac.ce, 06:00 to 12:00");
    expect(bar.tone).toBe("warn");
  });

  it("clips a bar that crosses midnight to both days", () => {
    const f = finding({ window_start: "2026-11-23T22:00:00", window_end: "2026-11-24T02:00:00", window_day: "2026-11-23" });
    const t = build([f], coverage());
    const before = lane(t, "2026-11-23").bars[0];
    const after = lane(t, "2026-11-24").bars[0];
    expect(before.startPct).toBeCloseTo((22 / 24) * 100, 5);
    expect(before.startPct + before.widthPct).toBeCloseTo(100, 5);
    expect(before.continuesAfter).toBe(true);
    expect(before.title).toContain("22:00 to 24:00");
    expect(after.startPct).toBe(0);
    expect(after.widthPct).toBeCloseTo((2 / 24) * 100, 5);
    expect(after.continuesBefore).toBe(true);
    expect(before.findingId).toBe(after.findingId);
    expect(new Set([before.key, after.key]).size).toBe(2);
  });

  it("does not draw a window that ends exactly at midnight on the next day, and keeps a one-second window visible", () => {
    const exact = finding({ finding_id: "b".repeat(32), window_start: "2026-11-23T20:00", window_end: "2026-11-24T00:00" });
    const tiny = finding({ finding_id: "c".repeat(32), window_start: "2026-11-24T10:00:00", window_end: "2026-11-24T10:00:00" });
    const t = build([exact, tiny], coverage());
    expect(lane(t, "2026-11-23").bars.map((b) => b.findingId)).toEqual(["b".repeat(32)]);
    expect(lane(t, TODAY).bars.map((b) => b.findingId)).toEqual(["c".repeat(32)]);
    expect(lane(t, TODAY).bars[0].widthPct).toBeGreaterThan(0.5);
  });

  it("puts overlapping bars on different rows", () => {
    const a = finding({ finding_id: "a".repeat(32) });
    const b = finding({ finding_id: "b".repeat(32), window_start: "2026-11-24T08:00:00", window_end: "2026-11-24T09:00:00" });
    const c = finding({ finding_id: "c".repeat(32), window_start: "2026-11-24T13:00:00", window_end: "2026-11-24T14:00:00" });
    const l = lane(build([a, b, c], coverage()), TODAY);
    expect(l.rows).toBe(2);
    expect(l.bars.map((x) => [x.findingId[0], x.row])).toEqual([["a", 0], ["b", 1], ["c", 0]]);
  });

  it("keeps a boot at 23:59:59 in its own day and labels it HH:MM", () => {
    const cov = coverage({ boot_anchors: [{ at: "2026-11-23T23:59:59", day: "2026-11-23" }, { at: "2026-11-24T00:00:00", day: "2026-11-24" }, { at: "2026-11-24T03:05:09", day: "2026-11-24" }] });
    const t = build([], cov);
    const late = lane(t, "2026-11-23").boots;
    expect(late.map((b) => b.label)).toEqual(["reboot 23:59"]);
    expect(late[0].pct).toBeGreaterThan(99.9);
    expect(late[0].pct).toBeLessThanOrEqual(100);
    expect(lane(t, TODAY).boots.map((b) => b.label)).toEqual(["reboot 00:00", "reboot 03:05"]);
  });

  it("marks a day without a coverage row as no record, never as a quiet read day", () => {
    const t = build([], coverage({ windows: [window("2026-11-23", "EVALUATED")] }));
    const none = lane(t, TODAY);
    expect(none.status).toBe("NO_RECORD");
    expect(none.counts).toBe("no record");
    expect(none.read).toEqual([]);
    expect(none.note).toContain("No collection record for this day");
    expect(lane(t, "2026-11-23").status).toBe("READ");
    expect(lane(t, "2026-11-23").counts).toBe("nothing found");
    expect(t.someUnknown).toBe(true);
  });

  it("tells a read, a partly read and a not read day apart, and keeps the reason", () => {
    const t = build([], coverage({ windows: [
      window(TODAY, "EVALUATED"), window(TODAY, "GAP"),
      window("2026-11-23", "NOT_COLLECTED"),
      window("2026-11-22", "NOT_EVALUABLE"),
    ] }));
    expect(lane(t, TODAY).status).toBe("PARTLY_READ");
    expect(lane(t, TODAY).counts).toBe("partly read · nothing found");
    expect(lane(t, TODAY).unplacedUnread).toBe("Not read, hours not known: cp_messages: UNKNOWN: a collection gap overlaps the window");
    expect(lane(t, "2026-11-23").status).toBe("NOT_READ");
    expect(lane(t, "2026-11-23").counts).toBe("not read");
    expect(lane(t, "2026-11-23").read).toEqual([]);
    expect(lane(t, "2026-11-22").status).toBe("READ");
    expect(lane(t, "2026-11-22").note).toContain("the hours they cover are not known");
  });

  it("leaves a source that is not analysed out of every day", () => {
    const t = build([], coverage({ windows: [window(TODAY, "EVALUATED"), window(TODAY, "UNSUPPORTED", "cp_fwk_elg")] }));
    expect(lane(t, TODAY).status).toBe("READ");
    expect(lane(t, TODAY).note).not.toContain("cp_fwk_elg");
    const only = build([], coverage({ windows: [window(TODAY, "UNSUPPORTED", "cp_fwk_elg")] }));
    expect(lane(only, TODAY).status).toBe("NOT_READ");
    expect(lane(only, TODAY).note).toContain("No log that is analysed was read on this day.");
  });

  it("counts an UNSUPPORTED window of an otherwise analysed source as not read", () => {
    const t = build([], coverage({ windows: [window(TODAY, "EVALUATED"), window(TODAY, "UNSUPPORTED")] }));
    expect(lane(t, TODAY).status).toBe("PARTLY_READ");
  });

  it("counts the findings by severity and the reboots of a day", () => {
    const t = build(
      [finding(), finding({ finding_id: "b".repeat(32), severity: "CRITICAL" })],
      coverage({ windows: [window(TODAY, "GAP")], boot_anchors: [{ at: "2026-11-24T03:05:09", day: TODAY }] }),
    );
    expect(lane(t, TODAY).counts).toBe("not read · 1 CRITICAL · 1 ATTENTION · 1 reboot");
  });

  it("counts what it cannot draw: unreadable times and days outside the seven", () => {
    const cov = coverage({ windows: [window("2026-11-10", "EVALUATED")], boot_anchors: [{ at: "not a time", day: "x" }, { at: "2026-11-01T01:00:00", day: "2026-11-01" }] });
    const t = build([finding({ window_start: "garbage" }), finding({ finding_id: "d".repeat(32), window_start: "2026-11-02T01:00:00", window_end: "2026-11-02T02:00:00" })], cov);
    expect(t.unplaced).toBe(2);
    expect(t.outside).toBe(3);
  });

  it("says whether the server reported boot anchors at all, and passes the cap flag through", () => {
    expect(build([], coverage()).bootsReported).toBe(false);
    const t = build([], coverage({ boot_anchors: [], boot_anchors_counts: "kern.boot anchors seen", boot_anchors_truncated: true }));
    expect(t.bootsReported).toBe(true);
    expect(t.bootsTruncated).toBe(true);
  });

  it("reads device-local times without a zone and rejects other shapes", () => {
    expect(parseLocal("2026-11-24T04:54")).toEqual({ day: "2026-11-24", seconds: 4 * 3600 + 54 * 60 });
    expect(parseLocal("2026-11-24T23:59:59")).toEqual({ day: "2026-11-24", seconds: 86399 });
    expect(parseLocal("2026-11-24T24:00:00")).toBeNull();
    expect(parseLocal("2026-11-24T04:54:00Z")).toBeNull();
    expect(parseLocal("")).toBeNull();
    expect(addDays("2026-03-01", -1)).toBe("2026-02-28");
    expect(clock(86399)).toBe("23:59");
    expect(serverToday(new Date("2026-11-24T22:30:00Z"))).toBe("2026-11-25");
  });

  describe("where logs were read on the 24-hour track", () => {
    const spanned = (day: string, state: string, start: string | null, end: string | null, source = "cp_messages", job = "job") =>
      ({ ...window(day, state, source), job_id: job, window_start: start, window_end: end });

    it("draws the stored line span of an evaluated window as read, merged with what overlaps it", () => {
      const t = build([], coverage({ windows: [
        spanned(TODAY, "EVALUATED", "2026-11-24T06:00:00", "2026-11-24T12:00:00"),
        spanned(TODAY, "EVALUATED", "2026-11-24T11:00:00", "2026-11-24T18:00:00", "pan_system"),
      ] }));
      const l = lane(t, TODAY);
      expect(l.read.map((s) => [s.startPct, s.widthPct])).toEqual([[25, 50]]);
      expect(l.unread).toEqual([]);
      expect(l.note).toContain("Logs read 06:00 to 18:00; other hours have no log line read.");
    });

    it("draws an unread window at its span with the source and the server's sentence", () => {
      const sentence = "a collection gap of kind sequence gap suspected was recorded";
      const t = build([], coverage({ windows: [
        { ...spanned(TODAY, "GAP", "2026-11-24T02:00:00", "2026-11-24T05:00:00"), reason: "GAP_SEQ_GAP_SUSPECTED", reason_sentence: sentence },
      ] }));
      const l = lane(t, TODAY);
      expect(l.status).toBe("NOT_READ");
      expect(l.unread[0].title).toBe(`Not read 02:00 to 05:00: cp_messages: ${sentence}`);
      expect(l.unplacedUnread).toBeNull();
    });

    it("says the reason code when the server has no sentence, and never a fixed unparsed share", () => {
      const t = build([], coverage({ windows: [{ ...window(TODAY, "UNPARSED_HIGH"), reason: "CHUNK_UNREADABLE", reason_sentence: null }] }));
      expect(lane(t, TODAY).unplacedUnread).toBe("Not read, hours not known: cp_messages: reason code CHUNK_UNREADABLE");
      expect(lane(t, TODAY).note).not.toContain("5 %");
    });

    it("draws a span across midnight on both days; the day without a row of its own is partly read", () => {
      const t = build([], coverage({ windows: [spanned("2026-11-23", "EVALUATED", "2026-11-23T23:00:00", "2026-11-24T01:00:00")] }));
      expect(lane(t, "2026-11-23").read).toHaveLength(1);
      expect(lane(t, "2026-11-23").status).toBe("READ");
      expect(lane(t, TODAY).read).toHaveLength(1);
      expect(lane(t, TODAY).status).toBe("PARTLY_READ");
    });

    it("never takes a span from anything but the stored line times", () => {
      expect(windowSpan({ window_start: null, window_end: "2026-11-24T01:00:00" })).toBeNull();
      expect(windowSpan({ window_start: "2026-11-24T02:00:00", window_end: "2026-11-24T01:00:00" })).toBeNull();
      expect(windowSpan({})).toBeNull();
    });
  });

  describe("scenario card names", () => {
    const FA = "a".repeat(32);
    const FB = "b".repeat(32);
    const card = (over: Partial<LogScenarioCard> = {}): LogScenarioCard => ({
      card_id: "card.memory.dimm", name: "card.memory.dimm", device_id: "FW-TANGO-04", window_day: TODAY, state: "RAISED", severity: "ATTENTION",
      severity_rule: "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: [], evidence: [], action_text: null, finding_ids: [FA],
      review_state: "OPEN", reason: null, ...over,
    });
    const titles = (findings: LogFinding[], cards: LogScenarioCard[]) =>
      lane(buildTimeline(findings, coverage(), findingTitle, TODAY, cardNamesByFinding(cards, true)), TODAY).bars.map((b) => b.title);

    it("names the RAISED cards of a finding in its bar title, a suppressed one as suppressed, and nothing else", () => {
      const two = [finding({ finding_id: FA }), finding({ finding_id: FB, window_start: "2026-11-24T13:00:00", window_end: "2026-11-24T14:00:00" })];
      expect(titles(two, [card(), card({ card_id: "card.disk", name: "card.disk", review_state: "SUPPRESSED" })])).toEqual([
        "ATTENTION hw.edac.ce, 06:00 to 12:00 - feeds card card.memory.dimm + card.disk (suppressed)",
        "ATTENTION hw.edac.ce, 13:00 to 14:00",
      ]);
      expect(titles([finding({ finding_id: FA })], [card({ state: "NOT_EVALUATED", severity: null, reason: "GAP" })])).toEqual(["ATTENTION hw.edac.ce, 06:00 to 12:00"]);
    });

    it("reads an absent cards list as nothing to say, and an incomplete read only when cards are present", () => {
      expect(cardNamesByFinding(undefined, false).incomplete).toBe(false);
      expect(cardNamesByFinding([], false).incomplete).toBe(true);
      expect(cardNamesByFinding([card()], true).incomplete).toBe(false);
      expect(cardNamesByFinding([card()], undefined).incomplete).toBe(false);
      expect(cardNamesByFinding([card({ finding_ids: [FA, FB] })], true).byFinding.get(FB)?.[0].name).toBe("card.memory.dimm");
    });
  });
});
