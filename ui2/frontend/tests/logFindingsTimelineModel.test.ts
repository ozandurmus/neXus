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

  it("labels a layer B bar with its kinds behind the layer, so it never reads as a card's own chip", () => {
    const b = finding({ layer: "B", kind: "SILENCE", marker_id: "", layer_b: { template_id: "t0001", template_text: "x", kinds: ["SILENCE", "FLEET_RARE"], z: null, baseline_median: null, baseline_mad: null, device_first_seen: null, fleet_first_seen: null, prevalence: "" } });
    expect(lane(build([b], coverage()), TODAY).bars[0].label).toBe("B: SILENCE · FLEET_RARE");
  });

  it("places a finding bar by its time of day on the 24-hour axis", () => {
    const bar = lane(build([finding()], coverage()), TODAY).bars[0];
    expect(bar.startPct).toBeCloseTo(25, 5);
    expect(bar.widthPct).toBeCloseTo(25, 5);
    expect(bar.continuesBefore).toBe(false);
    expect(bar.continuesAfter).toBe(false);
    expect(bar.title).toBe("ATTENTION hw.edac.ce, 06:00 to 12:00");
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
    expect(late.map((b) => b.label)).toEqual(["boot 23:59"]);
    expect(late[0].pct).toBeGreaterThan(99.9);
    expect(late[0].pct).toBeLessThanOrEqual(100);
    expect(lane(t, TODAY).boots.map((b) => b.label)).toEqual(["boot 00:00", "boot 03:05"]);
  });

  it("draws a day without a coverage row as UNKNOWN, never as an empty healthy lane", () => {
    const t = build([], coverage({ windows: [window("2026-11-23", "EVALUATED")] }));
    const none = lane(t, TODAY);
    expect(none.hasCoverage).toBe(false);
    expect(none.summary).toContain("no coverage (UNKNOWN)");
    expect(none.sources).toEqual([]);
    expect(lane(t, "2026-11-23").hasCoverage).toBe(true);
    expect(t.someUnknown).toBe(true);
  });

  it("lists a day's windows per source in the order the answer gives, with a word for each and UNKNOWN for the unevaluated", () => {
    const t = build([], coverage({ windows: [
      window(TODAY, "GAP"), window(TODAY, "EVALUATED", "cp_audit"), window(TODAY, "EVALUATED"), window(TODAY, "UNSUPPORTED", "cp_audit"),
    ] }));
    const l = lane(t, TODAY);
    expect(l.sources.map((s) => s.sourceKey)).toEqual(["cp_messages", "cp_audit"]);
    expect(l.sources[0].cells.map((c) => [c.state, c.evaluated])).toEqual([["GAP", false], ["EVALUATED", true]]);
    expect(l.sources[0].cells[0].text).toBe("GAP · UNKNOWN");
    expect(l.sources[1].cells.map((c) => c.text)).toEqual(["EVALUATED", "UNSUPPORTED · UNKNOWN"]);
    expect(l.summary).toContain("4 windows recorded, 2 evaluated, 2 UNKNOWN");
    expect(l.summary).not.toMatch(/expected|healthy|\bOK\b/i);
  });

  it("titles an unparsed window with the limit in force for both stored reason words, and keeps the word without a number when the server sends none", () => {
    const sentence = "more than 3 % of the window's lines could not be read";
    const t = build([], coverage({ windows: [
      { ...window(TODAY, "UNPARSED_HIGH"), reason: "UNPARSED_OVER_5_PERCENT", reason_sentence: sentence },
      { ...window(TODAY, "UNPARSED_HIGH"), reason: "UNPARSED_OVER_LIMIT", reason_sentence: sentence },
      { ...window(TODAY, "UNPARSED_HIGH"), reason: "CHUNK_UNREADABLE", reason_sentence: null },
    ] }));
    const titles = lane(t, TODAY).sources[0].cells.map((c) => c.title);
    expect(titles).toEqual([
      `UNKNOWN: ${sentence}; clock position UNKNOWN`, `UNKNOWN: ${sentence}; clock position UNKNOWN`,
      "UNKNOWN: too many lines could not be read; reason code CHUNK_UNREADABLE; clock position UNKNOWN",
    ]);
    expect(titles.join(" ")).not.toContain("5 %");
  });

  it("titles a NOT_COLLECTED window with its reason sentence, the reason code when the server has none, and today's word for an older server", () => {
    const sentence = "the free-space guard refused to store the run; the cursor did not move, so nothing is lost while the device still holds the bytes";
    const t = build([], coverage({ windows: [
      { ...window(TODAY, "NOT_COLLECTED"), reason: "RUN_STORAGE_REFUSED", reason_sentence: sentence },
      { ...window(TODAY, "NOT_COLLECTED"), reason: "RUN_SOMETHING_NEW", reason_sentence: null },
      window(TODAY, "NOT_COLLECTED"),
    ] }));
    const cells = lane(t, TODAY).sources[0].cells;
    expect(cells.map((c) => c.title)).toEqual([
      `UNKNOWN: ${sentence}; clock position UNKNOWN`,
      "UNKNOWN: the window was not collected; reason code RUN_SOMETHING_NEW; clock position UNKNOWN",
      "UNKNOWN: the window was not collected; clock position UNKNOWN",
    ]);
    // the visible text stays short: the state word, never the sentence
    expect(cells.map((c) => c.text)).toEqual(Array(3).fill("NOT_COLLECTED · UNKNOWN"));
  });

  it("carries the sentence on the stretch title of a window drawn at its clock position", () => {
    const sentence = "a collection gap of kind sequence gap suspected was recorded";
    const t = build([], coverage({ windows: [
      { ...window(TODAY, "GAP"), reason: "GAP_SEQ_GAP_SUSPECTED", reason_sentence: sentence, window_start: "2026-11-24T02:00:00", window_end: "2026-11-24T05:00:00" },
    ] }));
    const stretch = lane(t, TODAY).sources[0].stretches[0];
    expect(stretch.title).toContain(`UNKNOWN: ${sentence}; window `);
    expect(stretch.text).toBe("GAP · UNKNOWN");
  });

  it("counts what it cannot draw: unreadable times and days outside the seven", () => {
    const cov = coverage({ windows: [window("2026-11-10", "EVALUATED")], boot_anchors: [{ at: "not a time", day: "x" }, { at: "2026-11-01T01:00:00", day: "2026-11-01" }] });
    const t = build([finding({ window_start: "garbage" }), finding({ finding_id: "d".repeat(32), window_start: "2026-11-02T01:00:00", window_end: "2026-11-02T02:00:00" })], cov);
    expect(t.unplaced).toBe(2);
    expect(t.outside).toBe(3);
  });

  it("says whether the server reported boot anchors at all, and passes the sentence and the cap flag through", () => {
    expect(build([], coverage()).bootsReported).toBe(false);
    const t = build([], coverage({ boot_anchors: [], boot_anchors_counts: "kern.boot anchors seen", boot_anchors_truncated: true }));
    expect(t.bootsReported).toBe(true);
    expect(t.bootsCounts).toBe("kern.boot anchors seen");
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

  it("splits analysed sources from sources whose every window of the day is UNSUPPORTED", () => {
    const t = build([], coverage({ windows: [
      window(TODAY, "EVALUATED"), window(TODAY, "UNSUPPORTED", "cp_cpd_elg"), window(TODAY, "UNSUPPORTED", "cp_audit"), window(TODAY, "GAP", "cp_audit"),
    ] }));
    const l = lane(t, TODAY);
    expect(l.analysedSources.map((s) => s.sourceKey)).toEqual(["cp_messages", "cp_audit"]);
    expect(l.unsupportedSources.map((s) => s.sourceKey)).toEqual(["cp_cpd_elg"]);
    expect(l.sources).toHaveLength(3);
    expect(l.windowsEvaluated).toBe(1);
  });

  describe("window clock position (design section 9, amendment 2026-12-13)", () => {
    const spanned = (day: string, state: string, start: string | null, end: string | null, source = "cp_messages", job = "job") =>
      ({ ...window(day, state, source), job_id: job, window_start: start, window_end: end });

    it("places a window inside a day at the fractions of its stored line span, with the device-local title", () => {
      const t = build([], coverage({ windows: [spanned(TODAY, "EVALUATED", "2026-11-24T06:00:00", "2026-11-24T12:00:00")] }));
      const src = lane(t, TODAY).sources[0];
      expect(src.cells).toEqual([]);
      expect(src.stretches).toHaveLength(1);
      const st = src.stretches[0];
      expect(st.startPct).toBeCloseTo(25, 6);
      expect(st.widthPct).toBeCloseTo(25, 6);
      expect(st.continuesBefore).toBe(false);
      expect(st.continuesAfter).toBe(false);
      expect(st.text).toBe("EVALUATED");
      expect(st.title).toContain("window 06:00 to 12:00 (device-local), first to last stored line");
      expect(src.stretchRows).toBe(1);
    });

    it("draws a window across midnight on both days, clipped, and names the other day in the title", () => {
      const t = build([], coverage({ windows: [spanned("2026-11-23", "GAP", "2026-11-23T22:00:00", "2026-11-24T03:00:00")] }));
      const before = lane(t, "2026-11-23").sources[0].stretches[0];
      expect(before.startPct).toBeCloseTo((22 / 24) * 100, 6);
      expect(before.startPct + before.widthPct).toBeCloseTo(100, 6);
      expect(before.continuesAfter).toBe(true);
      expect(before.continuesBefore).toBe(false);
      expect(before.text).toBe("GAP · UNKNOWN");
      expect(before.title).toContain("window 22:00 to 2026-11-24 03:00 (device-local), first to last stored line");
      const after = lane(t, TODAY).sources[0].stretches[0];
      expect(after.startPct).toBe(0);
      expect(after.widthPct).toBeCloseTo((3 / 24) * 100, 6);
      expect(after.continuesBefore).toBe(true);
      expect(after.title).toContain("window 2026-11-23 22:00 to 03:00");
      expect(after.title).toContain("window of 2026-11-23");
      expect(lane(t, TODAY).hasCoverage).toBe(false); // the day's own coverage is still by window_day
      expect(lane(t, "2026-11-23").windowsTotal).toBe(1);
    });

    it("keeps a window with a null span, a missing span or a malformed time as a cell of its day, never on the axis", () => {
      const t = build([], coverage({ windows: [
        spanned(TODAY, "GAP", null, null, "cp_messages", "j1"),
        window(TODAY, "EVALUATED", "cp_messages"), // an older server: the keys are absent
        spanned(TODAY, "EVALUATED", "garbage", "2026-11-24T05:00:00", "cp_messages", "j3"),
        spanned(TODAY, "EVALUATED", "2026-11-24T09:00:00", "2026-11-24T08:00:00", "cp_messages", "j4"), // backwards
        spanned(TODAY, "EVALUATED", "2026-11-24T09:00:00", null, "cp_messages", "j5"), // half a span
      ] }));
      const src = lane(t, TODAY).sources[0];
      expect(src.stretches).toEqual([]);
      expect(src.stretchRows).toBe(0);
      expect(src.cells).toHaveLength(5);
      expect(src.cells[0].text).toBe("GAP · UNKNOWN");
      for (const c of src.cells) expect(c.title).toContain("clock position UNKNOWN");
      expect(t.unplaced).toBe(0);
      expect(windowSpan({ window_start: "garbage", window_end: "2026-11-24T05:00:00" })).toBeNull();
      expect(windowSpan({ window_start: null, window_end: null })).toBeNull();
    });

    it("gives one sub-row per source in the answer's order and stacks overlapping stretches of one source", () => {
      const t = build([], coverage({ windows: [
        spanned(TODAY, "EVALUATED", "2026-11-24T01:00:00", "2026-11-24T05:00:00", "cp_fwd_elg", "j1"),
        spanned(TODAY, "EVALUATED", "2026-11-24T02:00:00", "2026-11-24T04:00:00", "cp_messages", "j2"),
        spanned(TODAY, "EVALUATED", "2026-11-24T04:00:00", "2026-11-24T06:00:00", "cp_fwd_elg", "j3"),
        spanned(TODAY, "EVALUATED", "2026-11-24T08:00:00", "2026-11-24T09:00:00", "cp_fwd_elg", "j4"),
      ] }));
      const l = lane(t, TODAY);
      expect(l.sources.map((s) => s.sourceKey)).toEqual(["cp_fwd_elg", "cp_messages"]);
      expect(l.sources[0].stretches.map((s) => s.row)).toEqual([0, 1, 0]);
      expect(l.sources[0].stretchRows).toBe(2);
      expect(l.sources[1].stretchRows).toBe(1);
    });

    it("shows a window whose lines lie on another drawn day as a cell on its own day, and one outside the seven days as a cell too", () => {
      const t = build([], coverage({ windows: [
        spanned(TODAY, "EVALUATED", "2026-11-23T10:00:00", "2026-11-23T11:00:00", "cp_messages", "j1"),
        spanned(TODAY, "EVALUATED", "2026-10-01T10:00:00", "2026-10-01T11:00:00", "cp_fwd_elg", "j2"),
      ] }));
      const l = lane(t, TODAY);
      expect(l.sources[0].cells[0].text).toBe("EVALUATED · clock position on 2026-11-23");
      expect(lane(t, "2026-11-23").sources[0].stretches).toHaveLength(1);
      expect(l.sources[1].cells[0].text).toBe("EVALUATED · clock position outside the drawn days");
      expect(l.windowsTotal).toBe(2);
    });

    it("never reads a processing time: only window_start and window_end place a window", () => {
      const w = { ...window(TODAY, "EVALUATED"), evaluated_at: "2026-11-24T10:00:00", collected_at: "2026-11-24T10:00:00" };
      const t = build([], coverage({ windows: [w] }));
      expect(lane(t, TODAY).sources[0].stretches).toEqual([]);
      expect(lane(t, TODAY).sources[0].cells).toHaveLength(1);
    });
  });

  describe("scenario card names", () => {
    const FA = "a".repeat(32);
    const FB = "b".repeat(32);
    const FC = "c".repeat(32);
    const card = (over: Partial<LogScenarioCard> = {}): LogScenarioCard => ({
      card_id: "card.memory.dimm", name: "card.memory.dimm", device_id: "FW-TANGO-04", window_day: TODAY, state: "RAISED", severity: "ATTENTION",
      severity_rule: "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: [], evidence: [], action_text: null, finding_ids: [FA],
      review_state: "OPEN", reason: null, ...over,
    });
    const withCards = (findings: LogFinding[], cards: LogScenarioCard[], complete?: boolean) =>
      buildTimeline(findings, coverage(), findingTitle, TODAY, cardNamesByFinding(cards, complete));

    it("names the bars of a RAISED card's finding ids in the label and the title, and leaves other bars alone", () => {
      const t = withCards([finding({ finding_id: FA }), finding({ finding_id: FB, window_start: "2026-11-24T13:00:00", window_end: "2026-11-24T14:00:00" })], [card()]);
      const [a, b] = lane(t, TODAY).bars;
      expect(a.findingId).toBe(FA);
      expect(a.cardNames).toBe("card.memory.dimm");
      expect(a.label).toBe("hw.edac.ce - card.memory.dimm");
      expect(a.title).toBe("ATTENTION hw.edac.ce, 06:00 to 12:00 - feeds card card.memory.dimm");
      expect(b.cardNames).toBeUndefined();
      expect(b.label).toBe("hw.edac.ce");
      expect(b.title).toBe("ATTENTION hw.edac.ce, 13:00 to 14:00");
    });

    it("names both cards of a finding that feeds two, joined with a plus", () => {
      const t = withCards([finding({ finding_id: FA })], [card({ card_id: "card.memory.dimm", name: "card.memory.dimm" }), card({ card_id: "card.disk", name: "card.disk" })]);
      const bar = lane(t, TODAY).bars[0];
      expect(bar.cardNames).toBe("card.memory.dimm + card.disk");
      expect(bar.label).toBe("hw.edac.ce - card.memory.dimm + card.disk");
    });

    it("names nothing for a NOT_EVALUATED card", () => {
      const t = withCards([finding({ finding_id: FA })], [card({ state: "NOT_EVALUATED", severity: null, reason: "GAP" })]);
      const l = lane(t, TODAY);
      expect(l.bars[0].cardNames).toBeUndefined();
      expect(l.cards).toBeUndefined();
    });

    it("keeps a card of another day off this lane", () => {
      const f = finding({ finding_id: FA, window_day: "2026-11-23", window_start: "2026-11-23T06:00:00", window_end: "2026-11-23T07:00:00" });
      const t = withCards([f], [card({ window_day: "2026-11-23" })]);
      expect(lane(t, "2026-11-23").cards?.map((c) => c.cardId)).toEqual(["card.memory.dimm"]);
      expect(lane(t, TODAY).cards).toBeUndefined();
    });

    it("draws no chip when none of the card's findings is drawn on the lane", () => {
      const t = withCards([finding({ finding_id: FB })], [card({ finding_ids: [FA] })]);
      expect(lane(t, TODAY).cards).toBeUndefined();
      expect(lane(t, TODAY).bars[0].cardNames).toBeUndefined();
    });

    it("orders the chips CRITICAL, ATTENTION, INFO, UNKNOWN, then card id, one chip per card", () => {
      const ids = ["card.z", "card.a", "card.b", "card.c"];
      const cards = [
        card({ card_id: "card.z", name: "card.z", severity: null, finding_ids: [FA, FB] }),
        card({ card_id: "card.a", name: "card.a", severity: "INFO", finding_ids: [FA, FB] }),
        card({ card_id: "card.c", name: "card.c", severity: "CRITICAL", finding_ids: [FA] }),
        card({ card_id: "card.b", name: "card.b", severity: "ATTENTION", finding_ids: [FB], review_state: "SUPPRESSED" }),
      ];
      const t = withCards([finding({ finding_id: FA }), finding({ finding_id: FB })], cards);
      const chips = lane(t, TODAY).cards!;
      expect(chips.map((c) => c.cardId)).toEqual(["card.c", "card.b", "card.a", "card.z"]);
      expect(new Set(ids).size).toBe(chips.length);
      expect(chips.map((c) => c.text)).toEqual(["card.c CRITICAL", "card.b ATTENTION · suppressed", "card.a INFO", "card.z UNKNOWN"]);
      expect(chips[1].suppressed).toBe(true);
    });

    it("returns what it returned before when the parameter is not given", () => {
      const t = build([finding({ finding_id: FA })], coverage());
      const bar = lane(t, TODAY).bars[0];
      expect(bar.title).toBe("ATTENTION hw.edac.ce, 06:00 to 12:00");
      expect(bar.label).toBe("hw.edac.ce");
      expect(bar).not.toHaveProperty("cardNames");
      expect(lane(t, TODAY)).not.toHaveProperty("cards");
    });

    it("reads an absent cards list as nothing to say, and an incomplete read only when cards are present", () => {
      expect(cardNamesByFinding(undefined, false).incomplete).toBe(false);
      expect(cardNamesByFinding([], false).incomplete).toBe(true);
      expect(cardNamesByFinding([card()], true).incomplete).toBe(false);
      expect(cardNamesByFinding([card()], undefined).incomplete).toBe(false);
      expect(cardNamesByFinding([card({ finding_ids: [FA, FC] })], true).byFinding.get(FC)?.[0].name).toBe("card.memory.dimm");
    });
  });
});
