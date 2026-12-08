import { describe, expect, it } from "vitest";

import {
  ageWords, countsLine, failedReadsNote, isStale, moreWords, policyLink, readWords, sectionLineWord, thresholdWords, DETECTED_BETWEEN_COLLECTIONS,
} from "../src/product-modules/policy/changeFeedConfigModel";
import { loadErrorText } from "../e2e/safety";

const NOW = Date.parse("2026-12-01T09:00:00Z");
const hoursAgo = (h: number) => new Date(NOW - h * 3600_000).toISOString();

describe("changeFeedConfigModel", () => {
  it("says an age as the age of the evidence, and UNKNOWN for what it cannot read", () => {
    expect(ageWords(hoursAgo(0.01), NOW)).toBe("just now");
    expect(ageWords(hoursAgo(0.5), NOW)).toBe("30 min ago");
    expect(ageWords(hoursAgo(5), NOW)).toBe("5 h ago");
    expect(ageWords(hoursAgo(71), NOW)).toBe("71 h ago");
    expect(ageWords(hoursAgo(96), NOW)).toBe("4 days ago");
    expect(ageWords(null, NOW)).toBe("UNKNOWN");
    expect(ageWords("not a time", NOW)).toBe("UNKNOWN");
    expect(ageWords(hoursAgo(-5), NOW)).toBe("UNKNOWN"); // a read in the future is not "0 minutes ago"
  });

  it("shows the staleness threshold in the sentence and flags a read older than it", () => {
    expect(thresholdWords(48)).toBe("2 days");
    expect(thresholdWords(24)).toBe("1 day");
    expect(thresholdWords(36)).toBe("36 h");
    expect(isStale(hoursAgo(47), NOW, 48)).toBe(false);
    expect(isStale(hoursAgo(49), NOW, 48)).toBe(true);
    expect(isStale(null, NOW, 48)).toBe(false);
    const fresh = readWords({ state: "READ", newest_read_at: hoursAgo(1) }, NOW);
    expect(fresh).toEqual({ text: "read 1 h ago", flag: null, tone: "neutral" });
    const stale = readWords({ state: "READ", newest_read_at: hoursAgo(50) }, NOW);
    expect(stale.text).toBe("read 50 h ago");
    expect(stale.flag).toBe("changes since may be missing: the newest read is older than 2 days");
    expect(stale.tone).toBe("warn");
  });

  it("names a failed last read with the older good read, and a device never read", () => {
    const failed = readWords({ state: "LAST_READ_FAILED", newest_read_at: hoursAgo(96) }, NOW);
    expect(failed.text).toBe("last collection failed; newest good read 4 days ago");
    expect(failed.tone).toBe("bad");
    expect(failed.flag).toContain("changes since may be missing");
    const never = readWords({ state: "NEVER_READ", newest_read_at: null }, NOW);
    expect(never.text).toBe("never read");
    expect(never.tone).toBe("unknown");
    expect(never.flag).toContain("changes may be missing");
    // an unrecognised state stays unknown, never ok
    expect(readWords({ state: "SOMETHING" as never, newest_read_at: hoursAgo(1) }, NOW).tone).toBe("unknown");
  });

  it("says what each count counts, how failed reads that could not be looked up read, and +N more", () => {
    expect(countsLine({ read: 3, last_read_failed: 1, never_read: 2, stale: 2 }, 6, 48))
      .toBe("6 devices: 3 with a good last read, 1 with a failed last collection, 2 never read; 2 with a newest read older than 2 days");
    expect(countsLine(null, 1, 48)).toBe("1 device; the per-device read state is UNKNOWN");
    expect(failedReadsNote("UNAVAILABLE")).toContain("UNKNOWN");
    expect(failedReadsNote("CAPPED")).toContain("capped");
    expect(failedReadsNote("OK")).toBeNull();
    expect(moreWords(0)).toBeNull();
    expect(moreWords(6)).toBe("+6 more");
  });

  it("opens the rule in Policy > Changes when the event carries a rule id, else the policy", () => {
    expect(policyLink({ policy_id: "p 1", rule_id: "r/1" })).toEqual({ href: "?screen=policy&policy_id=p%201&rule=r%2F1", word: "Rule history" });
    expect(policyLink({ policy_id: "p1", rule_id: null })).toEqual({ href: "?screen=policy&policy_id=p1", word: "Policy history" });
    expect(policyLink({ policy_id: "p1", rule_id: "null" })).toEqual({ href: "?screen=policy&policy_id=p1", word: "Policy history" });
    expect(policyLink({ policy_id: null, rule_id: "r1" })).toBeNull();
  });

  it("names the direction of a section line and keeps the detected-between-collections sentence honest", () => {
    expect(sectionLineWord("+")).toBe("added");
    expect(sectionLineWord("-")).toBe("removed");
    expect(sectionLineWord(" ")).toBe("changed");
    expect(DETECTED_BETWEEN_COLLECTIONS).toContain("Detected between two collections");
    expect(DETECTED_BETWEEN_COLLECTIONS).toContain("not when it was changed");
    expect(DETECTED_BETWEEN_COLLECTIONS).toContain("no actor is stored");
  });

  it("never words anything the e2e loadErrorText guard treats as a load error", () => {
    const states = ["READ", "LAST_READ_FAILED", "NEVER_READ", "SOMETHING"] as const;
    for (const state of states) for (const h of [1, 50, 96]) {
      const w = readWords({ state: state as never, newest_read_at: state === "NEVER_READ" ? null : hoursAgo(h) }, NOW);
      expect(w.text).not.toMatch(loadErrorText);
      expect(w.flag ?? "").not.toMatch(loadErrorText);
    }
    expect(countsLine({ read: 3, last_read_failed: 1, never_read: 2, stale: 2 }, 6, 48)).not.toMatch(loadErrorText);
    expect(countsLine(null, 1, 48)).not.toMatch(loadErrorText);
    for (const fr of ["UNAVAILABLE", "CAPPED", "OK", undefined]) expect(failedReadsNote(fr) ?? "").not.toMatch(loadErrorText);
  });
});
