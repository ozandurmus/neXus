import { describe, expect, it } from "vitest";
import {
  FEED_LIMIT, badgeLabel, isCapped, kindWords, markFailureWord, markedWords, pathSummary, relativeAge, unreadRows,
} from "../src/app-shell/notificationFeedModel";
import type { ConfigurationNotificationView } from "../src/modules/platform-shared/api";

function rows(n: number, unread: number): ConfigurationNotificationView[] {
  return Array.from({ length: n }, (_, i) => ({
    notification_id: `ntf-${i}`, device_id: "d", run_id: "r", kind: "configuration_override_detected", summary: "s",
    override_paths: [], created_at: "2026-12-05T10:00:00Z", read_at: i < unread ? null : "2026-12-05T11:00:00Z",
  }));
}

describe("notificationFeedModel", () => {
  it("counts only unread rows and hides the badge at zero", () => {
    expect(unreadRows(rows(5, 2))).toHaveLength(2);
    expect(badgeLabel(rows(5, 0))).toBeNull();
    expect(badgeLabel([])).toBeNull();
    expect(badgeLabel(rows(5, 5))).toBe("5");
    expect(badgeLabel(rows(5, 2))).toBe("2");
  });

  it("prints 50+ only when all 50 loaded rows are unread", () => {
    expect(FEED_LIMIT).toBe(50);
    expect(badgeLabel(rows(50, 50))).toBe("50+");
    expect(badgeLabel(rows(50, 49))).toBe("49");
    expect(isCapped(rows(50, 0))).toBe(true);
    expect(isCapped(rows(49, 0))).toBe(false);
  });

  it("words the kind and prints an unknown kind as served", () => {
    expect(kindWords("configuration_override_detected")).toBe("Configuration override detected");
    expect(kindWords("some_future_kind")).toBe("some_future_kind");
  });

  it("gives the age of the evidence relative to a pinned clock", () => {
    const now = new Date("2026-12-05T12:00:00Z").getTime();
    expect(relativeAge("2026-12-05T11:59:40Z", now)).toBe("just now");
    expect(relativeAge("2026-12-05T12:30:00Z", now)).toBe("just now");
    expect(relativeAge("2026-12-05T11:15:00Z", now)).toBe("45m ago");
    expect(relativeAge("2026-12-05T09:00:00Z", now)).toBe("3h ago");
    expect(relativeAge("2026-12-02T12:00:00Z", now)).toBe("3d ago");
    expect(relativeAge("not a time", now)).toBe("not a time");
  });

  it("names how many paths and prints the first three then +N more", () => {
    expect(pathSummary([])).toEqual({ count: "0 override paths", shown: [], more: null });
    expect(pathSummary(["a"])).toEqual({ count: "1 override path", shown: ["a"], more: null });
    expect(pathSummary(["a", "b", "c"]).more).toBeNull();
    expect(pathSummary(["a", "b", "c", "d", "e", "f"])).toEqual({ count: "6 override paths", shown: ["a", "b", "c"], more: "+3 more" });
  });

  it("words a write result and its failures", () => {
    expect(markedWords({ marked: 2, already_read: 0, unknown: 0 })).toBe("Marked 2 read.");
    expect(markedWords({ marked: 1, already_read: 2, unknown: 1 })).toBe("Marked 1 read, 2 already read, 1 no longer found.");
    expect(markFailureWord({ status: 403, body: { error: "ACTION_REFUSED" } })).toMatch(/Only an Operation Administrator/);
    expect(markFailureWord({ status: 400, body: { error: "WRONG_ROLE" } })).toMatch(/Only an Operation Administrator/);
    expect(markFailureWord({ status: 401, body: {} })).toMatch(/session has ended/);
    expect(markFailureWord({ status: 400, body: { error: "INVALID_REQUEST" } })).toBe("Marking failed (INVALID_REQUEST); nothing was marked.");
    expect(markFailureWord(undefined)).toBe("Marking failed (UNKNOWN); nothing was marked.");
  });
});
