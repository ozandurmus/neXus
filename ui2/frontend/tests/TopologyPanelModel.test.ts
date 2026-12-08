import { describe, expect, it } from "vitest";
import type { TopologyConflictView, TopologyOverrideView } from "../src/auth/adminApi";
import {
  endLabel, groupConflicts, headerModel, resolutionWord, splitOverrides, topologyReadable,
} from "../src/product-modules/policy/pathanalysis/topologyPanelModel";
import { overrideStatusSentence, revokeFailureWord, UNKNOWN_KIND_WORDS } from "../src/product-modules/policy/pathanalysis/topologyPanelWords";

const conflict = (id: string, kind: string, resolution = "OPEN"): TopologyConflictView =>
  ({ conflict_id: id, conflict_kind: kind, resolution, device_id: "dev-1", network: "192.0.2.0/24" });
const override = (id: string, status: string, extra: Partial<TopologyOverrideView> = {}): TopologyOverrideView =>
  ({ override_id: id, override_action: "FORCE_LINK", override_status: status, ...extra });

describe("groupConflicts", () => {
  it("groups by kind in the guide's order, counts open and overridden, and caps rows with the rest counted", () => {
    const list = [
      ...Array.from({ length: 26 }, (_, i) => conflict(`c-${i}`, "DUPLICATE_PRIVATE_PREFIX", i === 0 ? "OVERRIDDEN" : "OPEN")),
      conflict("h-1", "HA_ROUTE_DRIFT"), conflict("x-1", "BRAND_NEW_KIND"),
    ];
    const groups = groupConflicts(list);
    expect(groups.map((g) => g.kind)).toEqual(["DUPLICATE_PRIVATE_PREFIX", "HA_ROUTE_DRIFT", "BRAND_NEW_KIND"]);
    expect(groups[0]).toMatchObject({ total: 26, open: 25, overridden: 1, more: 1, known: true });
    expect(groups[0].rows).toHaveLength(25);
    expect(groups[2]).toMatchObject({ known: false, description: UNKNOWN_KIND_WORDS, more: 0 });
  });
  it("an empty list gives no groups", () => { expect(groupConflicts([])).toEqual([]); });
});

describe("resolutionWord", () => {
  it("never words an OPEN or unknown resolution as resolved", () => {
    expect(resolutionWord("OPEN")).toBe("OPEN");
    expect(resolutionWord(undefined)).toBe("OPEN");
    expect(resolutionWord("SOMETHING")).toBe("SOMETHING (not resolved)");
    expect(resolutionWord("OVERRIDDEN")).toBe("resolved by an override in this build");
  });
});

describe("splitOverrides", () => {
  it("separates revoked overrides and caps each list at 50", () => {
    const list = [
      ...Array.from({ length: 52 }, (_, i) => override(`ovr-${i}`, "APPLIED")),
      override("rev-1", "REVOKED", { revoked_at: "2026-12-01T00:00:00Z" }),
      override("rev-2", "APPLIED", { revoked_at: "2026-12-01T00:00:00Z" }),
    ];
    const s = splitOverrides(list);
    expect(s.active).toHaveLength(50);
    expect(s.activeMore).toBe(2);
    expect(s.revoked.map((o) => o.override_id)).toEqual(["rev-1", "rev-2"]);
    expect(s.revokedMore).toBe(0);
  });
});

describe("headerModel", () => {
  const now = new Date("2026-12-05T12:00:00Z");
  it("built: age of the evidence, newer-build flag and counts that name what they count", () => {
    const h = headerModel({ status: "BUILT", built_at: "2026-12-05T08:00:00Z", held_is_latest: false, counts: { conflicts: 1, overrides_applied: 2, overrides_unmatched: 0 } }, now);
    expect(h).toMatchObject({ built: true, evidenceAge: "4 h ago", newerBuildExists: true });
    expect(h.countLines).toEqual(["1 conflict in the held topology", "2 overrides applied, 0 unmatched"]);
  });
  it("not built: no age and no counts", () => {
    const h = headerModel({ status: "NOT_BUILT", counts: { conflicts: 9 } }, now);
    expect(h).toMatchObject({ built: false, evidenceAge: null, builtAt: null, newerBuildExists: false, countLines: [] });
  });
  it("a missing count is UNKNOWN, never zero", () => {
    expect(headerModel({ status: "BUILT", built_at: "2026-12-05T08:00:00Z", counts: { overrides_applied: 3 } }, now).countLines)
      .toEqual(["3 overrides applied, UNKNOWN unmatched"]);
  });
});

describe("topologyReadable and words", () => {
  it("accepts NOT_BUILT and BUILT with conflicts only", () => {
    expect(topologyReadable({ status: "NOT_BUILT" })).toBe(true);
    expect(topologyReadable({ status: "BUILT", conflicts: [] })).toBe(true);
    expect(topologyReadable({ status: "BUILT" })).toBe(false);
    expect(topologyReadable({})).toBe(false);
    expect(topologyReadable(null)).toBe(false);
  });
  it("status sentences and revoke refusals", () => {
    expect(overrideStatusSentence("NO_EFFECT")).toBe("The override changes nothing in this build.");
    expect(overrideStatusSentence("NO_MATCH", "DEVICE_REMOVED")).toContain("DEVICE_REMOVED");
    expect(overrideStatusSentence("NO_MATCH", "DEVICE_REMOVED")).toContain("re-create it against the current inventory");
    expect(overrideStatusSentence("PENDING_REBUILD")).toContain("until it is rebuilt");
    expect(overrideStatusSentence("ODD")).toContain("no description");
    expect(revokeFailureWord({ status: 401, body: { code: "UNAUTHENTICATED" } })).toContain("not signed in");
    expect(revokeFailureWord({ status: 403, body: { code: "WRONG_ROLE" } })).toContain("Security Administrator");
    expect(revokeFailureWord({ status: 409, body: { code: "OVERRIDE_ALREADY_REVOKED" } })).toContain("OVERRIDE_ALREADY_REVOKED");
    expect(revokeFailureWord({ status: 500, body: {} })).toContain("(UNKNOWN)");
  });
  it("endLabel prints present parts only", () => {
    expect(endLabel({ device_id: "dev-1", context: "vrf-a", interface_name: "eth1" })).toBe("dev-1 · context vrf-a · interface eth1");
    expect(endLabel(null)).toBe("UNKNOWN");
  });
});
