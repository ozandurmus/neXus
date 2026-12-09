import { describe, expect, it } from "vitest";

import {
  buildReasonOptions, matchesViolationFilters, reasonLabel,
} from "../src/product-modules/policy/zonematrix/violationFilters";
import type { SummaryFinding } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Contract amendment 2026-12-09 (gateway object reason): a Check Point gateway or cluster object whose address list is
 * not marked complete reads NOT_EVALUABLE "gateway object address list not marked complete". The sentence is fixed
 * vocabulary; the Violations reason filter offers it as its own option, verbatim, beside the dynamic-object reason.
 * Synthetic names only.
 */
const NEW_REASON = "gateway object address list not marked complete";
const DYNAMIC_REASON = "dynamic or unsupported object type";
const NOW_MS = Date.parse("2026-12-09T09:00:00Z");

const finding = (uid: string, reason: string | null): SummaryFinding => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: uid, inline_parent_path: [], rule_id: `rule-${uid}`, rule_number: 1,
  rule_name: "RULE-ALFA", target_device_ids: ["FW-TANGO-04"], outcome: reason === null ? "VIOLATION" : "NOT_EVALUABLE", reason,
  highest_severity: null, flags: [], covering_rule_id: null, undecided_parts: [], violated_pairs: [],
  first_observed_at: "2026-12-08T06:00:00Z", first_observed_any_version: "2026-12-01T08:00:00Z", last_observed_at: "2026-12-09T07:05:00Z",
  run_id: "run-cp-1", version_id: "v-active", version_number: 4, content_sha256: "0".repeat(64), on_active_version: true,
  policy_staleness: "CURRENT", snapshot_age_seconds: 5400,
} as SummaryFinding);

describe("zone matrix gateway object reason in the Violations filters", () => {
  const findings = [finding("u-1", NEW_REASON), finding("u-2", DYNAMIC_REASON), finding("u-3", NEW_REASON), finding("u-4", null)];

  it("offers the new sentence as its own reason option with its own label", () => {
    const options = buildReasonOptions(findings);
    expect(options).toEqual([
      { value: DYNAMIC_REASON, label: DYNAMIC_REASON },
      { value: NEW_REASON, label: NEW_REASON },
    ]);
    expect(reasonLabel(NEW_REASON)).toBe(NEW_REASON);
    expect(reasonLabel(NEW_REASON)).not.toBe(reasonLabel(DYNAMIC_REASON));
  });

  it("groups by the new reason only and never folds it into the dynamic-object reason", () => {
    const only = (reason: string) => findings
      .filter((f) => matchesViolationFilters(f, new Map(), { reason }, NOW_MS)).map((f) => f.rule_uid);
    expect(only(NEW_REASON)).toEqual(["u-1", "u-3"]);
    expect(only(DYNAMIC_REASON)).toEqual(["u-2"]);
  });
});
