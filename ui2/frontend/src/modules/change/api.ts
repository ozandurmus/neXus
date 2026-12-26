/**
 * Change: this module's API client (ui2/MODULE_MAP.yaml). One read so far: a pasted list of rule UIDs or names finds its
 * policy (docs/design/RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3). Nothing here writes to a manager or a device;
 * adminApi.ts re-exports this file.
 */
import { call } from "../../auth/apiClient";

export type RuleLineKind = "UID" | "NAME" | "NUMBER";
export type RuleLineResult = "FOUND" | "FOUND_IN_SEVERAL" | "NOT_FOUND" | "DUPLICATE_LINE" | "NUMBER_NEEDS_POLICY";

/** A policy that shows a matching rule; `number` is its position in that policy, when the policy's own view is stored. */
export interface RuleListPlace {
  readonly candidateId: string; readonly policyId: string; readonly policy: string; readonly section: string | null;
  readonly number: number | null; readonly collectedAt: string; readonly complete: boolean | null; readonly delivery: string;
}

export interface RuleListMatch {
  readonly vendor: "CP" | "PAN"; readonly managerId: string; readonly manager: string; readonly container: string;
  readonly candidateId: string; readonly policy: string; readonly section: string | null; readonly number: number | null;
  readonly uid: string | null; readonly name: string | null; readonly enabled: boolean | null; readonly action: string | null;
  readonly rulebase: string; readonly collectedAt: string; readonly policies: readonly RuleListPlace[];
}

export interface RuleListLine {
  readonly line: number; readonly kind: RuleLineKind; readonly text: string | null; readonly result: RuleLineResult;
  readonly duplicateOf: number | null; readonly matches: readonly RuleListMatch[];
}

export interface RuleListCandidate {
  readonly candidateId: string; readonly policyId: string | null; readonly vendor: "CP" | "PAN"; readonly managerId: string;
  readonly manager: string; readonly container: string; readonly policy: string; readonly lineCount: number;
  readonly complete: boolean | null; readonly delivery: string;
}

export interface RuleListAnswer {
  readonly counts: Readonly<Record<"lines" | RuleLineResult, number>>;
  readonly proposed: string | null; readonly chosen: string | null;
  readonly candidates: readonly RuleListCandidate[]; readonly lines: readonly RuleListLine[];
  readonly searched: {
    readonly policies: number; readonly rules: number; readonly incompletePolicies: number;
    readonly incomplete: readonly string[]; readonly incompleteMore: number; readonly notDeliveredPolicies: number;
    readonly oldestCollectedAt: string | null; readonly newestCollectedAt: string | null;
  };
}

export const resolveRuleList = (lines: readonly string[], candidateId?: string) =>
  call<RuleListAnswer>("/api/v2/change/rule-lists/resolve", "POST", { lines, candidateId: candidateId ?? null });
