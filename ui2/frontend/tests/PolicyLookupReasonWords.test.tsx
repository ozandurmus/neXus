import { render, screen, fireEvent, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LOOKUP_REASON_WORDS, lookupReasonWords } from "../src/product-modules/policy/policyLookupReasonWords";
import { PolicyLookupTab, formatLookupReason } from "../src/product-modules/policy/PolicyLookupTab";
import type { PolicyLookupResult, PolicyMetadata } from "../src/auth/adminApi";

// Engine phrases of PolicyLookup.REASONS and the rule-level Unknown texts of PolicyNormalization that the table must cover.
const COVERED_PHRASES = [
  "implicit cleanup action not collected",
  "no rule matched; the end of the layer drops it",
  "no rule matched; the end of the layer accepts it",
  "no rule matched; intrazone-default applies (allow by default, override not collected)",
  "no rule matched; interzone-default applies (deny by default, override not collected)",
  "no rule matched; implicit deny of the access list",
  "no access list applies; higher to lower security level is allowed by default",
  "no access list applies; security-level default unproven",
  "interface or security level not in the policy",
  "access list results",
  "no rule matched; implicit deny",
  "no rule matched; zone intrazone setting not evaluated",
  "FGT_VIP_PRIORITY_UNPROVEN",
  "FGT_MATCH_VIP_UNPROVEN",
  "FGT_VIP_EXTIP_MAPPED_AGREE",
  "FGT_VIP_EXTIP_MAPPED_UNPROVEN",
  "multiple ordered layers not evaluated",
  "ordered layer results",
  "earlier rule could match",
  "every rule that could match allows",
  "partial query coverage",
  "analysis budget",
  "snapshot collection incomplete",
  "unsupported evaluation scope",
  "zone or target required",
  "target context unproven",
  "application constraint",
  "unsupported rule constraint",
  "time or content constraint",
  "user or category constraint",
  "unresolved install-on selector",
  "install-on evidence not collected",
  "zone evidence not collected",
  "zone membership not evaluated",
  "enabled state is unknown",
  "non-terminal or unknown action",
  "unresolved object",
  "dynamic or unsupported object type",
  "negated selector",
  "missing selector",
  "empty or dynamic group",
  "group cycle or depth limit",
  "time evidence not collected",
  "access-role or identity constraint",
  "gateway object address list not marked complete",
];
// Proven defaults, denials, read layer settings and "every possible rule allows": the only entries whose sentence may say a verdict word.
const VERDICT_WORD_OK = new Set([
  "no rule matched; implicit deny of the access list",
  "no access list applies; higher to lower security level is allowed by default",
  "no rule matched; the end of the layer drops it",
  "no rule matched; the end of the layer accepts it",
  "no rule matched; implicit deny",
  "every rule that could match allows",
]);

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("Policy lookup reason words", () => {
  it("caps the table at 45 entries and gives each a non-empty sentence of at least 8 words", () => {
    const keys = Object.keys(LOOKUP_REASON_WORDS);
    expect(keys.length).toBeLessThanOrEqual(45);
    for (const key of keys) {
      expect(key.trim(), key).not.toBe("");
      const sentence = LOOKUP_REASON_WORDS[key];
      expect(sentence.trim().split(/\s+/).length, key).toBeGreaterThanOrEqual(8);
    }
  });

  it("covers the engine phrases of the lookup", () => {
    for (const phrase of COVERED_PHRASES) expect(LOOKUP_REASON_WORDS[phrase], phrase).toBeTruthy();
  });

  it("prints a reason the table does not know as received, never empty and never OK", () => {
    for (const unknown of ["something the engine will say tomorrow", "first matching rule", "constructor", "toString"]) {
      expect(lookupReasonWords(unknown)).toBe(unknown);
      expect(formatLookupReason(unknown, "ASA")).toBe(unknown);
    }
    expect(lookupReasonWords(undefined)).toBe("");
    expect(formatLookupReason("")).toBe("");
  });

  it("keeps the present wording of the two FortiGate tokens", () => {
    expect(formatLookupReason("FGT_VIP_PRIORITY_UNPROVEN")).toBe(
      "VIP priority unproven (FGT_VIP_PRIORITY_UNPROVEN): a later VIP policy may take precedence over an earlier ordinary rule");
    expect(formatLookupReason("FGT_MATCH_VIP_UNPROVEN")).toBe(
      "VIP destination match unproven (FGT_MATCH_VIP_UNPROVEN): a deny rule with match-vip could match the mapped destination");
  });

  it("words the two A0-FG-19 readings tokens", () => {
    expect(formatLookupReason("FGT_VIP_EXTIP_MAPPED_AGREE")).toMatch(/^VIP external and mapped address agree \(FGT_VIP_EXTIP_MAPPED_AGREE\):/);
    expect(formatLookupReason("FGT_VIP_EXTIP_MAPPED_UNPROVEN")).toMatch(/^VIP external and mapped address differ \(FGT_VIP_EXTIP_MAPPED_UNPROVEN\):.*none is proven$/);
  });

  it("keeps the raw phrase in parentheses after the sentence", () => {
    for (const phrase of COVERED_PHRASES) expect(lookupReasonWords(phrase), phrase).toContain(`(${phrase})`);
  });

  it("never reads an UNKNOWN reason as a verdict word unless it is a proven default", () => {
    for (const [key, sentence] of Object.entries(LOOKUP_REASON_WORDS)) {
      if (VERDICT_WORD_OK.has(key)) continue;
      expect(sentence, key).not.toMatch(/\b(allowed|denied|permitted|OK)\b/i);
    }
    expect(LOOKUP_REASON_WORDS["no access list applies; security-level default unproven"]).not.toMatch(/\ballowed\b/i);
    expect(LOOKUP_REASON_WORDS["no access list applies; higher to lower security level is allowed by default"]).toMatch(/proven|default/i);
  });

  it("says which kind each Check Point, ASA and FortiGate gap is, and names a vendor's own field", () => {
    expect(lookupReasonWords("install-on evidence not collected")).toMatch(/^Collection gap:/);
    expect(lookupReasonWords("time or content constraint")).toMatch(/^Engine limit:/);
    expect(lookupReasonWords("no rule matched; implicit deny")).toMatch(/^Policy fact:/);
    expect(lookupReasonWords("zone or target required", "ASA")).toMatch(/interface/);
    expect(lookupReasonWords("zone or target required", "CP")).toMatch(/install-on target/);
    expect(lookupReasonWords("zone or target required", "PAN")).toMatch(/zone/);
    expect(lookupReasonWords("zone or target required")).toMatch(/zone or an install-on target/);
  });
});

const policy: PolicyMetadata = {
  id: "cp-1", sourceId: "mgr-cp-1", sourceName: "MGR-CHARLIE-01", vendor: "CP", containerId: "dom-charlie", containerName: "DOM-CHARLIE",
  name: "POL-CP-CHARLIE", collectedAt: "2026-11-24T12:00:00Z", artefactRef: "art-cp-1", targets: [],
};

describe("Lookup result with an undecidable rule", () => {
  it("shows the sentence of the rule's reason and of the decision's reason, with the raw phrase after it", async () => {
    const result: PolicyLookupResult = {
      policyId: "cp-1", collectedAt: policy.collectedAt, verdict: "UNKNOWN", lookupReason: "earlier rule could match", decidingRule: null,
      undecidableRules: [{ ruleId: "r1", number: 3, name: "RULE-ALPHA", sectionId: "s1", sectionName: "SECTION-A", action: "Accept", lookupReason: "time or content constraint" }],
      query: { querySource: "192.0.2.10", queryDestination: "198.51.100.20", queryService: "tcp/443" }, parts: [],
      limitations: "Policy intent only. NAT, routing and anti-spoofing are not evaluated; IPv6 is unsupported.",
    };
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) =>
      String(input) === "/session/status" ? new Response("{}", { status: 200 }) : new Response(JSON.stringify(result), { status: 200 })));
    render(<PolicyLookupTab policies={[policy]} policy="cp-1" selectPolicy={() => {}} openRule={() => {}} />);
    fireEvent.change(screen.getByLabelText(/^Source\s*\*?$/), { target: { value: "192.0.2.10" } });
    fireEvent.change(screen.getByLabelText(/^Destination\s*\*?$/), { target: { value: "198.51.100.20" } });
    fireEvent.click(screen.getByRole("button", { name: /Look up policy intent/ }));
    const box = await screen.findByLabelText("Lookup result 1");
    const decisionLine = within(box).getByText(/An earlier rule could match the flow and could not be ruled out/);
    expect(decisionLine).toHaveTextContent(/\(earlier rule could match\)$/);
    expect(within(decisionLine).getByText("earlier rule could match")).toBeInTheDocument();
    const ruleLine = within(box).getByText(/UNKNOWN: rule 3 could match/);
    expect(ruleLine).toHaveTextContent(/could match \(Engine limit: a rule is limited by a time window or content inspection.*\(time or content constraint\)\)/);
    expect(within(ruleLine).getByText("time or content constraint")).toBeInTheDocument();
    expect(box.textContent).not.toMatch(/\bAllowed\b|\bALLOWED\b/);
  });
});
