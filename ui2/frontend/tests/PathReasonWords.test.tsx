import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView, buildPathDiagramModel } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { branchEndCode, explain } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED, PATH_ALLOWED_TO_EDGE, bravoHop, tangoHop } from "../src/preview/pathPreviewData";
import type { PathResult } from "../src/auth/adminApi";

/** The codes the engine emits (PathReasons) that the screen printed raw before the words were added. */
const NEW_CODES = [
  "ROUTE_TABLE_EMPTY",
  "EXIT_VIA_VSX_WARP",
  "EXIT_VIA_DEFAULT_ROUTE",
  "SOURCE_IS_UNIT_ADDRESS",
  "DESTINATION_IS_UNIT_ADDRESS",
  "DESTINATION_IN_KNOWN_TOPOLOGY",
  "INGRESS_CANDIDATES_AGREE",
] as const;

/**
 * Every reason `HopNatEvaluator.java` can return (declared at lines 50-72, plus the three it takes from
 * `HopPolicyEvaluator`), minus the ones that had words before this list. A code added to the evaluator without a
 * sentence here is a visible diff on review; vitest cannot read the Java constants, so there is no cross-language guard.
 */
const HOP_NAT_CODES = [
  "NAT_NOT_COLLECTED",
  "NAT_COLLECTION_INCOMPLETE",
  "NAT_ORDER_UNPROVEN",
  "NAT_EARLIER_RULE_UNRESOLVED",
  "NAT_AUTOMATIC_PAIR",
  "NAT_ANALYSIS_BUDGET",
  "NAT_UNSUPPORTED_VENDOR",
  "NAT_RULE_SELECTOR_UNRESOLVED",
  "NAT_RULE_ENABLED_UNKNOWN",
  "NAT_RULE_ZONE_UNKNOWN",
  "NAT_RULE_INTERFACE_UNKNOWN",
  "NAT_RULE_TYPE_UNSUPPORTED",
  "NAT_TRANSLATION_NOT_EXPRESSIBLE",
  "CP_NAT_MANUAL_AUTOMATIC_COMBINATION_UNKNOWN",
  "CP_HIDE_NAT_SOURCE_PORT_NOT_MODELED",
  "PAN_NAT_BIDIRECTIONAL_REVERSE",
] as const;
/** Returned by the evaluator and already worded before this list. */
const HOP_NAT_CODES_ALREADY_WORDED = [
  "NAT_FIRST_MATCH", "NAT_NO_RULE_MATCHED", "NAT_UNKNOWN", "ASA_NAT_NOT_EVALUATED", "FGT_NAT_NOT_EVALUATED",
  "TARGET_CONTEXT_UNPROVEN", "INSTALL_ON_UNPROVEN", "PAN_TARGET_UNPROVEN",
] as const;

function renderResult(result: PathResult) {
  return render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date("2026-11-04T08:30:00Z")} /></ThemeProvider>);
}

/** UNKNOWN single-branch result that ended without a route on a unit whose route table is empty. */
function emptyTableResult(): PathResult {
  const hop = { ...tangoHop(), egress: { attachment_id: null, segment_id: null, interface_name: null, zone: null }, route: null,
    own_verdict: "UNKNOWN", verdict: "UNKNOWN", verdict_reason: "NO_ROUTE", reasons: ["NO_ROUTE"], notes: [] };
  return { ...PATH_ALLOWED, verdict: "UNKNOWN", verdict_reason: "ROUTE_TABLE_EMPTY", plain: false,
    branches: [{ ...PATH_ALLOWED.branches[0], verdict: "UNKNOWN", verdict_reason: "ROUTE_TABLE_EMPTY", termination: "NO_ROUTE", blocking_hop_index: null,
      hops: [hop], return_path: { return_status: "NOT_COMPUTED", return_reason: "NO_ROUTE", branches: [] } }] };
}

describe("words for the 2026-11-05 reason codes", () => {
  it("every new code has its own sentence, never the code itself, and the sentence carries no address or name", () => {
    for (const code of NEW_CODES) {
      const words = explain(code);
      expect(words, code).not.toBe(code);
      expect(words.length, code).toBeGreaterThan(40);
      // The default-route literal is the one address-shaped token a sentence may state (it names the route, not a host).
      expect(words.replace("0.0.0.0/0", ""), code).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
      expect(words, code).not.toMatch(/FW-|CLS-|SEGMENT-|ATTACHMENT-/);
    }
  });

  it("ROUTE_TABLE_EMPTY reads as a collection gap, not as 'no route'", () => {
    const words = explain("ROUTE_TABLE_EMPTY");
    expect(words).toMatch(/collect/i);
    expect(words).toMatch(/not proof/i);
    expect(words).toMatch(/UNKNOWN/);
  });

  it("the sentences keep to the definition of the code", () => {
    expect(explain("EXIT_VIA_DEFAULT_ROUTE")).toMatch(/default route/);
    expect(explain("EXIT_VIA_VSX_WARP")).toMatch(/VSX warp/);
    expect(explain("SOURCE_IS_UNIT_ADDRESS")).toMatch(/not modelled/);
    expect(explain("DESTINATION_IS_UNIT_ADDRESS")).toMatch(/not modelled/);
    expect(explain("DESTINATION_IN_KNOWN_TOPOLOGY")).toMatch(/not evaluated/);
    expect(explain("INGRESS_CANDIDATES_AGREE")).toMatch(/ingress itself stays ambiguous/);
  });

  it("a code the table does not know is still printed as the code", () => {
    expect(explain("SOME_NEW_ENGINE_CODE")).toBe("SOME_NEW_ENGINE_CODE");
  });
});

describe("where the new codes render on the result", () => {
  it("ROUTE_TABLE_EMPTY as a branch warning: the sentence is in the branch notes, beside the other notes, and the verdict stays UNKNOWN", () => {
    const base = emptyTableResult();
    const result: PathResult = { ...base, branches: [{ ...base.branches[0], warnings: ["ROUTE_TABLE_EMPTY", "ECMP_TRUNCATED"] }] };
    renderResult(result);
    expect(screen.getByTestId("path-overall-verdict")).toHaveTextContent("UNKNOWN");
    const notes = screen.getByTestId("branch-notices-b1");
    expect(notes).toHaveTextContent("ROUTE_TABLE_EMPTY");
    expect(notes).toHaveTextContent("a collection gap, not proof that no route exists");
    expect(notes).not.toHaveTextContent("No explanation recorded for this code.");
    // Same list, same tone as the notes that were already there.
    const items = within(notes).getAllByRole("listitem");
    expect(items.map((i) => i.getAttribute("data-code"))).toEqual(["ROUTE_TABLE_EMPTY", "ECMP_TRUNCATED"]);
    expect(notes.className).toBe(within(notes).getByText("ECMP_TRUNCATED").closest("[data-testid]")!.className);
  });

  it("ROUTE_TABLE_EMPTY as the branch reason: the end of the branch says 'nothing was collected', never plain 'no route'", () => {
    renderResult(emptyTableResult());
    expect(screen.getByTestId("path-verdict")).toHaveAttribute("data-verdict", "UNKNOWN");
    expect(screen.getByTestId("path-verdict")).toHaveTextContent("a collection gap, not proof that no route exists");
    const branch = screen.getByTestId("path-branch-b1");
    expect(branch).toHaveTextContent("End of branch: The unit's route table holds no route at all in this context");
    // The hop's own lookup reason stays on the hop card; the end of the branch is the qualified sentence only.
    expect(branch).not.toHaveTextContent(`End of branch: ${explain("NO_ROUTE")}`);
  });

  it("a branch that ended without a route for another reason keeps the plain termination words", () => {
    const base = emptyTableResult();
    const plain: PathResult = { ...base, verdict_reason: "NO_ROUTE", branches: [{ ...base.branches[0], verdict_reason: "NO_ROUTE" }] };
    expect(branchEndCode(plain.branches[0])).toBe("NO_ROUTE");
    renderResult(plain);
    expect(screen.getByTestId("path-branch-b1")).toHaveTextContent(`End of branch: ${explain("NO_ROUTE")}`);
    expect(branchEndCode({ termination: "NO_ROUTE", verdict: "UNKNOWN", verdict_reason: "ACTIVE_MEMBER_UNPROVEN" })).toBe("ACTIVE_MEMBER_UNPROVEN");
    expect(branchEndCode({ termination: "NO_ROUTE", verdict: "DENIED", verdict_reason: "ROUTE_TABLE_EMPTY" })).toBe("NO_ROUTE");
    expect(branchEndCode({ termination: "EXITS_KNOWN_TOPOLOGY", verdict: "UNKNOWN", verdict_reason: "ROUTE_TABLE_EMPTY" })).toBe("EXITS_KNOWN_TOPOLOGY");
  });

  it("result caveats SOURCE_IS_UNIT_ADDRESS, DESTINATION_IS_UNIT_ADDRESS and INGRESS_CANDIDATES_AGREE render as sentences", () => {
    renderResult({ ...PATH_ALLOWED, plain: false, caveats: [...PATH_ALLOWED.caveats, "SOURCE_IS_UNIT_ADDRESS", "DESTINATION_IS_UNIT_ADDRESS", "INGRESS_CANDIDATES_AGREE"] });
    const notices = screen.getByTestId("path-notices");
    for (const code of ["SOURCE_IS_UNIT_ADDRESS", "DESTINATION_IS_UNIT_ADDRESS", "INGRESS_CANDIDATES_AGREE"]) {
      expect(notices).toHaveTextContent(code);
      expect(notices).toHaveTextContent(explain(code));
    }
    expect(notices).not.toHaveTextContent("No explanation recorded for this code.");
  });

  it("hop notes EXIT_VIA_DEFAULT_ROUTE / EXIT_VIA_VSX_WARP and the branch warning DESTINATION_IN_KNOWN_TOPOLOGY render as sentences", () => {
    const edge: PathResult = { ...PATH_ALLOWED_TO_EDGE, branches: [{ ...PATH_ALLOWED_TO_EDGE.branches[0], warnings: ["DESTINATION_IN_KNOWN_TOPOLOGY"],
      hops: [{ ...PATH_ALLOWED_TO_EDGE.branches[0].hops[0], notes: ["EXIT_VIA_DEFAULT_ROUTE", "EXIT_VIA_VSX_WARP"] }] }] };
    renderResult(edge);
    expect(screen.getByTestId("path-hop-1")).toHaveTextContent(explain("EXIT_VIA_DEFAULT_ROUTE"));
    expect(screen.getByTestId("path-hop-1")).toHaveTextContent(explain("EXIT_VIA_VSX_WARP"));
    expect(screen.getByTestId("branch-notices-b1")).toHaveTextContent(explain("DESTINATION_IN_KNOWN_TOPOLOGY"));
    expect(screen.queryByText("No explanation recorded for this code.")).toBeNull();
  });
});

describe("where the new codes render in the diagram", () => {
  it("an empty route table is drawn as the collection gap, with the code first", () => {
    const model = buildPathDiagramModel(emptyTableResult());
    const stop = model.nodes.find((n) => n.data.kind === "unknown")!;
    expect(stop.data.reasonCode).toBe("ROUTE_TABLE_EMPTY");
    expect(stop.data.reasonText).toContain(explain("ROUTE_TABLE_EMPTY"));
    // The qualified sentence leads; the hop's own "no route" lookup reason may follow it, never precede it.
    expect(stop.data.reasonText?.startsWith(explain("ROUTE_TABLE_EMPTY"))).toBe(true);
  });

  it("an exit stop carries DESTINATION_IN_KNOWN_TOPOLOGY and the exit notes with their sentences", () => {
    const edge: PathResult = { ...PATH_ALLOWED_TO_EDGE, branches: [{ ...PATH_ALLOWED_TO_EDGE.branches[0], warnings: ["DESTINATION_IN_KNOWN_TOPOLOGY"],
      hops: [{ ...PATH_ALLOWED_TO_EDGE.branches[0].hops[0], notes: ["EXIT_VIA_DEFAULT_ROUTE"] }] }] };
    const stop = buildPathDiagramModel(edge).nodes.find((n) => n.data.kind === "unknown")!;
    expect(stop.data.reasons).toEqual(expect.arrayContaining(["EXITS_KNOWN_TOPOLOGY", "DESTINATION_IN_KNOWN_TOPOLOGY", "EXIT_VIA_DEFAULT_ROUTE"]));
    expect(stop.data.reasonText).toContain(explain("DESTINATION_IN_KNOWN_TOPOLOGY"));
    expect(stop.data.reasonText).toContain(explain("EXIT_VIA_DEFAULT_ROUTE"));
  });

  it("a stop without those codes is unchanged", () => {
    const stop = buildPathDiagramModel(PATH_ALLOWED_TO_EDGE).nodes.find((n) => n.data.kind === "unknown")!;
    expect(stop.data.reasons).toEqual(["EXITS_KNOWN_TOPOLOGY"]);
    void bravoHop;
  });
});

describe("words for the hop NAT reason codes", () => {
  it("pins the list: sixteen codes, each with its own sentence and no address or name", () => {
    expect(HOP_NAT_CODES).toHaveLength(16);
    expect(new Set(HOP_NAT_CODES).size).toBe(16);
    for (const code of [...HOP_NAT_CODES, ...HOP_NAT_CODES_ALREADY_WORDED]) {
      const words = explain(code);
      expect(words, code).not.toBe(code);
      if ((HOP_NAT_CODES as readonly string[]).includes(code)) expect(words.length, code).toBeGreaterThan(40);
      expect(words, code).not.toMatch(/\d+\.\d+\.\d+\.\d+/);
      expect(words, code).not.toMatch(/FW-|CLS-|SEGMENT-|ATTACHMENT-/);
    }
  });

  it("an UNKNOWN code never reads as 'no NAT' or as safe", () => {
    for (const code of HOP_NAT_CODES) {
      if (code === "NAT_AUTOMATIC_PAIR" || code === "CP_HIDE_NAT_SOURCE_PORT_NOT_MODELED") continue; // decided / note, not UNKNOWN
      expect(explain(code), code).not.toMatch(/\bno NAT\b|\bsafe\b|no translation\b/i);
    }
  });

  it("a hop with NAT UNKNOWN and NAT_ORDER_UNPROVEN prints the sentence, not the bare token", () => {
    const hop = { ...tangoHop(), nat: { nat_status: "UNKNOWN", nat_reason: "NAT_ORDER_UNPROVEN", applied: false, nat_rules: [], nat_undecidable_rules: [] } };
    renderResult({ ...PATH_ALLOWED, branches: [{ ...PATH_ALLOWED.branches[0], hops: [hop] }] });
    const card = screen.getByTestId("path-hop-1");
    expect(card).toHaveTextContent(explain("NAT_ORDER_UNPROVEN"));
    expect(card).not.toHaveTextContent(/UNKNOWN · NAT_ORDER_UNPROVEN/);
  });
});
