import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView, buildPathDiagramModel } from "../src/screens/pathanalysis/PathResultView";
import { branchEndCode, explain } from "../src/screens/pathanalysis/pathWords";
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
