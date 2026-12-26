import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { FABRIC_NOT_A_VERDICT, fabricAnswerView } from "../src/product-modules/policy/pathanalysis/fabricContractWords";
import { explain } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED, PATH_FABRIC, romeoFabricHop } from "../src/preview/pathPreviewData";
import type { PathFabricContracts, PathHop, PathResult } from "../src/auth/adminApi";

const BLOCK = "hop-1-fabric-contracts";

const contracts = (patch: Partial<PathFabricContracts>): PathFabricContracts =>
  ({ answer: "PERMITTED", reason: null, not_read: [], pairs: [], pair_count: 0, ...patch });

function withHop(hop: PathHop): PathResult {
  return { ...PATH_FABRIC, branches: [{ ...PATH_FABRIC.branches[0], hops: [hop] }] };
}
function renderResult(result: PathResult) {
  return render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date("2026-11-04T08:30:00Z")} /></ThemeProvider>);
}
const renderContracts = (patch: Partial<PathFabricContracts>) => renderResult(withHop(romeoFabricHop(contracts(patch))));
const answerPill = () => screen.getByTestId(BLOCK).querySelector('[data-fact="fabric-answer"]');

const CODES = [
  "FABRIC_CONTRACT_NO_PERMIT", "FABRIC_CONTRACT_DENY", "FABRIC_CONTRACT_RETURN_BLOCKED", "FABRIC_CONTRACT_SOURCE_PORT_ONLY",
  "FABRIC_CONTRACT_NOT_READ", "FABRIC_CONTRACT_NOT_EVALUABLE", "FABRIC_CONTRACT_PRIORITY_UNPROVEN", "FABRIC_CONTRACT_EVIDENCE_STALE",
  "FABRIC_GROUP_AMBIGUOUS", "FABRIC_GROUP_NOT_FOUND", "FABRIC_CONTRACTS_FROM_APIC_INTENT", "FABRIC_GROUP_BY_ADDRESS",
] as const;

describe("the contract answer of a fabric step", () => {
  it("has a plain sentence for every reason and caveat of the amendment", () => {
    for (const code of CODES) expect(explain(code), code).not.toBe(code);
  });

  it.each([
    ["PERMITTED", null, "Permitted", "ok"],
    ["BLOCKED", "FABRIC_CONTRACT_NO_PERMIT", "Blocked", "bad"],
    ["PARTLY", "FABRIC_CONTRACT_RETURN_BLOCKED", "Partly", "warn"],
    ["UNKNOWN", "FABRIC_CONTRACT_NOT_READ", "UNKNOWN", "unknown"],
  ])("shows %s with its word, its reason and the note about the verdict", (answer, reason, word, tone) => {
    renderContracts({ answer, reason });
    expect(answerPill()).toHaveTextContent(word);
    expect(answerPill()).toHaveAttribute("data-pill", tone);
    if (reason) expect(screen.getByTestId(`${BLOCK}-reason`)).toHaveTextContent(explain(reason));
    else expect(screen.queryByTestId(`${BLOCK}-reason`)).toBeNull();
    expect(screen.getByTestId(`${BLOCK}-note`)).toHaveTextContent(FABRIC_NOT_A_VERDICT);
  });

  it("never shows an answer it does not know as anything but UNKNOWN", () => {
    expect(fabricAnswerView("ALLOWED").answer).toBe("UNKNOWN");
    expect(fabricAnswerView("toString").answer).toBe("UNKNOWN");
    renderContracts({ answer: "SOMETHING_NEW" });
    expect(answerPill()).toHaveAttribute("data-pill", "unknown");
    expect(screen.getByTestId(`${BLOCK}-reason`)).toHaveTextContent("No reason was sent");
  });

  it("names the kinds that are not proven absent, and keeps a kind it does not know", () => {
    renderContracts({ answer: "UNKNOWN", reason: "FABRIC_CONTRACT_NOT_READ", not_read: ["TABOO", "LABEL_OR_EXCEPTION", "NEW_KIND"] });
    expect(screen.getByTestId(`${BLOCK}-not-read`)).toHaveTextContent("Not proven absent: taboo contracts; labels and exceptions; NEW_KIND.");
  });

  it("lists each group pair with its own answer", () => {
    renderResult(PATH_FABRIC);
    const pairs = screen.getAllByTestId(`${BLOCK}-pair`);
    expect(pairs).toHaveLength(2);
    expect(pairs[0]).toHaveTextContent("EPG-ROMEO-01 → EPG-ROMEO-07");
    expect(pairs[0]).toHaveTextContent("Permitted");
    expect(pairs[1]).toHaveTextContent("Blocked");
    expect(pairs[1]).toHaveTextContent(explain("FABRIC_CONTRACT_NO_PERMIT"));
    expect(screen.queryByTestId(`${BLOCK}-more`)).toBeNull();
  });

  it("lists the first ten pairs and counts the rest of every pair asked", () => {
    const pairs = Array.from({ length: 10 }, (_, i) => ({ source_group: `EPG-S-${i + 1}`, destination_group: "EPG-D-1", answer: "PERMITTED", reason: null }));
    renderContracts({ pairs, pair_count: 27 });
    expect(screen.getAllByTestId(`${BLOCK}-pair`)).toHaveLength(10);
    expect(screen.getByTestId(`${BLOCK}-pair-count`)).toHaveTextContent("27");
    expect(screen.getByTestId(`${BLOCK}-more`)).toHaveTextContent("+17 more");
  });

  it("says that no group pair is listed when there is none", () => {
    renderContracts({ answer: "UNKNOWN", reason: "FABRIC_GROUP_NOT_FOUND" });
    expect(screen.getByTestId(`${BLOCK}-pair-count`)).toHaveTextContent("No group pair is listed.");
    expect(screen.queryByTestId(`${BLOCK}-pair`)).toBeNull();
  });

  it("gives the age of the evidence, or UNKNOWN when the step carries none", () => {
    const first = renderContracts({});
    const age = screen.getByTestId(`${BLOCK}-age`);
    expect(within(age).getByText((_, el) => el?.tagName === "TIME" && el.getAttribute("datetime") === "2026-11-04T03:00:00Z")).toBeInTheDocument();
    first.unmount();
    renderResult(withHop({ ...romeoFabricHop(), evidence_collected_at: null }));
    expect(screen.getByTestId(`${BLOCK}-age`)).toHaveTextContent("UNKNOWN");
  });

  it("changes no verdict and prints nothing on a step that asked no contract", () => {
    const first = renderResult(PATH_FABRIC);
    expect(screen.getByTestId("path-hop-1")).toHaveAttribute("data-hop-verdict", "ROUTING_ONLY");
    expect(screen.getByTestId("path-verdict")).toHaveAttribute("data-verdict", "ALLOWED");
    expect(screen.queryByTestId("hop-2-fabric-contracts")).toBeNull();
    first.unmount();
    renderResult(PATH_ALLOWED);
    expect(screen.queryByText("Fabric contracts")).toBeNull();
  });
});
