import type { ReactNode } from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { MapTrace } from "../src/product-modules/policy/networkmap/MapTrace";
import { reasonWords } from "../src/product-modules/policy/cutover/cutoverWording";
import { ASSUMPTION_PILL, assumptionLines, explain } from "../src/product-modules/policy/pathanalysis/pathWords";
import type { MapModel, PathOverlay } from "../src/product-modules/policy/networkmap/mapModel";
import { PATH_ALLOWED } from "../src/preview/pathPreviewData";
import type { PathResult, PathSetAside } from "../src/auth/adminApi";

const FABRIC: PathSetAside = { node_id: "tn-fabric", attachment_id: null, segment_id: null, routing_context: "VRF-ALPHA", hostname: "DEV-TANGO-01" };
const CODES = ["RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE", "INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE", "RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE"];

const ASSUMED: PathResult = {
  ...PATH_ALLOWED, plain: false, caveats: ["INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE"],
  ingress: { ...PATH_ALLOWED.ingress, ingress_status: "RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE", set_aside: [FABRIC] },
};

const withReply: PathResult = {
  ...PATH_ALLOWED,
  branches: [{ ...PATH_ALLOWED.branches[0], return_path: { ...PATH_ALLOWED.branches[0].return_path, set_aside: [FABRIC] } }],
};

const themed = (node: ReactNode) => render(<ThemeProvider theme={m3Theme}>{node}</ThemeProvider>);
const trace = (result: PathResult) => themed(
  <MapTrace model={{ unitById: new Map() } as unknown as MapModel} traced={{ result, branchId: null }}
    overlay={{ end: "Reaches the destination network.", steps: [], missing: 0 } as unknown as PathOverlay}
    onTraced={vi.fn()} onSelect={vi.fn()} open={false} />);

describe("a path start chosen after setting a fabric aside", () => {
  it("has words for every code, and names the fabric in the sentence for the start and for the reply", () => {
    for (const code of CODES) expect(explain(code)).not.toBe(code);
    for (const code of CODES.slice(1)) expect(reasonWords(code).sentence).toMatch(/assumption/i);
    expect(assumptionLines(ASSUMED)).toEqual([expect.stringMatching(/DEV-TANGO-01 \(VRF VRF-ALPHA\).*path starts at the firewall/)]);
    expect(assumptionLines(withReply)).toEqual([expect.stringMatching(/reply starts at the firewall/)]);
    expect(assumptionLines(PATH_ALLOWED)).toEqual([]);
  });

  it("says that a holder at the passive site was taken as carrying no traffic, without naming a unit", () => {
    const code = "PASSIVE_SITE_HOLDER_LEFT_OUT";
    expect(explain(code)).toMatch(/^Assumption: the passive site's firewall also holds this address/);
    expect(assumptionLines({ ...PATH_ALLOWED, caveats: [code] })).toEqual([explain(code)]);
    themed(<PathResultView result={{ ...PATH_ALLOWED, plain: false, caveats: [code] }} />);
    expect(screen.getByText(ASSUMPTION_PILL)).toBeInTheDocument();
    expect(screen.getByTestId("path-assumption")).toHaveTextContent("carrying no traffic");
  });

  it("Trace shows a decided verdict as decided with an assumption", () => {
    themed(<PathResultView result={ASSUMED} />);
    expect(screen.getByText(ASSUMPTION_PILL)).toBeInTheDocument();
    expect(screen.getByTestId("path-assumption")).toHaveTextContent("DEV-TANGO-01");
    expect(screen.getByTestId("path-notices")).toHaveTextContent(explain("INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE"));
  });

  it("an UNKNOWN verdict names the assumption but claims no decision, and a plain answer shows neither", () => {
    themed(<PathResultView result={{ ...ASSUMED, verdict: "UNKNOWN" }} />);
    expect(screen.queryByText(ASSUMPTION_PILL)).toBeNull();
    expect(screen.getByTestId("path-assumption")).toBeInTheDocument();
  });

  it("a plain answer carries no assumption", () => {
    themed(<PathResultView result={PATH_ALLOWED} />);
    expect(screen.queryByText(ASSUMPTION_PILL)).toBeNull();
    expect(screen.queryByTestId("path-assumption")).toBeNull();
  });

  it("the map trace says it too", () => {
    trace(ASSUMED);
    expect(screen.getByText(ASSUMPTION_PILL)).toBeInTheDocument();
    expect(screen.getByTestId("map-path-assumption")).toHaveTextContent("DEV-TANGO-01");
  });
});
