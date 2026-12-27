import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyContainerPrompt } from "../src/product-modules/policy/PolicyContainerPrompt";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

afterEach(cleanup);
const row = (n: number, vendor: string): ContainerSummary => ({ key: `k${n}`, sourceId: "s", sourceName: "MGR-ALPHA-01", vendor, containerId: `c${n}`,
  containerName: `CONT-ALPHA-0${n}`, policyIds: ["p"], counts: { access: 12 * n, inlineLayer: 0, nat: n, other: 0, inheritedAccess: 0, inheritedNat: 0 }, gateways: ["FW-TANGO-04"], collectedAt: "2026-11-29T03:00:00Z" });
const show = (tab: "Objects" | "Hygiene" | "Insights" | "Rule improvements", rows: ContainerSummary[]) =>
  render(<ThemeProvider theme={m3Theme}><PolicyContainerPrompt tab={tab} now={new Date("2026-11-30T04:00:00Z")} rows={rows} open={vi.fn()} /></ThemeProvider>);

describe("the Insights container prompt names the vendors Insights covers", () => {
  it("names Check Point and Palo Alto and says ASA and FortiGate are not evaluated", () => {
    show("Insights", [row(1, "CP"), row(2, "PAN")]);
    expect(screen.getByText("Select a Check Point or Palo Alto policy container to see its insights")).toBeInTheDocument();
    expect(screen.getByText(/Open a Check Point or Palo Alto container to see what the stored policy proves/)).toHaveTextContent(
      "Cisco ASA and FortiGate containers are listed but Insights are not evaluated for them in this phase.");
    expect(screen.queryByText(/Open a Check Point container/)).toBeNull();
    expect(document.querySelector("[data-insights-not-evaluated]")).toBeNull();
  });

  it("marks only ASA and FortiGate rows with a small caption", () => {
    show("Insights", [row(1, "CP"), row(2, "ASA"), row(3, "FGT"), row(4, "PAN")]);
    expect(document.querySelectorAll("[data-insights-not-evaluated]")).toHaveLength(2);
    expect(screen.getAllByText("Insights not evaluated")).toHaveLength(2);
  });

  it("names the rule improvements and marks the vendors it is not made for", () => {
    show("Rule improvements", [row(1, "CP"), row(2, "ASA")]);
    expect(screen.getByText("Select a Check Point or Palo Alto policy container to see its rule improvements")).toBeInTheDocument();
    expect(screen.getAllByText("No rule improvements for this vendor")).toHaveLength(1);
  });

  it("leaves the Hygiene and Objects prompts as they were, with no caption", () => {
    const hygiene = show("Hygiene", [row(1, "ASA")]);
    expect(screen.getByText("Select a policy container to see its hygiene findings")).toBeInTheDocument();
    expect(screen.queryByText("Insights not evaluated")).toBeNull();
    hygiene.unmount();
    show("Objects", [row(1, "FGT")]);
    expect(screen.getByText("Select a policy container to see its objects")).toBeInTheDocument();
    expect(screen.getByText("Open a container to search its objects and see where each is used.")).toBeInTheDocument();
    expect(screen.queryByText("Insights not evaluated")).toBeNull();
  });
});
