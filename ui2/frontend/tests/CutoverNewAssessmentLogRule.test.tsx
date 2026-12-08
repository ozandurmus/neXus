import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { listDevices, listPolicies, runCutoverAssessment } from "../src/auth/adminApi";
import {
  CUTOVER_FIELDS, CutoverNewAssessment, LOG_RULE_CAPTION, LOG_RULE_NO_OLD_PATH_WARNING, mappingValid,
} from "../src/product-modules/policy/cutover/CutoverNewAssessment";
import { FORBIDDEN_PATTERN } from "../src/product-modules/policy/cutover/cutoverWording";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  listDevices: vi.fn(), listPolicies: vi.fn(), runCutoverAssessment: vi.fn(),
}));

/** The optional log rule column of the New assessment form. Masked names and documentation addresses only. */
const policies = [{ id: "p-old", name: "POLICY-ALPHA", vendor: "CP", targets: [{ deviceId: "d-cp", name: "FW-TANGO-04", context: "", syncStatus: "" }] }];

function csvFile(header: string, name = "synthetic.csv") {
  const text = `${header}\n192.0.2.8,198.51.100.8,443,tcp,RULE-ALPHA\n`;
  const f = new File([text], name, { type: "text/csv" });
  vi.spyOn(f, "slice").mockReturnValue({ size: f.size, text: async () => text } as Blob);
  return f;
}

async function openPanel(header = "src,dst,dstport,proto,rule") {
  render(<CutoverNewAssessment segmentId="seg-1" onDone={() => undefined} />);
  const panel = await screen.findByRole("region", { name: "New assessment" });
  fireEvent.change(within(panel).getByLabelText("Traffic-log CSV files"), { target: { files: [csvFile(header)] } });
  await screen.findByLabelText(/Log rule \(old-path firewall\)/);
  return panel;
}
async function chooseColumn(panel: HTMLElement, label: RegExp, column: string) {
  fireEvent.mouseDown(within(panel).getByLabelText(label));
  fireEvent.click(await screen.findByRole("option", { name: column }));
}
const ruleSelect = (panel: HTMLElement) => within(panel).getByLabelText(/Log rule \(old-path firewall\)/);
/** A closed MUI select shows nothing for the empty choice; opening it shows the choice that is selected. */
async function selectedOption(panel: HTMLElement) {
  fireEvent.mouseDown(ruleSelect(panel));
  const options = await screen.findAllByRole("option");
  const selected = options.filter((o) => o.getAttribute("aria-selected") === "true").map((o) => o.textContent);
  fireEvent.keyDown(screen.getByRole("listbox"), { key: "Escape" });
  return selected;
}

beforeEach(() => {
  vi.mocked(listDevices).mockResolvedValue({ devices: [{ device_id: "d-cp", hostname: "FW-TANGO-04", vendor_hint: "check_point" }] } as never);
  vi.mocked(listPolicies).mockResolvedValue({ policies, devices: [] } as never);
  vi.mocked(runCutoverAssessment).mockResolvedValue({ assessmentId: "a-1", readiness: "NOT_DECIDED", status: "COMPLETE" });
});
afterEach(() => { vi.clearAllMocks(); });

describe("log rule column of the New assessment form", () => {
  it("offers the selector last, with its caption, defaulting to Not mapped even when a header is literally rule", async () => {
    const panel = await openPanel("src,dst,dstport,proto,rule");
    expect(CUTOVER_FIELDS[CUTOVER_FIELDS.length - 1]).toBe("rule");
    expect(CUTOVER_FIELDS).toHaveLength(10);
    expect(await selectedOption(panel)).toEqual(["Not mapped"]);
    expect(within(panel).getByText(LOG_RULE_CAPTION)).toBeInTheDocument();
    // Detection still maps the other columns.
    expect(within(panel).getByLabelText(/Source IP/)).toHaveTextContent("src");
  });

  it("does not auto-select a rule uid header either", async () => {
    const panel = await openPanel("src,dst,dstport,proto,rule_uid");
    expect(await selectedOption(panel)).toEqual(["Not mapped"]);
  });

  it("sends rule in the mapping when the operator chooses a column", async () => {
    const panel = await openPanel();
    await chooseColumn(panel, /Log rule \(old-path firewall\)/, "rule");
    expect(ruleSelect(panel)).toHaveTextContent("rule");
    fireEvent.click(within(panel).getByLabelText(/I confirm the column mappings/));
    await waitFor(() => expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled());
    fireEvent.click(within(panel).getByRole("button", { name: "Run assessment" }));
    await waitFor(() => expect(runCutoverAssessment).toHaveBeenCalled());
    expect(vi.mocked(runCutoverAssessment).mock.calls[0][1].mappings).toEqual([{ source: "src", destination: "dst", port: "dstport", protocol: "proto", rule: "rule" }]);
  });

  it("keeps rule out of the mapping when no column is chosen", async () => {
    const panel = await openPanel();
    fireEvent.click(within(panel).getByLabelText(/I confirm the column mappings/));
    await waitFor(() => expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled());
    fireEvent.click(within(panel).getByRole("button", { name: "Run assessment" }));
    await waitFor(() => expect(runCutoverAssessment).toHaveBeenCalled());
    const [mapping] = vi.mocked(runCutoverAssessment).mock.calls[0][1].mappings;
    expect(mapping).toEqual({ source: "src", destination: "dst", port: "dstport", protocol: "proto" });
    expect(mapping).not.toHaveProperty("rule");
  });

  it("sends no rule after the operator switches the selector back to Not mapped", async () => {
    const panel = await openPanel();
    await chooseColumn(panel, /Log rule \(old-path firewall\)/, "rule");
    await chooseColumn(panel, /Log rule \(old-path firewall\)/, "Not mapped");
    fireEvent.click(within(panel).getByLabelText(/I confirm the column mappings/));
    await waitFor(() => expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled());
    fireEvent.click(within(panel).getByRole("button", { name: "Run assessment" }));
    await waitFor(() => expect(runCutoverAssessment).toHaveBeenCalled());
    expect(vi.mocked(runCutoverAssessment).mock.calls[0][1].mappings[0]).not.toHaveProperty("rule");
  });

  it("refuses the same column for rule and another field", async () => {
    expect(mappingValid({ source: "src", destination: "dst", port: "dstport", protocol: "proto", rule: "rule" })).toBe(true);
    expect(mappingValid({ source: "src", destination: "dst", port: "dstport", protocol: "proto", rule: "src" })).toBe(false);
    const panel = await openPanel();
    expect(within(panel).queryByText(/each to a different column/)).toBeNull();
    await chooseColumn(panel, /Log rule \(old-path firewall\)/, "src");
    expect(within(panel).getByText("Map source, destination, port and protocol, each to a different column.")).toBeInTheDocument();
    expect(within(panel).getByLabelText(/I confirm the column mappings/)).toBeDisabled();
  });

  it("warns, never blocks, when a rule column is mapped and no old-path policy is chosen", async () => {
    const panel = await openPanel();
    expect(within(panel).queryByText(LOG_RULE_NO_OLD_PATH_WARNING)).toBeNull();
    await chooseColumn(panel, /Log rule \(old-path firewall\)/, "rule");
    expect(within(panel).getByText(LOG_RULE_NO_OLD_PATH_WARNING)).toBeInTheDocument();
    fireEvent.click(within(panel).getByLabelText(/I confirm the column mappings/));
    expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled();

    await chooseColumn(panel, /Old-path policy/, "POLICY-ALPHA");
    expect(within(panel).queryByText(LOG_RULE_NO_OLD_PATH_WARNING)).toBeNull();
    expect(within(panel).getByRole("button", { name: "Run assessment" })).toBeEnabled();
  });

  it("uses no forbidden word", () => {
    expect(LOG_RULE_CAPTION).not.toMatch(FORBIDDEN_PATTERN);
    expect(LOG_RULE_NO_OLD_PATH_WARNING).not.toMatch(FORBIDDEN_PATTERN);
    expect("Log rule (old-path firewall)").not.toMatch(FORBIDDEN_PATTERN);
  });
});
