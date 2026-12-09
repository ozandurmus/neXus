import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { RuleUsageScreen } from "../src/product-modules/policy/RuleUsageScreen";
import { getPolicy, listOfflineAnalyses, listPolicies } from "../src/auth/adminApi";

vi.mock("../src/auth/adminApi", async (original) => ({
  ...(await original<typeof import("../src/auth/adminApi")>()),
  listOfflineAnalyses: vi.fn(), getPolicy: vi.fn(), listPolicies: vi.fn(),
}));

/** Rule object usage opened from a Policy Insights row (`?screen=rule_usage&policy_id=P&rule=R`). Synthetic values only. */
const page = (rules: Array<{ id: string; uuid: string; number: number; name: string }>) =>
  ({ metadata: {}, objects: [], page: 0, pageSize: 50, total: rules.length, sections: rules.length ? [{ id: "s1", name: "SECTION-ALPHA", source: "", parentRuleId: null, total: rules.length, rules }] : [] });
const ruleAlpha = { id: "r1", uuid: "u1", number: 12, name: "RULE-ALPHA" };
const ruleBravo = { id: "r2", uuid: "u2", number: 13, name: "RULE-BRAVO" };

beforeEach(() => {
  vi.mocked(listPolicies).mockResolvedValue({ policies: [{ id: "p1", name: "POLICY-ALPHA" }, { id: "p2", name: "POLICY-BRAVO" }], devices: [] } as never);
  vi.mocked(listOfflineAnalyses).mockResolvedValue({ analyses: [], canManage: true });
  vi.mocked(getPolicy).mockImplementation((async (_policy: string, _page: number, search?: string) =>
    page([ruleAlpha, ruleBravo].filter((r) => !search || r.id === search))) as never);
});
afterEach(() => { vi.clearAllMocks(); vi.restoreAllMocks(); window.localStorage.clear(); window.history.replaceState(null, "", "/"); });

const open = (search: string) => { window.history.replaceState(null, "", `/${search}`); render(<RuleUsageScreen />); };
const pressed = async (name: string) => within(await screen.findByRole("group", { name: "Analysis mode" })).getByRole("button", { name });

describe("Rule object usage: a rule named in the address", () => {
  it("opens in One rule mode with the rule chosen from the snapshot", async () => {
    open("?screen=rule_usage&policy_id=p1&rule=r2");
    expect(await pressed("One rule")).toHaveAttribute("aria-pressed", "true");
    expect(await screen.findByText("Chosen: rule 13 · RULE-BRAVO · section SECTION-ALPHA.")).toBeInTheDocument();
    expect(getPolicy).toHaveBeenCalledWith("p1", 0, "r2");
    expect(screen.queryByText(/was not found in this policy snapshot/)).toBeNull();
    expect(screen.getByRole("region", { name: "One rule analysis" })).toBeInTheDocument();
  });

  it("keeps the id and says so plainly when the snapshot does not hold the rule", async () => {
    open("?screen=rule_usage&policy_id=p1&rule=r9");
    expect(await screen.findByText("Rule r9 was not found in this policy snapshot; choose it from the list.")).toBeInTheDocument();
    expect(await pressed("One rule")).toHaveAttribute("aria-pressed", "true");
    expect(document.querySelector("[data-rule-choice]")).toHaveAttribute("data-rule-choice", "pasted");
    expect(window.location.search).toContain("rule=r9");
  });

  it("honours an explicit mode=policy and keeps the rule for the switch back", async () => {
    open("?screen=rule_usage&policy_id=p1&rule=r1&mode=policy");
    expect(await pressed("Whole policy")).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("combobox", { name: /Rule/ })).toBeNull();
    fireEvent.click(await pressed("One rule"));
    expect(await screen.findByText("Chosen: rule 12 · RULE-ALPHA · section SECTION-ALPHA.")).toBeInTheDocument();
    expect(window.location.search).toContain("rule=r1");
  });

  it("ignores the rule when no policy, or an unknown policy, is named", async () => {
    open("?screen=rule_usage&rule=r1");
    expect(await screen.findByRole("group", { name: "New analysis" })).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "Analysis mode" })).toBeNull();
    expect(screen.queryByRole("combobox", { name: /^Rule/ })).toBeNull();
    expect(getPolicy).not.toHaveBeenCalled();
  });

  it("ignores the rule beside an unknown policy", async () => {
    open("?screen=rule_usage&policy_id=nope&rule=r1");
    expect(await screen.findByRole("group", { name: "New analysis" })).toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "Analysis mode" })).toBeNull();
    expect(getPolicy).not.toHaveBeenCalled();
  });

  it("changing the policy clears the chosen rule and removes it from the address", async () => {
    open("?screen=rule_usage&policy_id=p1&rule=r1");
    expect(await screen.findByText(/Chosen: rule 12/)).toBeInTheDocument();
    fireEvent.mouseDown(screen.getByRole("combobox", { name: /Policy snapshot/ }));
    fireEvent.click(await screen.findByRole("option", { name: /POLICY-BRAVO/ }));
    await waitFor(() => expect(window.location.search).not.toContain("rule="));
    expect(window.location.search).toContain("policy_id=p2");
    expect(await pressed("One rule")).toHaveAttribute("aria-pressed", "true");
    await waitFor(() => expect(screen.queryByText(/Chosen: rule/)).toBeNull());
    expect(document.querySelector("[data-rule-choice]")).toHaveAttribute("data-rule-choice", "none");
  });

  it("choosing a rule writes it to the address and clearing it removes it", async () => {
    open("?screen=rule_usage&policy_id=p1&mode=rule");
    const box = await screen.findByRole("combobox", { name: /Rule/ });
    fireEvent.mouseDown(box);
    fireEvent.click(await screen.findByRole("option", { name: /RULE-BRAVO/ }));
    await waitFor(() => expect(window.location.search).toContain("rule=r2"));
    expect(screen.getByText(/Chosen: rule 13/)).toBeInTheDocument();
    fireEvent.change(box, { target: { value: "" } });
    await waitFor(() => expect(window.location.search).not.toContain("rule="));
    expect(await pressed("One rule")).toHaveAttribute("aria-pressed", "true");
  });

  it("follows the address when the rule changes under it (back and forward)", async () => {
    open("?screen=rule_usage&policy_id=p1&rule=r1");
    expect(await screen.findByText(/Chosen: rule 12/)).toBeInTheDocument();
    window.history.pushState(null, "", "/?screen=rule_usage&policy_id=p1&rule=r2");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByText(/Chosen: rule 13/)).toBeInTheDocument();
  });
});
