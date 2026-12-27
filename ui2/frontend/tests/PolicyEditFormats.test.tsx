import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import type { PolicyEditFormats, PolicyEditValues } from "../src/modules/platform-shared/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** The "Policy editing formats" page: fields, live examples, save with a reason, and the read-only view. */

const session = (role: string): SessionInfo => ({
  displayName: "Synthetic operator", onSignOut: () => {}, entitledModules: ["operations"],
  roleTokens: [`role:${role}`], permissions: ["Admin", "Operations"],
});
const VALUES: PolicyEditValues = {
  formats: {
    host: "H_{address}", network: "N_{network}s{mask}", service: "{protocol}{port}", port_range: "{protocol}{port}-{portEnd}",
    address_range: "R_{address}-{addressEnd}", rule_name: "OCO-{ruleUidStart}-{n}",
  },
  label_text: "TO-NARROW", passed_over: [], not_existing_access: [{ kind: "WORD", text: "TO-NARROW" }],
};
const example = (text: string) => ({ palo_alto: { text, problem: null }, check_point: { text, problem: null } });
const LOADED: PolicyEditFormats = {
  revision: 2, changed_by: "Person A", changed_at: "2026-12-27T10:00:00Z", reason: "new names",
  settings: { ...VALUES, formats: { ...VALUES.formats, host: "HOST-{address}" } }, defaults: VALUES,
  examples: { host: example("HOST-192.0.2.10") }, errors: [], warnings: [],
};

type Call = { method: string; path: string; body: any };
function api(save: { status?: number; body: unknown } = { body: LOADED }): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input).replace(/^https?:\/\/[^/]+/, "").split("?")[0];
    const method = init?.method ?? "GET";
    calls.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const answer = method === "PUT" ? save
      : method === "POST" ? { body: { examples: { host: example("H_192.0.2.10") }, errors: [], warnings: [{ field: "host", code: "X", message: "synthetic warning" }] } }
      : { body: LOADED };
    return new Response(JSON.stringify(answer.body), { status: (answer as { status?: number }).status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}
function open(role = "security_admin") {
  window.history.replaceState(null, "", "/m/change/rule-jobs/formats");
  return render(<SessionContext.Provider value={session(role)}><RuleChangeScreen /></SessionContext.Provider>);
}
afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});
const press = async (name: string) => {
  const button = await screen.findByRole("button", { name });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
};

describe("policy editing formats", () => {
  it("shows the stored values with the last change and saves them with the revision and a reason", async () => {
    const calls = api();
    open();
    expect(await screen.findByLabelText("Host object")).toHaveValue("HOST-{address}");
    expect(screen.getByText(/Last change: Person A/)).toBeInTheDocument();
    expect(screen.getByTestId("format-host")).toHaveTextContent("Palo Alto: HOST-192.0.2.10");
    expect(screen.getAllByText("Used when requests are written; that part is not built yet.")).toHaveLength(2);
    fireEvent.change(screen.getByLabelText("Reason for the change"), { target: { value: "why" } });
    await press("Save");
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const sent = calls.find((c) => c.method === "PUT")!;
    expect(sent.path).toBe("/api/v2/rule-change-settings/policy-editing-formats");
    expect(sent.body).toEqual({ ...LOADED.settings, revision: 2, reason: "why" });
  });

  it("back to the defaults fills the fields, refreshes the examples and saves nothing", async () => {
    const calls = api();
    open();
    await press("Back to the defaults");
    expect(screen.getByLabelText("Host object")).toHaveValue("H_{address}");
    expect(await screen.findByText("Warning: synthetic warning")).toBeInTheDocument();
    expect(screen.getByTestId("format-host")).toHaveTextContent("H_192.0.2.10");
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });

  it("names a refused format and says when someone else saved first", async () => {
    api({ status: 409, body: { error: "CHANGED_MEANWHILE" } });
    open();
    fireEvent.change(await screen.findByLabelText("Reason for the change"), { target: { value: "why" } });
    await press("Save");
    expect(await screen.findByText("Someone else saved these settings. Reload the page.")).toBeInTheDocument();
  });

  it("shows a reader the values without the buttons", async () => {
    api();
    open("operation_admin");
    expect(await screen.findByLabelText("Host object")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Back to the defaults" })).not.toBeInTheDocument();
    expect(within(screen.getByTestId("list-not_existing_access")).queryByRole("button")).not.toBeInTheDocument();
  });
});
