import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { LocalPasswordPolicyPanel } from "../src/app-shell/admin/settings/LocalPasswordPolicyPanel";

const BOUNDS = {
  enabled: { type: "boolean" },
  min_length: { type: "integer", min: 12, max: 128 },
  require_upper: { type: "boolean" },
  require_lower: { type: "boolean" },
  require_digit: { type: "boolean" },
  require_symbol: { type: "boolean" },
  history_count: { type: "integer", min: 0, max: 24 },
  max_age_days: { type: "integer", min: 0, max: 3650 },
};

const view = (over: Record<string, unknown> = {}) => ({
  enabled: false, min_length: 12, require_upper: false, require_lower: false, require_digit: true, require_symbol: false,
  history_count: 0, max_age_days: 0, updated_at: "2026-11-15T09:00:00Z", updated_by: "af3a9c1e2b7d", can_write: true,
  bounds: BOUNDS, ...over,
});

interface Call { readonly url: string; readonly method: string; readonly body: any }
type Reply = { status?: number; body: unknown };

function mockApi(replies: { get?: Reply | Reply[]; put?: Reply }): Call[] {
  const calls: Call[] = [];
  const gets = Array.isArray(replies.get) ? [...replies.get] : null;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const reply = (r: Reply) => new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
    calls.push({ url, method, body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined });
    if (url.includes("/session/status")) return reply({ body: { csrf_token: "csrf-test-token" } });
    if (url.endsWith("/api/v2/config/local-password-policy") && method === "PUT") return reply(replies.put ?? { body: view({ enabled: true }) });
    if (url.endsWith("/api/v2/config/local-password-policy")) {
      const next = gets ? (gets.length > 1 ? gets.shift() : gets[0]) : (replies.get as Reply | undefined);
      return reply(next ?? { body: view() });
    }
    return reply({ status: 404, body: {} });
  });
  return calls;
}

const SWITCH = "Apply the extra rules below to new local passwords";

describe("LocalPasswordPolicyPanel", () => {
  afterEach(() => vi.restoreAllMocks());

  it("shows the eight values with the server's bounds in the helper text", async () => {
    mockApi({ get: { body: view({ enabled: true, min_length: 14, require_upper: true, history_count: 5, max_age_days: 90 }) } });
    render(<LocalPasswordPolicyPanel />);
    expect(await screen.findByLabelText(SWITCH)).toBeChecked();
    expect(screen.getByLabelText("Minimum length")).toHaveValue(14);
    expect(screen.getByLabelText("Require an upper-case letter")).toBeChecked();
    expect(screen.getByLabelText("Require a lower-case letter")).not.toBeChecked();
    expect(screen.getByLabelText("Require a digit")).toBeChecked();
    expect(screen.getByLabelText("Require a symbol")).not.toBeChecked();
    expect(screen.getByLabelText("Do not allow reuse of the last N passwords")).toHaveValue(5);
    expect(screen.getByLabelText("Passwords expire after N days")).toHaveValue(90);
    expect(screen.getByText("Characters. Allowed: 12 to 128.")).toBeInTheDocument();
    expect(screen.getByText("0 = no reuse check. Allowed: 0 to 24.")).toBeInTheDocument();
    expect(screen.getByText("0 = never expires. Allowed: 0 to 3650.")).toBeInTheDocument();
    expect(screen.getByTestId("local-password-policy-changed")).toHaveTextContent("by af3a9c1e2b7d");
  });

  it("disables the settings while the switch is off and says only the built-in rules apply", async () => {
    mockApi({});
    render(<LocalPasswordPolicyPanel />);
    const sw = await screen.findByLabelText(SWITCH);
    expect(sw).not.toBeChecked();
    expect(screen.getByTestId("local-password-policy-summary")).toHaveTextContent("Only the built-in rules apply: at least 12 characters and not the account name.");
    expect(screen.getByText("The settings below apply only while the switch is on.")).toBeInTheDocument();
    for (const label of ["Minimum length", "Require an upper-case letter", "Require a lower-case letter", "Require a digit", "Require a symbol",
      "Do not allow reuse of the last N passwords", "Passwords expire after N days"]) {
      expect(screen.getByLabelText(label)).toBeDisabled();
    }
    fireEvent.click(sw);
    expect(screen.getByLabelText("Minimum length")).toBeEnabled();
    expect(screen.getByLabelText("Require a symbol")).toBeEnabled();
  });

  it("sends only the changed keys and shows the saved notice", async () => {
    const calls = mockApi({ put: { body: view({ enabled: true, min_length: 16, updated_by: "b81c4d0e7f23" }) } });
    render(<LocalPasswordPolicyPanel />);
    const save = await screen.findByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    fireEvent.click(screen.getByLabelText(SWITCH));
    fireEvent.change(screen.getByLabelText("Minimum length"), { target: { value: "16" } });
    expect(save).toBeEnabled();
    fireEvent.click(save);
    expect(await screen.findByTestId("local-password-policy-saved")).toBeInTheDocument();
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.body).toEqual({ enabled: true, min_length: 16 });
    expect(screen.getByLabelText("Minimum length")).toHaveValue(16);
    expect(screen.getByTestId("local-password-policy-changed")).toHaveTextContent("by b81c4d0e7f23");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("shows the refusal message and every problem and keeps the operator's input", async () => {
    mockApi({ put: { status: 400, body: {
      code: "LOCAL_PASSWORD_POLICY_INVALID", error: "LOCAL_PASSWORD_POLICY_INVALID",
      message: "The password policy was not saved: 2 values are outside their bounds.",
      problems: ["min_length must be between 12 and 128", "history_count must be between 0 and 24"],
    } } });
    render(<LocalPasswordPolicyPanel />);
    fireEvent.click(await screen.findByLabelText(SWITCH));
    fireEvent.change(screen.getByLabelText("Minimum length"), { target: { value: "500" } });
    fireEvent.change(screen.getByLabelText("Do not allow reuse of the last N passwords"), { target: { value: "99" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const problem = await screen.findByTestId("local-password-policy-problem");
    expect(problem).toHaveTextContent("The password policy was not saved: 2 values are outside their bounds.");
    const items = within(problem).getAllByRole("listitem").map((li) => li.textContent);
    expect(items).toEqual(["min_length must be between 12 and 128", "history_count must be between 0 and 24"]);
    expect(screen.queryByTestId("local-password-policy-saved")).toBeNull();
    expect(screen.getByLabelText("Minimum length")).toHaveValue(500);
    expect(screen.getByLabelText("Do not allow reuse of the last N passwords")).toHaveValue(99);
    expect(screen.getByLabelText(SWITCH)).toBeChecked();
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();
  });

  it("disables Save and the fields when the server says the caller cannot write", async () => {
    mockApi({ get: { body: view({ enabled: true, can_write: false }) } });
    render(<LocalPasswordPolicyPanel />);
    await waitFor(() => expect(screen.getByLabelText(SWITCH)).toBeDisabled());
    expect(screen.getByLabelText("Minimum length")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByTestId("local-password-policy-readonly")).toHaveTextContent("may read the password policy but not change it");
  });

  it("shows the restricted panel on a 403", async () => {
    mockApi({ get: { status: 403, body: { code: "ACTION_REFUSED" } } });
    render(<LocalPasswordPolicyPanel />);
    expect(await screen.findByText(/Security Admin/)).toBeInTheDocument();
    expect(screen.queryByLabelText(SWITCH)).toBeNull();
  });

  it("shows a retry panel when the read fails and Retry reads again", async () => {
    const calls = mockApi({ get: [{ status: 500, body: { message: "The store is not reachable." } }, { body: view() }] });
    render(<LocalPasswordPolicyPanel />);
    expect(await screen.findByText("The password policy could not be read")).toBeInTheDocument();
    expect(screen.getByText("The store is not reachable.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByLabelText(SWITCH)).toBeInTheDocument();
    expect(calls.filter((c) => c.method === "GET" && c.url.endsWith("local-password-policy"))).toHaveLength(2);
  });

  it("prints UNKNOWN when nobody is recorded as the last changer", async () => {
    mockApi({ get: { body: view({ updated_by: null, updated_at: null }) } });
    render(<LocalPasswordPolicyPanel />);
    await screen.findByLabelText(SWITCH);
    expect(screen.getByTestId("local-password-policy-changed")).toHaveTextContent(/Last changed UNKNOWN by UNKNOWN/);
  });

  it("blocks Save for a number that is not whole and does not send it", async () => {
    const calls = mockApi({});
    render(<LocalPasswordPolicyPanel />);
    fireEvent.click(await screen.findByLabelText(SWITCH));
    fireEvent.change(screen.getByLabelText("Passwords expire after N days"), { target: { value: "" } });
    expect(screen.getByText("Enter a whole number.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(calls.some((c) => c.method === "PUT")).toBe(false);
  });
});
