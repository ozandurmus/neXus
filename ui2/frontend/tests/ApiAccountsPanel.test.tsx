import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ApiAccountsPanel } from "../src/app-shell/admin/ApiAccountsPanel";
import { AdministrationScreen } from "../src/app-shell/admin/AdministrationScreen";
import { SessionContext } from "../src/auth/SessionContext";

// Built at runtime so no key-shaped literal is in the repository.
const NEW_KEY = ["owk", "0".repeat(16), "Z".repeat(43)].join("_");

const account = (over: Record<string, unknown> = {}) => ({
  account_id: "a-1", display_name: "Inventory reader", purpose: "Reporting", responsible_person: "Synthetic person",
  names: "MASKED", allowed_addresses: ["192.0.2.10/32"], features: ["IPAM", "NETWORK_MAP"], limits: { requests_per_minute: 600, device_lists_per_minute: 30, parallel_requests: 4 },
  enabled: false, revision: 3, warnings: [],
  keys: [{ key_id: "1111111111111111", state: "LIVE", created_by: "x", created_at: "2026-12-30T10:00:00Z", expires_at: "2027-06-28T10:00:00Z", revoked_at: null }],
  ...over,
});
const view = (accounts = [account()]) => ({ access: { enabled: false, key_validity_days: 180, changed_by: null, changed_at: null }, accounts });

interface Call { readonly url: string; readonly method: string; readonly body: any }

function mockApi(answer: (call: Call) => { status?: number; body: unknown } | undefined = () => undefined): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const call = { url: String(input), method: init?.method ?? "GET", body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined };
    const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    if (call.url.includes("/session/status")) return reply(200, { csrf_token: "csrf-test-token" });
    calls.push(call);
    const own = answer(call);
    return own ? reply(own.status ?? 200, own.body) : reply(200, view());
  });
  return calls;
}

const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
const writes = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

describe("ApiAccountsPanel", () => {
  afterEach(() => vi.restoreAllMocks());

  it("lists state, names, addresses, last use and expiry, and says use is UNKNOWN", async () => {
    const addresses = Array.from({ length: 7 }, (_, i) => `192.0.2.${i + 1}/32`);
    mockApi(() => ({ body: view([account({ allowed_addresses: addresses, names: "REAL", enabled: true })]) }));
    render(<ApiAccountsPanel />);
    const card = within(await screen.findByRole("article", { name: "Inventory reader" }));
    expect(card.getByText("On")).toBeInTheDocument();
    expect(card.getByText("Real names")).toBeInTheDocument();
    expect(card.getByText(/\+2 more/)).toBeInTheDocument();
    expect(card.getByText(/Last use: UNKNOWN/)).toBeInTheDocument();
    expect(card.getByText(/Key 1111111111111111: valid, ends/)).toBeInTheDocument();
    expect(screen.getByText("1 API accounts")).toBeInTheDocument();
  });

  it("creates with masked names by default, warns about real names and no address, and shows the key once", async () => {
    const calls = mockApi((c) => c.method === "POST" ? { body: { ...view(), account_id: "a-1", key_id: "1111111111111111", key: NEW_KEY } } : undefined);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<ApiAccountsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Create account" }));
    expect(screen.getByLabelText("Masked")).toBeChecked();
    expect(screen.getByText("No address is entered, so nobody can use this account.")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Real"));
    expect(screen.getByText(/the other system receives real host names/)).toBeInTheDocument();
    type(/^Name\b/, "Reader");
    type(/^Purpose/, "Reporting");
    type(/^Responsible person/, "Synthetic person");
    expect(screen.getByRole("button", { name: "Create" })).toBeDisabled();
    type(/^Reason/, "join with our data");
    click("Create");
    expect(await screen.findByTestId("api-key-value")).toHaveTextContent(NEW_KEY);
    expect(screen.getByText(/It cannot be shown again/)).toBeInTheDocument();
    expect(writes(calls)[0].body).toMatchObject({ display_name: "Reader", names: "REAL", allowed_addresses: [], requests_per_minute: 600, reason: "join with our data" });
    click("Copy");
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(NEW_KEY));
    click("Close");
    await waitFor(() => expect(screen.queryByTestId("api-key-value")).toBeNull());
    expect(document.body.innerHTML).not.toContain(NEW_KEY);
    expect(window.location.href).not.toContain(NEW_KEY);
    expect(JSON.stringify({ ...window.localStorage }) + JSON.stringify({ ...window.sessionStorage })).not.toContain(NEW_KEY);
  });

  it("offers what an account may read, nothing ticked for a new one, and warns instead of refusing", async () => {
    const calls = mockApi((c) => c.method === "POST" ? { body: { ...view(), account_id: "a-1", key_id: "1111111111111111", key: NEW_KEY } } : undefined);
    render(<ApiAccountsPanel />);
    const create = async () => {
      fireEvent.click(await screen.findByRole("button", { name: "Create account" }));
      type(/^Name\b/, "Reader");
      type(/^Purpose/, "Reporting");
      type(/^Responsible person/, "Synthetic person");
      type(/^Reason/, "why");
      return within(screen.getByRole("group", { name: "What this account may read" })).getAllByRole("checkbox");
    };
    const warning = "Nothing is chosen, so this account may read nothing.";
    const boxes = await create();
    expect(boxes.map((box) => (box as HTMLInputElement).checked)).toEqual([false, false, false, false, false]);
    for (const box of boxes) expect(box).toHaveAccessibleDescription(/\S+ .*\.$/);
    expect(screen.getByText(warning)).toBeInTheDocument();
    click("Create");
    fireEvent.click(await screen.findByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByTestId("api-key-value")).toBeNull());
    expect(writes(calls)[0].body.features).toEqual([]);

    await create();
    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Firewalls" })).toBeEnabled());
    await waitFor(() => expect(screen.getByRole("checkbox", { name: "Policy" })).toBeEnabled());
    fireEvent.click(screen.getByRole("checkbox", { name: "Firewalls" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Policy" }));
    expect(screen.queryByText(warning)).toBeNull();
    fireEvent.click(screen.getByRole("checkbox", { name: "Firewalls" }));
    click("Create");
    await screen.findByTestId("api-key-value");
    expect(writes(calls)[1].body.features).toEqual(["POLICY"]);
  });

  it("shows what each account may read and keeps it in a save that does not touch it", async () => {
    const calls = mockApi(() => ({ body: view([account(), account({ account_id: "a-2", display_name: "New reader", features: [] })]) }));
    render(<ApiAccountsPanel />);
    const first = within(await screen.findByRole("article", { name: "Inventory reader" }));
    expect(first.getByText("May read: IPAM, Network map")).toBeInTheDocument();
    expect(within(screen.getByRole("article", { name: "New reader" })).getByText("May read: nothing chosen")).toBeInTheDocument();
    fireEvent.click(first.getByRole("button", { name: "Edit" }));
    expect(screen.getByRole("checkbox", { name: "IPAM" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Policy" })).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    type(/^Reason/, "why");
    click("Save");
    await screen.findByTestId("api-accounts-notice");
    expect(writes(calls)[0].body).toMatchObject({ features: ["IPAM", "NETWORK_MAP"], revision: 3, reason: "why" });
  });

  it("rotates, switches, edits and revokes through the account's routes with the reason", async () => {
    const calls = mockApi((c) => c.url.endsWith("/keys") ? { body: { ...view(), account_id: "a-1", key_id: "2", key: NEW_KEY } } : undefined);
    render(<ApiAccountsPanel />);
    const run = async (open: string, confirm: string) => {
      fireEvent.click(await screen.findByRole("button", { name: open }));
      type(/^Reason/, "why");
      click(confirm);
      await waitFor(() => expect(screen.queryByLabelText(/^Reason/)).toBeNull());
    };
    await run("Turn on", "Turn on");
    await run("Revoke key", "Revoke key");
    await run("Revoke account", "Revoke account");
    await run("Edit", "Save");
    await run("New key", "Create new key");
    click("Close");
    expect(writes(calls).map((c) => `${c.method} ${c.url}`)).toEqual([
      "POST /api/v2/api-accounts/a-1/switch", "POST /api/v2/api-account-keys/1111111111111111/revoke",
      "POST /api/v2/api-accounts/a-1/revoke", "PUT /api/v2/api-accounts/a-1", "POST /api/v2/api-accounts/a-1/keys",
    ]);
    expect(writes(calls)[0].body).toEqual({ enabled: true, reason: "why" });
    expect(writes(calls)[3].body).toMatchObject({ revision: 3, reason: "why", allowed_addresses: ["192.0.2.10/32"] });
  });

  it("asks twice before revoking all keys", async () => {
    const calls = mockApi((c) => c.method === "POST" ? { body: { ...view(), revoked_keys: 2 } } : undefined);
    render(<ApiAccountsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Revoke all keys" }));
    type(/^Reason/, "suspected leak");
    click("Continue");
    expect(await screen.findByText("Really revoke all keys?")).toBeInTheDocument();
    expect(writes(calls)).toHaveLength(0);
    click("Yes, revoke all keys");
    expect(await screen.findByTestId("api-accounts-notice")).toHaveTextContent("2 keys revoked. API access is off.");
    expect(writes(calls)[0]).toMatchObject({ url: "/api/v2/api-access/revoke-all", body: { reason: "suspected leak" } });
  });

  it("saves the product switch and shows the server's refusal", async () => {
    const calls = mockApi((c) => c.method === "PUT" ? { status: 400, body: { error: "KEY_VALIDITY_INVALID", message: "Enter how many days a new key is valid: 1 to 3650." } } : undefined);
    render(<ApiAccountsPanel />);
    fireEvent.click(await screen.findByRole("button", { name: "Change access" }));
    fireEvent.click(screen.getByLabelText("On"));
    type("Days a new key is valid", "9999");
    type(/^Reason/, "why");
    click("Save");
    expect(await screen.findByText(/1 to 3650\.$/, { selector: ".MuiAlert-message" })).toBeInTheDocument();
    expect(writes(calls)[0].body).toEqual({ enabled: true, key_validity_days: 9999, reason: "why" });
  });

  it("is locked for a session without the administration-read grant, such as aiview", async () => {
    const calls = mockApi();
    window.history.replaceState(null, "", "/?screen=administration&tab=access&section=api-accounts");
    render(<SessionContext.Provider value={{ displayName: "Synthetic viewer", roleTokens: [], permissions: [], canReadAdministration: false, onSignOut: () => {} }}>
      <AdministrationScreen />
    </SessionContext.Provider>);
    expect(await screen.findByText(/This account cannot view or change it/)).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "API accounts" })).toHaveAttribute("aria-selected", "true");
    expect(calls.filter((c) => c.url.includes("api-accounts"))).toHaveLength(0);
    window.history.replaceState(null, "", "/");
  });
});
