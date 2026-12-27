import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { SplunkSettingsPanel } from "../src/app-shell/admin/settings/SplunkSettingsPanel";
import type { SplunkSettings } from "../src/auth/splunkSettingsApi";

// Synthetic data only; the token is made at run time.
const TOKEN = `synthetic-${Math.random().toString(36).slice(2)}`;
const BASE = "/api/v2/config/splunk";
const certificate = {
  certificateId: "pending-1", subject: "FW-TANGO-04", issuer: "FW-JULIET-06",
  notAfter: "2030-01-01T00:00:00Z", fingerprintSha256: "a".repeat(64),
};
const view = (over: Partial<SplunkSettings> = {}): SplunkSettings => ({
  url: "https://splunk.example:8089", enabled: true, userName: "svc-synthetic", index: "checkpoint", sourceType: "cp_log",
  tokenSetAt: "2026-12-27T08:00:00Z", state: "NOT_TESTED", lastTest: null, acceptedCertificates: [],
  pendingCertificates: [], ...over,
});
const empty = view({ url: "", enabled: false, userName: "", tokenSetAt: null, state: "NOT_SET_UP" });

interface Call { readonly url: string; readonly method: string; readonly body: any }
type Reply = { status?: number; body: unknown };

function mockApi(replies: { get?: Reply; put?: Reply; test?: Reply; accept?: Reply }): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const reply = (r: Reply) => new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "Content-Type": "application/json" } });
    if (url.includes("/session/status")) return reply({ body: { csrf_token: "csrf-test-token" } });
    calls.push({ url, method, body });
    if (url.endsWith(`${BASE}/test`)) return reply(replies.test ?? { status: 404, body: {} });
    if (url.endsWith(`${BASE}/certificate`)) return reply(replies.accept ?? { status: 404, body: {} });
    if (url.endsWith(BASE) && method === "PUT") return reply(replies.put ?? { body: view() });
    if (url.endsWith(BASE)) return reply(replies.get ?? { body: view() });
    return reply({ status: 404, body: {} });
  });
  return calls;
}

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const button = (name: string) => screen.getByRole("button", { name });

describe("SplunkSettingsPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("starts with the Check Point defaults, saves the token once and never renders it again", async () => {
    const calls = mockApi({ get: { body: empty } });
    render(<SplunkSettingsPanel />);
    expect(await screen.findByTestId("splunk-state")).toHaveTextContent("State: Not set up");
    expect(screen.getByTestId("splunk-token")).toHaveTextContent("Token: not set");
    expect(screen.getByLabelText("Check Point index")).toHaveValue("checkpoint");
    expect(screen.getByLabelText("Check Point source type")).toHaveValue("cp_log");
    expect(screen.getByTestId("splunk-settings")).toHaveTextContent(
      "A token of the HTTP Event Collector only sends data in and does not work here.");
    expect(screen.getByLabelText("Token")).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("Token")).not.toHaveAttribute("maxlength");
    expect(button("Test connection")).toBeDisabled();

    type("Splunk address", "https://splunk.example/en-GB/app");
    type("User name", "svc-synthetic");
    type("Token", TOKEN);
    fireEvent.click(screen.getByLabelText("Use Splunk"));
    fireEvent.click(button("Save"));

    expect(await screen.findByTestId("splunk-notice")).toHaveTextContent("Saved.");
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual({
      url: "https://splunk.example/en-GB/app", userName: "svc-synthetic", token: TOKEN, index: "checkpoint",
      sourceType: "cp_log", enabled: true,
    });
    expect(screen.getByLabelText("Token")).toHaveValue("");
    expect(screen.getByLabelText("Splunk address")).toHaveValue("https://splunk.example:8089");
    expect(screen.getByTestId("splunk-token")).toHaveTextContent("Token: set, last changed");
    expect(document.body.innerHTML).not.toContain(TOKEN);
  });

  it("keeps the stored token when the field is left empty, and tests only saved values", async () => {
    const calls = mockApi({ put: { body: view({ enabled: false, state: "OFF" }) } });
    render(<SplunkSettingsPanel />);
    await screen.findByTestId("splunk-state");
    expect(button("Save")).toBeDisabled();
    expect(button("Test connection")).toBeEnabled();
    fireEvent.click(screen.getByLabelText("Use Splunk"));
    expect(button("Test connection")).toBeDisabled();
    fireEvent.click(button("Save"));
    await waitFor(() => expect(screen.getByTestId("splunk-state")).toHaveTextContent("State: Off"));
    expect(calls.find((c) => c.method === "PUT")?.body).toMatchObject({ token: "", enabled: false });
  });

  it("shows the first certificate, accepts it and then reads working", async () => {
    const calls = mockApi({
      test: { body: view({ state: "FAILING", pendingCertificates: [certificate],
        lastTest: { result: "CERTIFICATE_NOT_ACCEPTED", userMatches: null, at: "2026-12-27T08:01:00Z" },
        test: { result: "CERTIFICATE_NOT_ACCEPTED", userMatches: null, sent: false } }) },
      accept: { body: view({ acceptedCertificates: [certificate] }) },
    });
    render(<SplunkSettingsPanel />);
    await screen.findByTestId("splunk-state");
    fireEvent.click(button("Test connection"));
    const block = await screen.findByTestId("splunk-pending-certificate");
    for (const shown of ["Certificate not accepted yet", "Subject: FW-TANGO-04", "Issuer: FW-JULIET-06", "Expires:", "a".repeat(64)]) {
      expect(block).toHaveTextContent(shown);
    }
    fireEvent.click(button("Accept this certificate"));
    expect(await screen.findByTestId("splunk-accepted-certificate")).toHaveTextContent("a".repeat(64));
    expect(screen.queryByTestId("splunk-pending-certificate")).not.toBeInTheDocument();
    expect(calls.find((c) => c.url.endsWith("/certificate"))?.body).toEqual({ certificateId: "pending-1" });

    vi.restoreAllMocks();
    mockApi({ test: { body: view({ state: "WORKING", acceptedCertificates: [certificate],
      lastTest: { result: "WORKING", userMatches: true, at: "2026-12-27T08:02:00Z" },
      test: { result: "WORKING", userMatches: true, sent: true } }) } });
    fireEvent.click(button("Test connection"));
    await waitFor(() => expect(screen.getByTestId("splunk-state")).toHaveTextContent("State: Working"));
    expect(screen.getByTestId("splunk-test-result")).toHaveTextContent("The token belongs to the user name entered.");
    expect(screen.getByTestId("splunk-last-test")).toHaveTextContent("Last test");
  });

  it("shows a second server's certificate beside the accepted one and accepts exactly that one", async () => {
    const other = { ...certificate, certificateId: "pending-2", subject: "FW-BRAVO-02", fingerprintSha256: "b".repeat(64) };
    const third = { ...certificate, certificateId: "pending-3", fingerprintSha256: "c".repeat(64) };
    const calls = mockApi({
      test: { body: view({ acceptedCertificates: [certificate], pendingCertificates: [other, third] }) },
      accept: { body: view({ acceptedCertificates: [certificate, third], pendingCertificates: [other] }) },
    });
    render(<SplunkSettingsPanel />);
    await screen.findByTestId("splunk-state");
    fireEvent.click(button("Test connection"));
    const waiting = await screen.findAllByTestId("splunk-pending-certificate");
    expect(waiting).toHaveLength(2);
    expect(waiting[0]).toHaveTextContent("Another certificate");
    expect(waiting[0]).toHaveTextContent("the accepted ones stay accepted");
    const accept = within(waiting[1]!).getByRole("button", { name: "Accept this certificate" });
    await waitFor(() => expect(accept).toBeEnabled());
    fireEvent.click(accept);
    await waitFor(() => expect(screen.getAllByTestId("splunk-pending-certificate")).toHaveLength(1));
    expect(calls.find((c) => c.url.endsWith("/certificate"))?.body).toEqual({ certificateId: "pending-3" });
    const accepted = screen.getByTestId("splunk-accepted-certificate");
    expect(accepted).toHaveTextContent("Accepted certificates (2)");
    expect(accepted).toHaveTextContent("c".repeat(64));
  });

  it.each([
    ["WORKING", false, true, "another user than the user name entered", "State: Working"],
    ["LOGIN_REFUSED", null, true, "It was sent once and is not sent again until you save the token.", "State: Failing"],
    ["LOGIN_REFUSED", null, false, "Not sent again", "State: Failing"],
    ["NO_PERMISSION", null, true, "No permission", "State: Failing"],
    ["UNREACHABLE", null, true, "Not reachable", "State: Failing"],
    ["CERTIFICATE_CHANGED", null, false, "The address showed a certificate that is not accepted. No token was sent.", "State: Failing"],
    ["TLS_REFUSED", null, false, "secure connection could not be set up", "State: Failing"],
    ["UNEXPECTED_ANSWER", null, true, "not as expected of a Splunk management port", "State: Failing"],
  ] as const)("says %s in plain words (user matches %s, sent %s)", async (result, userMatches, sent, words, state) => {
    mockApi({ test: { body: view({ state: result === "WORKING" ? "WORKING" : "FAILING",
      lastTest: { result, userMatches, at: "2026-12-27T08:01:00Z" }, test: { result, userMatches, sent } }) } });
    render(<SplunkSettingsPanel />);
    await screen.findByTestId("splunk-state");
    fireEvent.click(button("Test connection"));
    expect(await screen.findByTestId("splunk-test-result")).toHaveTextContent(words);
    expect(screen.getByTestId("splunk-state")).toHaveTextContent(state);
  });

  it("shows a server refusal of the save and keeps what was typed", async () => {
    mockApi({ put: { status: 400, body: { message: "The index is a plain name." } } });
    render(<SplunkSettingsPanel />);
    await screen.findByTestId("splunk-state");
    type("Check Point index", "cp*");
    fireEvent.click(button("Save"));
    expect(await screen.findByTestId("splunk-problem")).toHaveTextContent("plain name");
    expect(screen.getByLabelText("Check Point index")).toHaveValue("cp*");
  });

  it("shows nothing of the connection to a role the server refuses", async () => {
    mockApi({ get: { status: 403, body: { error: "NOT_PERMITTED" } } });
    render(<SplunkSettingsPanel />);
    expect(await screen.findByText(/This needs the Security Admin role/)).toBeInTheDocument();
    expect(screen.queryByTestId("splunk-settings")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Splunk address")).not.toBeInTheDocument();
  });
});
