import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { TufinSettingsPanel } from "../src/app-shell/admin/settings/TufinSettingsPanel";
import type { TufinSettings } from "../src/auth/tufinSettingsApi";

// Synthetic data only; the password is made at run time.
const SECRET = `synthetic-${Math.random().toString(36).slice(2)}`;
const BASE = "/api/v2/access-path-reports/settings";
const certificate = {
  certificateId: "pending-1", subject: "FW-TANGO-04", issuer: "FW-JULIET-06",
  notAfter: "2030-01-01T00:00:00Z", fingerprintSha256: "a".repeat(64),
};
const view = (over: Partial<TufinSettings> = {}): TufinSettings => ({
  url: "https://tufin.example", enabled: true, passwordSetAt: "2026-12-24T08:00:00Z", state: "NOT_TESTED",
  lastTest: null, acceptedCertificate: null, pendingCertificate: null, ...over,
});
const empty = view({ url: "", enabled: false, passwordSetAt: null, state: "NOT_SET_UP" });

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

describe("TufinSettingsPanel", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("saves URL, user and password once and never renders the password again", async () => {
    const calls = mockApi({ get: { body: empty } });
    render(<TufinSettingsPanel />);
    expect(await screen.findByTestId("tufin-state")).toHaveTextContent("State: Not set up");
    expect(screen.getByTestId("tufin-login")).toHaveTextContent("Login: not set");
    expect(button("Test connection")).toBeDisabled();
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");

    type("Tufin URL", "https://tufin.example/securetrack");
    type("User name", "synthetic-reader");
    type("Password", SECRET);
    fireEvent.click(screen.getByLabelText("Use Tufin"));
    fireEvent.click(button("Save"));

    expect(await screen.findByTestId("tufin-notice")).toHaveTextContent("Saved.");
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual(
      { url: "https://tufin.example/securetrack", username: "synthetic-reader", password: SECRET, enabled: true });
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("User name")).toHaveValue("");
    expect(screen.getByLabelText("Tufin URL")).toHaveValue("https://tufin.example");
    expect(screen.getByTestId("tufin-login")).toHaveTextContent("Login: set, last changed");
    expect(document.body.innerHTML).not.toContain(SECRET);
    expect(document.body.innerHTML).not.toContain("synthetic-reader");
  });

  it("keeps the stored login when the fields are left empty, and tests only saved values", async () => {
    const calls = mockApi({ put: { body: view({ enabled: false, state: "OFF" }) } });
    render(<TufinSettingsPanel />);
    await screen.findByTestId("tufin-state");
    expect(button("Save")).toBeDisabled();
    expect(button("Test connection")).toBeEnabled();
    fireEvent.click(screen.getByLabelText("Use Tufin"));
    expect(button("Test connection")).toBeDisabled();
    fireEvent.click(button("Save"));
    await waitFor(() => expect(screen.getByTestId("tufin-state")).toHaveTextContent("State: Off"));
    expect(calls.find((c) => c.method === "PUT")?.body).toEqual(
      { url: "https://tufin.example", username: "", password: "", enabled: false });
  });

  it("shows the first certificate, accepts it and then reads working", async () => {
    const calls = mockApi({
      test: { body: view({ state: "FAILING", pendingCertificate: certificate,
        lastTest: { result: "CERTIFICATE_NOT_ACCEPTED", at: "2026-12-24T08:01:00Z" },
        test: { result: "CERTIFICATE_NOT_ACCEPTED", devices: null, sent: true } }) },
      accept: { body: view({ acceptedCertificate: certificate }) },
    });
    render(<TufinSettingsPanel />);
    await screen.findByTestId("tufin-state");
    fireEvent.click(button("Test connection"));
    const block = await screen.findByTestId("tufin-pending-certificate");
    for (const shown of ["Certificate not accepted yet", "Subject: FW-TANGO-04", "Issuer: FW-JULIET-06", "Expires:", "a".repeat(64)]) {
      expect(block).toHaveTextContent(shown);
    }
    fireEvent.click(button("Accept this certificate"));
    expect(await screen.findByTestId("tufin-accepted-certificate")).toHaveTextContent("a".repeat(64));
    expect(screen.queryByTestId("tufin-pending-certificate")).not.toBeInTheDocument();
    expect(calls.find((c) => c.url.endsWith("/certificate"))?.body).toEqual({ certificateId: "pending-1" });

    vi.restoreAllMocks();
    mockApi({ test: { body: view({ state: "WORKING", acceptedCertificate: certificate,
      lastTest: { result: "WORKING", at: "2026-12-24T08:02:00Z" }, test: { result: "WORKING", devices: 12, sent: true } }) } });
    fireEvent.click(button("Test connection"));
    await waitFor(() => expect(screen.getByTestId("tufin-state")).toHaveTextContent("State: Working"));
    expect(screen.getByTestId("tufin-test-result")).toHaveTextContent("Devices this account can read: 12.");
    expect(screen.getByTestId("tufin-last-test")).toHaveTextContent("Last test");
  });

  it.each([
    ["LOGIN_REFUSED", true, "It was sent once and is not sent again until you save the password."],
    ["LOGIN_REFUSED", false, "Not sent again"],
    ["NO_PERMISSION", true, "No read permission"],
    ["UNREACHABLE", true, "Not reachable"],
    ["CERTIFICATE_CHANGED", true, "Certificate changed. No login was sent."],
    ["TLS_REFUSED", true, "secure connection could not be set up"],
    ["UNEXPECTED_ANSWER", true, "not as SecureTrack does"],
  ] as const)("says %s in plain words (sent %s)", async (result, sent, words) => {
    mockApi({ test: { body: view({ state: "FAILING", lastTest: { result, at: "2026-12-24T08:01:00Z" },
      test: { result, devices: null, sent } }) } });
    render(<TufinSettingsPanel />);
    await screen.findByTestId("tufin-state");
    fireEvent.click(button("Test connection"));
    expect(await screen.findByTestId("tufin-test-result")).toHaveTextContent(words);
    expect(screen.getByTestId("tufin-state")).toHaveTextContent("State: Failing");
  });

  it("warns about a changed certificate and never reads an untested connection as working", async () => {
    mockApi({ get: { body: view({ acceptedCertificate: certificate,
      pendingCertificate: { ...certificate, certificateId: "pending-2", fingerprintSha256: "b".repeat(64) } }) } });
    render(<TufinSettingsPanel />);
    expect(await screen.findByTestId("tufin-state")).toHaveTextContent("State: Not tested");
    expect(screen.getByTestId("tufin-pending-certificate")).toHaveTextContent("Certificate changed");
  });

  it("shows a server refusal of the save and keeps what was typed", async () => {
    mockApi({ put: { status: 400, body: { message: "Enter the Tufin address as https://server or https://server:port." } } });
    render(<TufinSettingsPanel />);
    await screen.findByTestId("tufin-state");
    type("Tufin URL", "http://tufin.example");
    fireEvent.click(button("Save"));
    expect(await screen.findByTestId("tufin-problem")).toHaveTextContent("https://server");
    expect(screen.getByLabelText("Tufin URL")).toHaveValue("http://tufin.example");
  });

  it("shows nothing of the connection to a role the server refuses", async () => {
    mockApi({ get: { status: 403, body: { error: "NOT_PERMITTED" } } });
    render(<TufinSettingsPanel />);
    expect(await screen.findByText(/This needs the Security Admin role/)).toBeInTheDocument();
    expect(screen.queryByTestId("tufin-settings")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Tufin URL")).not.toBeInTheDocument();
  });
});
