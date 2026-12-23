import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import type { EventTriggerReceiver, EventTriggerStatus } from "../src/auth/adminApi";
import { EventTriggerStatusBody, EventTriggerStatusView, isEventTriggerStatus } from "../src/product-modules/operations/eventtrigger/EventTriggerStatusView";
import { describeCounts } from "../src/product-modules/operations/eventtrigger/eventTriggerModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-01T12:00:00Z");
const REASON = "Pilot receiver change per the change ticket";
const GLOBAL_REF = ["GLO", "BAL"].join("");
const SOURCE_REF = ["EVSRC", "TANGO", "04"].join("-");
const VENDOR_REF = ["check", "point"].join("_");

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

function receiver(over: Partial<EventTriggerReceiver> = {}): EventTriggerReceiver {
  return {
    configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 },
    listening: true, problem: "NONE", warnings: [], mayWrite: false, ...over,
  };
}

function status(over: Partial<EventTriggerStatus> = {}): EventTriggerStatus {
  return {
    masked: false,
    generatedAt: NOW.toISOString(),
    killSwitch: { globalEnabled: true, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false },
    sourceStatusAvailable: true,
    eventSourceConfigured: true,
    emptyStateMessage: null,
    fallbackMessage: "Scheduled collection remains the fallback.",
    sources: [
      { sourceRef: "EVSRC-TANGO-04", vendor: "check_point", transport: "UDP_SYSLOG", livenessState: "PASSIVE_NO_HEARTBEAT", livenessHealthy: false,
        lastEventAt: "2026-12-01T11:55:00Z", lastHeartbeatAt: null, domainLabel: "DOM-TANGO-04", countsSinceStart: { policy_install: 3, login: 1 } },
    ],
    sourcesMore: 0,
    projection: { masked: false, projectedAt: NOW.toISOString(), units: [], fleetCoverageByVendor: {} },
    unitsMore: 0,
    traffic: null,
    receiver: receiver(),
    ...over,
  };
}

interface Call { readonly url: string; readonly method: string; readonly body: unknown }

/** A mocked server: the session CSRF endpoint, a status read that returns the queued bodies, and a canned answer per write. */
function stubServer(statuses: readonly unknown[], writes: Readonly<Record<string, { status: number; body: unknown }>> = {}) {
  const calls: Call[] = [];
  let reads = 0;
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const json = (body: unknown, code = 200) => Promise.resolve(new Response(JSON.stringify(body), { status: code }));
    if (url === "/session/status") return json({ csrf_token: "csrf-test" });
    // The pilot table and the rate caps read their own routes (own tests): a server without them answers 404, not recorded here.
    if (method === "GET" && (url.startsWith("/api/v2/event-trigger/pilot-measurement") || url === "/api/v2/event-trigger/receiver-limits" || url === "/api/v2/event-trigger/timing" || url === "/api/v2/event-trigger/silence-days" || url === "/api/v2/event-trigger/event-retention" || url === "/api/v2/event-trigger/counter-retention")) return json({}, 404);
    if (url === "/api/v2/event-trigger/status") { calls.push({ url, method, body: undefined }); return json(statuses[Math.min(reads++, statuses.length - 1)]); }
    calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const answer = writes[`${method} ${url}`];
    return answer ? json(answer.body, answer.status) : json({});
  }));
  return { calls, writeCalls: () => calls.filter((c) => c.method !== "GET") };
}

function typeInto(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function clickEnabled(name: string | RegExp) {
  await waitFor(() => expect(screen.getByRole("button", { name })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name }));
}

describe("Event trigger receiver card (read side)", () => {
  it("an older server body without receiver renders and reads UNKNOWN, never 'Not listening'", () => {
    const body = status();
    delete (body as { receiver?: unknown }).receiver;
    expect(isEventTriggerStatus(JSON.parse(JSON.stringify(body)))).toBe(true);
    render(withTheme(<EventTriggerStatusBody data={body} now={NOW} />));
    const card = screen.getByTestId("event-trigger-receiver");
    expect(card).toHaveAttribute("data-receiver-state", "UNKNOWN");
    expect(card).toHaveTextContent("The receiver state could not be read.");
    expect(card).not.toHaveTextContent("Not listening");
    expect(screen.queryByRole("button", { name: "Edit receiver" })).toBeNull();
  });

  it("receiver null is UNKNOWN too", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ receiver: null })} now={NOW} />));
    expect(screen.getByTestId("event-trigger-receiver")).toHaveAttribute("data-receiver-state", "UNKNOWN");
    expect(screen.getByTestId("receiver-problem")).toHaveTextContent("The receiver state could not be read.");
  });

  it("listening shows the pill, the configured and the effective transport and port and no problem sentence", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ receiver: receiver({ configured: { transport: "TCP", port: 6514 } }) })} now={NOW} />));
    const card = screen.getByTestId("event-trigger-receiver");
    expect(card).toHaveAttribute("data-receiver-state", "Listening");
    expect(card).toHaveTextContent("Listening");
    expect(screen.getByTestId("receiver-configured")).toHaveTextContent("TCP 6514");
    expect(screen.getByTestId("receiver-effective")).toHaveTextContent("UDP 5514");
    expect(screen.queryByTestId("receiver-problem")).toBeNull();
  });

  it.each([
    ["NOT_CONFIGURED", "No transport and port are set: nothing listens."],
    ["BIND_FAILED", "The port could not be bound: the stored setting is not in effect."],
    ["DEDUPE_KEY_MISSING", "No privacy HMAC key is configured: the listener is not started."],
  ] as const)("not listening with %s says its one sentence", (problem, sentence) => {
    render(withTheme(<EventTriggerStatusBody data={status({ receiver: receiver({ listening: false, problem,
      effective: { transport: null, port: null } }) })} now={NOW} />));
    const card = screen.getByTestId("event-trigger-receiver");
    expect(card).toHaveAttribute("data-receiver-state", "Not listening");
    expect(screen.getByTestId("receiver-problem")).toHaveTextContent(sentence);
    expect(screen.getByTestId("receiver-effective")).toHaveTextContent("not set");
  });

  it("PRIVILEGED_PORT is a warning line and does not hide the listening state", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ receiver: receiver({ warnings: ["PRIVILEGED_PORT"], configured: { transport: "UDP", port: 514 } }) })} now={NOW} />));
    expect(screen.getByTestId("receiver-warning")).toHaveTextContent("Port below 1024 is privileged");
    expect(screen.getByTestId("event-trigger-receiver")).toHaveAttribute("data-receiver-state", "Listening");
  });
});

describe("Event trigger sources (read side)", () => {
  it("prints domain label, count chips and the label that says what is counted", () => {
    render(withTheme(<EventTriggerStatusBody data={status()} now={NOW} />));
    const row = screen.getByTestId("event-trigger-source-0");
    expect(row).toHaveTextContent("DOM-TANGO-04");
    expect(within(row).getByTestId("source-counts")).toHaveTextContent("policy_install: 3");
    expect(within(row).getByTestId("source-counts")).toHaveTextContent("login: 1");
    expect(screen.getByText("since the pod started (not stored)")).toBeInTheDocument();
    expect(row).toHaveTextContent("5 min ago");
  });

  it("null or absent counts print 'not measured', never 0", () => {
    const base = status().sources[0];
    render(withTheme(<EventTriggerStatusBody data={status({ sources: [
      { ...base, countsSinceStart: null },
      { ...base, sourceRef: "EVSRC-TANGO-05", countsSinceStart: undefined, domainLabel: null },
    ] })} now={NOW} />));
    for (const i of [0, 1]) {
      const row = screen.getByTestId(`event-trigger-source-${i}`);
      expect(within(row).getByTestId("source-counts-not-measured")).toHaveTextContent("not measured");
      expect(row).not.toHaveTextContent(/: 0\b/);
    }
  });

  it("shows four chips and '+N more' beyond four", () => {
    const counts = { a_word: 9, b_word: 8, c_word: 7, d_word: 6, e_word: 5, f_word: 4 };
    expect(describeCounts(counts).chips).toEqual(["a_word: 9", "b_word: 8", "c_word: 7", "d_word: 6"]);
    render(withTheme(<EventTriggerStatusBody data={status({ sources: [{ ...status().sources[0], countsSinceStart: counts }] })} now={NOW} />));
    const cell = screen.getByTestId("source-counts");
    expect(cell).toHaveTextContent("d_word: 6");
    expect(cell).not.toHaveTextContent("e_word");
    expect(screen.getByTestId("source-counts-more")).toHaveTextContent("+2 more");
  });
});

describe("Event trigger sources: the last received frame", () => {
  it("shows the age, 'none since the pod started', 'not measured' or the not-reported word, never one for another", () => {
    const base = status().sources[0];
    render(withTheme(<EventTriggerStatusBody data={status({ sources: [
      { ...base, vendor: "PALO_ALTO", lastReceivedAt: "2026-12-01T11:58:00Z" },
      { ...base, sourceRef: "EVSRC-TANGO-05", lastReceivedAt: null },
      { ...base, sourceRef: "EVSRC-TANGO-06", lastReceivedAt: null, countsSinceStart: null },
      { ...base, sourceRef: "EVSRC-TANGO-07" },
    ] })} now={NOW} />));
    const cell = (i: number) => within(screen.getByTestId(`event-trigger-source-${i}`)).getByTestId("source-last-received");
    expect(cell(0)).toHaveTextContent("2 min ago");
    expect(screen.getByTestId("event-trigger-source-0")).toHaveTextContent("Palo Alto firewall");
    expect(cell(1)).toHaveTextContent("none since the pod started");
    expect(cell(2)).toHaveTextContent("not measured");
    expect(cell(3)).not.toHaveTextContent("none since the pod started");
    expect(cell(3)).not.toHaveTextContent("not measured");
  });
});

describe("read-only sessions see no write control", () => {
  it.each([
    ["mayWrite false", receiver({ mayWrite: false })],
    ["receiver null", null],
    ["receiver absent", undefined],
  ] as const)("%s", (_name, r) => {
    const data = status({ receiver: r, killSwitch: { globalEnabled: true, haltedVendors: ["check_point"], haltedVendorsMore: 0, haltedSources: ["EVSRC-TANGO-04"], haltedSourcesMore: 0, failClosedUnknown: false } });
    render(withTheme(<EventTriggerStatusBody data={data} now={NOW} />));
    expect(screen.queryByRole("button", { name: /edit receiver/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /enroll source/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /^remove/i })).toBeNull();
    expect(screen.queryByTestId("event-trigger-kill-switch-controls")).toBeNull();
    expect(screen.queryAllByRole("switch")).toHaveLength(0);
  });

  it("an empty source list offers no Enroll button to a read-only session", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ sources: [], eventSourceConfigured: false })} now={NOW} />));
    expect(screen.queryByRole("button", { name: /enroll source/i })).toBeNull();
  });
});

describe("security_admin writes (mayWrite true)", () => {
  async function renderAdmin(over: Partial<EventTriggerStatus> = {}, writes: Record<string, { status: number; body: unknown }> = {}) {
    const first = status({ receiver: receiver({ mayWrite: true }), ...over });
    const after = status({ receiver: receiver({ mayWrite: true, configured: { transport: "TCP", port: 6514 } }), ...over });
    const server = stubServer([first, after], writes);
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    await screen.findByTestId("event-trigger-receiver");
    return server;
  }

  it("first load calls only the status route", async () => {
    const server = await renderAdmin();
    expect(server.calls.map((c) => `${c.method} ${c.url}`)).toEqual(["GET /api/v2/event-trigger/status"]);
  });

  it("sets the receiver with exactly the pinned body, then re-reads the status", async () => {
    const server = await renderAdmin({}, { "PUT /api/v2/event-trigger/receiver": { status: 200, body: { receiver: receiver() } } });
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText("Transport"), { target: { value: "TCP" } });
    typeInto("Port", "6514");
    typeInto("Reason", REASON);
    await clickEnabled("Save receiver");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(server.writeCalls()).toEqual([{ url: "/api/v2/event-trigger/receiver", method: "PUT", body: { transport: "TCP", port: 6514, reason: REASON } }]);
    await waitFor(() => expect(screen.getByTestId("receiver-configured")).toHaveTextContent("TCP 6514"));
    expect(server.calls.filter((c) => c.method === "GET")).toHaveLength(2);
  });

  it("'Do not listen' sends transport NONE and port null", async () => {
    const server = await renderAdmin();
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    fireEvent.change(screen.getByLabelText("Transport"), { target: { value: "NONE" } });
    typeInto("Reason", REASON);
    await clickEnabled("Save receiver");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toEqual({ transport: "NONE", port: null, reason: REASON });
  });

  it("refuses a 70000 port and a 7-character reason before sending, and says why", async () => {
    const server = await renderAdmin();
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    typeInto("Port", "70000");
    typeInto("Reason", REASON);
    expect(screen.getByRole("button", { name: "Save receiver" })).toBeDisabled();
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("Enter a port from 1 to 65535.");
    typeInto("Port", "5514");
    typeInto("Reason", "1234567");
    expect(screen.getByRole("button", { name: "Save receiver" })).toBeDisabled();
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("at least 8 characters");
    expect(screen.getByTestId("reason-counter")).toHaveTextContent("7 / 500");
    expect(server.writeCalls()).toHaveLength(0);
  });

  it("a privileged port warns in the dialog but still saves", async () => {
    const server = await renderAdmin();
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    typeInto("Port", "514");
    typeInto("Reason", REASON);
    expect(screen.getByTestId("receiver-dialog-privileged-warning")).toBeInTheDocument();
    await clickEnabled("Save receiver");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toMatchObject({ port: 514 });
  });

  it("a port the cluster does not expose warns in the dialog and on the card, 5514 does not", async () => {
    await renderAdmin();
    expect(screen.queryByTestId("receiver-port-exposure")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    typeInto("Port", "5514");
    expect(screen.queryByTestId("receiver-dialog-port-exposure")).toBeNull();
    typeInto("Port", "6514");
    expect(screen.getByTestId("receiver-dialog-port-exposure")).toHaveTextContent("The cluster exposes UDP and TCP 5514 only");
  });

  it("a stored port other than 5514 says it on the card", () => {
    render(withTheme(<EventTriggerStatusBody data={status({ receiver: receiver({ configured: { transport: "UDP", port: 6514 } }) })} now={NOW} />));
    expect(screen.getByTestId("receiver-port-exposure")).toHaveTextContent("The cluster exposes UDP and TCP 5514 only");
  });

  it("enrolls a firewall of another vendor with its vendor word", async () => {
    const server = await renderAdmin({}, { "POST /api/v2/event-trigger/sources": { status: 201, body: { source: {} } } });
    fireEvent.click(screen.getByRole("button", { name: "Enroll source" }));
    await screen.findByRole("dialog");
    fireEvent.change(screen.getByLabelText("Vendor"), { target: { value: "FORTIGATE" } });
    typeInto("Source id", "EVSRC-TANGO-11");
    typeInto("Source address", "192.0.2.11");
    typeInto("Reason", REASON);
    await clickEnabled("Enroll");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toEqual({ sourceId: "EVSRC-TANGO-11", sourceAddress: "192.0.2.11", vendor: "FORTIGATE",
      domainLabel: null, reason: REASON });
  });

  it("a server 400 shows its message and code as sent, keeps the dialog open and changes nothing", async () => {
    const server = await renderAdmin({}, { "PUT /api/v2/event-trigger/receiver": { status: 400, body: { code: "RECEIVER_PORT_INVALID", message: "The port is not accepted by the receiver." } } });
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    typeInto("Port", "5514");
    typeInto("Reason", REASON);
    await clickEnabled("Save receiver");
    const failure = await screen.findByTestId("write-failure");
    expect(failure).toHaveTextContent("The port is not accepted by the receiver.");
    expect(failure).toHaveTextContent("RECEIVER_PORT_INVALID");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(server.calls.filter((c) => c.method === "GET")).toHaveLength(1);
    expect(screen.getByTestId("receiver-configured")).toHaveTextContent("UDP 5514");
  });

  it("the Save button is disabled while its request is in flight", async () => {
    let release: (r: Response) => void = () => {};
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      if (url === "/session/status") return json({ csrf_token: "csrf-test" });
      if (url === "/api/v2/event-trigger/status") return json(status({ receiver: receiver({ mayWrite: true }) }));
      if (init?.method === "PUT") return new Promise<Response>((resolve) => { release = resolve; });
      return json({});
    });
    vi.stubGlobal("fetch", fetchMock);
    render(withTheme(<EventTriggerStatusView now={NOW} />));
    await screen.findByTestId("event-trigger-receiver");
    fireEvent.click(screen.getByRole("button", { name: "Edit receiver" }));
    await screen.findByRole("dialog");
    typeInto("Port", "5514");
    typeInto("Reason", REASON);
    await clickEnabled("Save receiver");
    await waitFor(() => expect(screen.getByRole("button", { name: "Saving…" })).toBeDisabled());
    release(new Response(JSON.stringify({ receiver: receiver() }), { status: 200 }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("enrolls a source with exactly the pinned body (empty domain label sends null)", async () => {
    const server = await renderAdmin({}, { "POST /api/v2/event-trigger/sources": { status: 201, body: { source: {} } } });
    fireEvent.click(screen.getByRole("button", { name: "Enroll source" }));
    await screen.findByRole("dialog");
    typeInto("Source id", "EVSRC-TANGO-09");
    typeInto("Source address", "192.0.2.9");
    typeInto("Reason", REASON);
    await clickEnabled("Enroll");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(server.writeCalls()).toEqual([{ url: "/api/v2/event-trigger/sources", method: "POST",
      body: { sourceId: "EVSRC-TANGO-09", sourceAddress: "192.0.2.9", domainLabel: null, reason: REASON } }]);
  });

  it("enrolls with a domain label and from the empty state", async () => {
    const server = await renderAdmin({ sources: [], eventSourceConfigured: false });
    fireEvent.click(screen.getByRole("button", { name: "Enroll source" }));
    await screen.findByRole("dialog");
    typeInto("Source id", "EVSRC-TANGO-10");
    typeInto("Source address", "198.51.100.10");
    typeInto(/Domain label/, "DOM-TANGO-10");
    typeInto("Reason", REASON);
    await clickEnabled("Enroll");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toEqual({ sourceId: "EVSRC-TANGO-10", sourceAddress: "198.51.100.10", domainLabel: "DOM-TANGO-10", reason: REASON });
  });

  it("removes a source after a confirm with a required reason", async () => {
    const server = await renderAdmin({}, { "POST /api/v2/event-trigger/sources/EVSRC-TANGO-04/remove": { status: 200, body: { removed: true } } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Remove EVSRC-TANGO-04" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Remove EVSRC-TANGO-04" }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("EVSRC-TANGO-04");
    expect(screen.getByRole("button", { name: "Remove source" })).toBeDisabled();
    typeInto("Reason", REASON);
    await clickEnabled("Remove source");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(server.writeCalls()).toEqual([{ url: "/api/v2/event-trigger/sources/EVSRC-TANGO-04/remove", method: "POST", body: { reason: REASON } }]);
  });

  it("flips the global kill switch on with the extra confirm sentence and the pinned body", async () => {
    const off = { globalEnabled: false, haltedVendors: [], haltedVendorsMore: 0, haltedSources: [], haltedSourcesMore: 0, failClosedUnknown: false };
    const server = await renderAdmin({ killSwitch: off }, { "PUT /api/v2/event-trigger/kill-switch": { status: 200, body: { killSwitch: { ...off, globalEnabled: true } } } });
    expect(screen.getByTestId("event-trigger-kill-switch-controls")).toHaveTextContent("Off: nothing can start an event-triggered collection; policy is collected by the schedule only");
    fireEvent.click(screen.getByRole("switch", { name: "Global kill switch" }));
    await screen.findByRole("dialog");
    expect(screen.getByTestId("global-on-confirm")).toHaveTextContent("Events can then start a policy collection.");
    expect(screen.getByRole("button", { name: "Turn on" })).toBeDisabled();
    typeInto("Reason", REASON);
    await clickEnabled("Turn on");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(server.writeCalls()).toEqual([{ url: "/api/v2/event-trigger/kill-switch", method: "PUT", body: { level: "GLOBAL", key: GLOBAL_REF, enabled: true, reason: REASON } }]);
  });

  it("turning the global switch off needs no extra sentence", async () => {
    const server = await renderAdmin();
    fireEvent.click(screen.getByRole("switch", { name: "Global kill switch" }));
    await screen.findByRole("dialog");
    expect(screen.queryByTestId("global-on-confirm")).toBeNull();
    typeInto("Reason", REASON);
    await clickEnabled("Turn off");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toEqual({ level: "GLOBAL", key: GLOBAL_REF, enabled: false, reason: REASON });
  });

  it("turns a halted vendor and a halted source back on with their levels and keys", async () => {
    const halted = { globalEnabled: true, haltedVendors: ["check_point"], haltedVendorsMore: 0, haltedSources: ["EVSRC-TANGO-04"], haltedSourcesMore: 0, failClosedUnknown: false };
    const server = await renderAdmin({ killSwitch: halted });
    fireEvent.click(screen.getByRole("switch", { name: "Vendor switch Check Point" }));
    await screen.findByRole("dialog");
    typeInto("Reason", REASON);
    await clickEnabled("Turn on");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(1));
    expect(server.writeCalls()[0].body).toEqual({ level: "VENDOR", key: VENDOR_REF, enabled: true, reason: REASON });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(screen.getByRole("switch", { name: "Source switch EVSRC-TANGO-04" })).toBeEnabled());
    fireEvent.click(screen.getByRole("switch", { name: "Source switch EVSRC-TANGO-04" }));
    await screen.findByRole("dialog");
    typeInto("Reason", REASON);
    await clickEnabled("Turn on");
    await waitFor(() => expect(server.writeCalls()).toHaveLength(2));
    expect(server.writeCalls()[1].body).toEqual({ level: "EVENT_SOURCE", key: SOURCE_REF, enabled: true, reason: REASON });
  });

  it("a refused kill-switch change shows the server message and leaves the switch as the status says", async () => {
    await renderAdmin({}, { "PUT /api/v2/event-trigger/kill-switch": { status: 409, body: { code: "KILL_SWITCH_CONFLICT", message: "Another change is in progress." } } });
    fireEvent.click(screen.getByRole("switch", { name: "Global kill switch" }));
    await screen.findByRole("dialog");
    typeInto("Reason", REASON);
    await clickEnabled("Turn off");
    expect(await screen.findByTestId("write-failure")).toHaveTextContent("Another change is in progress.");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Global kill switch", hidden: true })).toBeChecked();
  });
});
