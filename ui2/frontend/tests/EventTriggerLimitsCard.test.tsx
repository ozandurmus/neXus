import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { EventTriggerLimitsCard } from "../src/product-modules/operations/eventtrigger/EventTriggerLimitsCard";
import { changedLimits, limitProblem, limitsFieldsProblem, readLimits } from "../src/product-modules/operations/eventtrigger/eventTriggerPilotModel";
import { m3Theme } from "../src/theme/m3Theme";

const NOW = new Date("2026-12-05T12:00:00Z");
const REASON = "Tighten the cap during the pilot window";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(NOW);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const CEILINGS = { per_source_rate_per_sec: 100, per_source_burst: 200, global_rate_per_sec: 1000, global_burst: 2000 };

function limits(over: Record<string, unknown> = {}) {
  return {
    source: "DEFAULT",
    per_source_rate_per_sec: null, per_source_burst: null, global_rate_per_sec: null, global_burst: null,
    effective_per_source_rate_per_sec: 100, effective_per_source_burst: 200, effective_global_rate_per_sec: 1000, effective_global_burst: 2000,
    ceilings: CEILINGS, updated_at: null, may_write: false, ...over,
  };
}

interface Call { readonly method: string; readonly body: unknown }
interface Reply { readonly status: number; readonly body: unknown }

/** GET answers come from the queue (the last one repeats); a PUT answers with `put`. */
function stubServer(gets: readonly Reply[], put: Reply = { status: 200, body: {} }) {
  const calls: Call[] = [];
  let reads = 0;
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const json = (r: Reply) => Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status }));
    if (url === "/session/status") return json({ status: 200, body: { csrf_token: "csrf-test" } });
    if (url !== "/api/v2/event-trigger/receiver-limits") return json({ status: 404, body: {} });
    calls.push({ method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return method === "PUT" ? json(put) : json(gets[Math.min(reads++, gets.length - 1)]);
  }));
  return { calls, puts: () => calls.filter((c) => c.method === "PUT"), gets: () => calls.filter((c) => c.method === "GET") };
}

function mount() {
  return render(<ThemeProvider theme={m3Theme}><EventTriggerLimitsCard now={NOW} /></ThemeProvider>);
}

const ok = (l: Record<string, unknown>): Reply => ({ status: 200, body: { limits: l } });

async function openEditor() {
  fireEvent.click(await screen.findByRole("button", { name: "Edit rate caps" }));
  return screen.getByRole("dialog");
}

function setField(label: RegExp | string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("Receiver rate caps card (read side)", () => {
  it("says in words that the receiver ships with these values, and shows stored, effective and ceiling for all four caps", async () => {
    stubServer([ok(limits())]);
    mount();
    await screen.findByTestId("limits-default");
    expect(screen.getByTestId("limits-default")).toHaveTextContent("the receiver ships with these values");
    const row = screen.getByTestId("limit-global_rate_per_sec");
    expect(within(row).getByTestId("limit-stored")).toHaveTextContent("not stored");
    expect(within(row).getByTestId("limit-effective")).toHaveTextContent("1,000");
    expect(within(row).getByTestId("limit-ceiling")).toHaveTextContent("1,000");
    expect(screen.getAllByTestId(/^limit-(per|global)_/)).toHaveLength(4);
  });

  it("a stored value is shown beside the one in effect; a missing effective value is 'not reported', never zero", async () => {
    stubServer([ok(limits({ source: "STORED", per_source_burst: 50, effective_per_source_burst: null, updated_at: "2026-12-05T11:00:00Z" }))]);
    mount();
    const row = await screen.findByTestId("limit-per_source_burst");
    expect(within(row).getByTestId("limit-stored")).toHaveTextContent("50");
    expect(within(row).getByTestId("limit-effective")).toHaveTextContent("not reported");
    expect(row).not.toHaveTextContent(/\b0\b/);
  });

  it("is read-only without may_write", async () => {
    stubServer([ok(limits({ may_write: false }))]);
    mount();
    await screen.findByTestId("limit-global_burst");
    expect(screen.queryByRole("button", { name: /edit rate caps/i })).toBeNull();
  });

  it("a 404 reads 'not reported by this server' and offers no edit control", async () => {
    stubServer([{ status: 404, body: {} }]);
    mount();
    expect(await screen.findByTestId("limits-problem")).toHaveTextContent("The receiver rate caps are not reported by this server.");
    expect(screen.queryByTestId("limit-global_burst")).toBeNull();
    expect(screen.queryByRole("button", { name: /edit rate caps/i })).toBeNull();
  });

  it("an answer in another shape reads 'not reported'", async () => {
    stubServer([{ status: 200, body: {} }]);
    mount();
    expect(await screen.findByTestId("limits-problem")).toHaveTextContent("not reported");
  });
});

describe("Receiver rate caps editor (security_admin)", () => {
  it("sends only the changed keys with the reason, shows the warning and re-reads the limits", async () => {
    const warning = "Frames above the new cap are dropped and counted as RATE_LIMITED_SOURCE or RATE_LIMITED_GLOBAL.";
    const after = limits({ source: "STORED", may_write: true, per_source_burst: 150, global_burst: 2000, per_source_rate_per_sec: 100, global_rate_per_sec: 1000, effective_per_source_burst: 150 });
    const server = stubServer([ok(limits({ may_write: true })), ok(after)],
      { status: 200, body: { limits: { ...after, changed: true, warning } } });
    mount();
    await openEditor();
    setField(/Per-source burst/, "150");
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Save caps" }));
    await waitFor(() => expect(server.puts()).toHaveLength(1));
    expect(server.puts()[0].body).toEqual({ per_source_burst: 150, reason: REASON });
    expect(await screen.findByTestId("limits-warning")).toHaveTextContent(warning);
    await waitFor(() => expect(server.gets().length).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(within(screen.getByTestId("limit-per_source_burst")).getByTestId("limit-stored")).toHaveTextContent("150"));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("starts from the stored values and blocks a value above the ceiling without sending", async () => {
    const server = stubServer([ok(limits({ may_write: true, source: "STORED", per_source_rate_per_sec: 40, per_source_burst: 80, global_rate_per_sec: 400, global_burst: 800 }))]);
    mount();
    await openEditor();
    expect((screen.getByLabelText(/Per-source rate/) as HTMLInputElement).value).toBe("40");
    expect((screen.getByLabelText(/Per-source rate/) as HTMLInputElement).max).toBe("100");
    setField(/Per-source rate/, "101");
    setField("Reason", REASON);
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("at most 100");
    expect(screen.getByRole("button", { name: "Save caps" })).toBeDisabled();
    setField(/Per-source rate/, "0");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("whole number from 1 to 100");
    setField(/Per-source rate/, "40");
    expect(screen.getByTestId("save-blocked-reason")).toHaveTextContent("Change at least one value.");
    expect(server.puts()).toHaveLength(0);
  });

  it("gates the reason to 8 to 500 characters", async () => {
    stubServer([ok(limits({ may_write: true }))]);
    mount();
    await openEditor();
    setField(/Global burst/, "1500");
    expect(screen.getByRole("button", { name: "Save caps" })).toBeDisabled();
    setField("Reason", "short");
    expect(screen.getByRole("button", { name: "Save caps" })).toBeDisabled();
    setField("Reason", "x".repeat(501));
    expect(screen.getByRole("button", { name: "Save caps" })).toBeDisabled();
    setField("Reason", REASON);
    expect(screen.getByRole("button", { name: "Save caps" })).toBeEnabled();
  });

  it("shows the server's own refusal message and code and leaves the dialog open", async () => {
    const server = stubServer([ok(limits({ may_write: true }))],
      { status: 400, body: { code: "LIMIT_ABOVE_CEILING", key: "global_burst", ceiling: 2000, message: "global_burst can be at most 2000, the value the receiver ships with." } });
    mount();
    await openEditor();
    setField(/Global burst/, "1999");
    setField("Reason", REASON);
    fireEvent.click(screen.getByRole("button", { name: "Save caps" }));
    const failure = await screen.findByTestId("write-failure");
    expect(failure).toHaveTextContent("global_burst can be at most 2000, the value the receiver ships with.");
    expect(failure).toHaveTextContent("LIMIT_ABOVE_CEILING");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(server.gets()).toHaveLength(1);
  });
});

describe("rate cap model", () => {
  const read = readLimits({ limits: limits({ may_write: true }) })!;

  it("validates a draft against 1..ceiling and sends only changed keys", () => {
    expect(limitProblem("100", "per_source_rate_per_sec", 100)).toBeNull();
    expect(limitProblem("101", "per_source_rate_per_sec", 100)).toContain("at most 100");
    expect(limitProblem("1.5", "per_source_rate_per_sec", 100)).toContain("whole number");
    expect(limitProblem("", "per_source_rate_per_sec", 100)).toContain("whole number");
    const drafts = { per_source_rate_per_sec: "100", per_source_burst: "100", global_rate_per_sec: "1000", global_burst: "2000" };
    expect(changedLimits(read, drafts)).toEqual({ per_source_burst: 100 });
    expect(limitsFieldsProblem(read, drafts)).toBeNull();
    expect(limitsFieldsProblem(read, { ...drafts, per_source_burst: "200" })).toBe("Change at least one value.");
  });

  it("refuses a malformed answer", () => {
    expect(readLimits({})).toBeNull();
    expect(readLimits({ limits: { ...limits(), may_write: "yes" } })).toBeNull();
    expect(readLimits({ limits: { ...limits(), ceilings: { ...CEILINGS, global_burst: 0 } } })).toBeNull();
  });
});
