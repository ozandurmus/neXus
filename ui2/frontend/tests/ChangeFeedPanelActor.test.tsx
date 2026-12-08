import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { ACTOR_KINDS_TITLE, ChangeFeedPanel } from "../src/product-modules/policy/ChangeFeedPanel";
import { downloadText } from "../src/ui-kit/csv";
import type { ChangeFeedPage } from "../src/auth/adminApi";

vi.mock("../src/ui-kit/csv", async (original) => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const PINNED = "2026-12-06T12:00:00.000Z";
beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(PINNED)); window.history.replaceState(null, "", "/"); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.mocked(downloadText).mockClear(); window.history.replaceState(null, "", "/"); });

const page = (actor: string | null): ChangeFeedPage => ({
  events: [], next_cursor: "", range_start: "2026-11-29T12:00:00Z", range_end: "2026-12-06T12:00:00Z", kinds: ["USER"],
  vendor: null, device_id: null, actor, masked: true, ordering_note: "note", coverage: [{ source: "policy_rule_history", kind: "USER", state: "OK", note: "", events: 0 }],
  ...(actor ? { actor_filter: `Filtered to changes whose actor is ${actor}; this is a view of the stored changes, not a count of all changes.` } : {}),
});
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
function stub() {
  const calls: URLSearchParams[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/devices") return json({ devices: [] });
    if (url.includes("/changes/settings")) return json({ error: "NOT_USED" }, 404);
    const params = new URL(url, "http://localhost").searchParams;
    calls.push(params);
    return json(page(params.get("actor")));
  }));
  return calls;
}
const mount = (initialActor?: string) => render(<ThemeProvider theme={m3Theme}><ChangeFeedPanel initialActor={initialActor} /></ThemeProvider>);
const kindChip = (name: string | RegExp) => within(screen.getByRole("group", { name: "Kinds" })).getByRole("button", { name });
const actorSelect = () => screen.getByRole("combobox", { name: "Actor" });
async function choose(option: string) {
  fireEvent.mouseDown(actorSelect());
  fireEvent.click(within(await screen.findByRole("listbox")).getByRole("option", { name: option }));
}

describe("Change feed actor filter", () => {
  it("choosing Unknown sets the kinds to User only and disables the other chips; Any gives the kinds back", async () => {
    const calls = stub();
    mount();
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].get("actor")).toBeNull();
    await choose("Unknown");
    expect(kindChip("User")).toHaveAttribute("aria-pressed", "true");
    for (const name of [/job/, /Device event/]) {
      expect(kindChip(name)).toBeDisabled();
      expect(kindChip(name)).toHaveAttribute("title", ACTOR_KINDS_TITLE);
      expect(kindChip(name)).toHaveAttribute("aria-pressed", "false");
    }
    fireEvent.click(screen.getByRole("button", { name: "Apply feed filters" }));
    await waitFor(() => expect(calls).toHaveLength(2));
    expect(calls[1].get("actor")).toBe("unknown");
    expect(calls[1].get("kinds")).toBe("USER");
    expect(window.location.search).toBe("?actor=unknown");
    expect(await screen.findByTestId("actor-filter-note")).toHaveTextContent("Filtered to changes whose actor is unknown");
    await choose("Any");
    expect(kindChip("Device event")).toBeEnabled();
    expect(kindChip("Device event")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Apply feed filters" }));
    await waitFor(() => expect(calls).toHaveLength(3));
    expect(calls[2].get("actor")).toBeNull();
    expect(calls[2].get("kinds")).toBe("USER,NEXUS_JOB,DEVICE_EVENT");
    expect(window.location.search).toBe("");
  });

  it("?actor=unknown preselects it, reads the last 7 days and carries actor on the call", async () => {
    window.history.replaceState(null, "", "/?screen=changes&view=feed&actor=unknown");
    const calls = stub();
    mount("unknown");
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].get("actor")).toBe("unknown");
    expect(calls[0].get("kinds")).toBe("USER");
    expect(Date.parse(calls[0].get("to") as string) - Date.parse(calls[0].get("from") as string)).toBe(7 * 24 * 3600_000);
    expect(actorSelect()).toHaveTextContent("Unknown");
    expect(kindChip("User")).toBeEnabled();
    expect(kindChip(/Device event/)).toBeDisabled();
  });

  it("an address change to actor=known is followed", async () => {
    const calls = stub();
    mount();
    await waitFor(() => expect(calls).toHaveLength(1));
    window.history.pushState(null, "", "/?actor=known");
    window.dispatchEvent(new PopStateEvent("popstate"));
    await waitFor(() => expect(calls.at(-1)?.get("actor")).toBe("known"));
    expect(actorSelect()).toHaveTextContent("Known");
  });

  it("the CSV export passes the actor filter on every page", async () => {
    const calls = stub();
    mount("unknown");
    await waitFor(() => expect(screen.getByRole("button", { name: /Export CSV/ })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(downloadText).toHaveBeenCalledTimes(1));
    const exportCalls = calls.filter((p) => p.get("limit") === "200");
    expect(exportCalls.length).toBeGreaterThan(0);
    for (const p of exportCalls) { expect(p.get("actor")).toBe("unknown"); expect(p.get("kinds")).toBe("USER"); }
    expect(String(vi.mocked(downloadText).mock.calls[0][1])).toContain("FILTER: actor unknown");
  });
});
