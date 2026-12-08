import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { reportPolicyLoadError } from "../src/product-modules/policy/PolicyRuleViewer";
import { expandByText, findButtonByText, findByAria, getButtonsMatching, getByAria, getColumnHeader } from "./fastQueries";
import responses from "./fixtures/policy-live/aiview-responses.json";

const page = JSON.parse(responses["/api/v2/policy/policies/{id}?page=0&q="]);
const sources = JSON.parse(responses["/api/v2/policy/sources"]);
const rule = page.sections.flatMap((section: { rules: { id: string; name: string; number: number }[] }) => section.rules)[0];

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

function mountLive(override?: (path: string) => Response | undefined) {
  const fetch = vi.fn(async (input: string) => {
    const url = new URL(input, "https://example.invalid");
    const overridden = override?.(url.pathname);
    if (overridden) return overridden;
    const key = url.pathname.endsWith("/history") ? "/api/v2/policy/policies/{id}/history?rule={r}&page=0"
      : url.pathname.startsWith("/api/v2/policy/policies/") ? "/api/v2/policy/policies/{id}?page=0&q="
      : url.pathname === "/api/v2/policy/tree" ? url.searchParams.get("container")
        ? "/api/v2/policy/tree?source={s}&container={c}" : "/api/v2/policy/tree?source={s}"
      : url.pathname;
    if (!(key in responses)) throw new Error("Unexpected fixture request");
    return new Response(responses[key as keyof typeof responses], { status: 200, headers: { "X-Nexus-Masked": "true" } });
  });
  vi.stubGlobal("fetch", fetch);
  const debug = vi.spyOn(console, "debug").mockImplementation(() => {});
  const { container } = render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  return { fetch, debug, container };
}

async function navigate() {
  await expandByText(sources.sources.find((source: { sourceId: string }) => source.sourceId === page.metadata.sourceId).sourceName);
  fireEvent.click(await findButtonByText(page.metadata.containerName));
  fireEvent.click(await findByAria(`Policy ${page.metadata.name}`));
}

it("renders the masked live policy page, rule details and empty history without load errors", async () => {
  const { fetch, debug, container } = mountLive();
  await navigate();
  const rulebase = await findByAria("Policy rulebase");
  expect(rulebase.querySelectorAll("[data-policy-rule]").length).toBeGreaterThan(0);
  const [group, ...otherGroups] = getButtonsMatching(rulebase, /Device-group post-rules/);
  expect(otherGroups).toHaveLength(0);
  expect(group).toHaveAttribute("aria-expanded", "true"); expect(group).toHaveTextContent("866");
  expect(within(rulebase).getByText("5 empty sections")).toBeInTheDocument();
  expect(getColumnHeader(rulebase, "Application")).toHaveTextContent("Apps");
  expect(screen.getByText("1–200 of 866 rules")).toBeInTheDocument();
  expect(container.textContent).not.toMatch(/could not be loaded/i);
  const row = getByAria(rulebase, `Rule ${rule.number}: ${rule.name}`);
  expect(row.tagName).toBe("TR");
  expect(row.querySelector('[data-column="permissiveness"]')).toHaveTextContent("High");
  expect(row.querySelector('[data-column="hygiene"]')).toHaveTextContent("UNKNOWN");
  fireEvent.click(row);
  const drawer = getByAria(rulebase, `Rule ${rule.number} details`);
  expect(within(drawer).getByText("Enabled: UNKNOWN")).toBeInTheDocument();
  fireEvent.click(within(drawer).getByText("Rule history", { selector: "button" }));
  expect(await within(drawer).findByText("No recorded changes.")).toBeInTheDocument();
  expect(fetch.mock.calls.some(([url]) => url.includes(`history?rule=${rule.id}&page=0`))).toBe(true);
  expect(document.body.textContent).not.toMatch(/could not be loaded/i);
  expect(debug).not.toHaveBeenCalled();
}, 45_000); // 4.6 s at load 45; missed 15 s when the machine load average passed 200

it.each([
  ["snapshots", "/api/v2/policy/sources", "Policy snapshots could not be loaded.", 503],
  ["rules", `/api/v2/policy/policies/${page.metadata.id}`, "Policy rules could not be loaded.", 503],
  ["object", "/api/v2/policy/objects/", "Object details could not be loaded.", 503],
  ["history", `/api/v2/policy/policies/${page.metadata.id}/history`, "Rule history could not be loaded.", 503],
  ["rules", `/api/v2/policy/policies/${page.metadata.id}`, "Policy rules could not be loaded.", 200],
  ["object", "/api/v2/policy/objects/", "Object details could not be loaded.", 200],
  ["history", `/api/v2/policy/policies/${page.metadata.id}/history`, "Rule history could not be loaded.", 200],
])("records a safe reason for %s load failures (%#)", async (scope, endpoint, message, status) => {
  const { debug } = mountLive(path => (scope === "object" ? path.startsWith(endpoint) : path === endpoint)
    ? new Response(JSON.stringify({ error: "Withheld in AIView" }), { status: Number(status) }) : undefined);
  if (scope !== "snapshots") await navigate();
  if (scope === "object" || scope === "history") {
    const rulebase = await findByAria("Policy rulebase");
    fireEvent.click(getByAria(rulebase, `Rule ${rule.number}: ${rule.name}`));
    const drawer = getByAria(rulebase, `Rule ${rule.number} details`);
    fireEvent.click(within(drawer).getByText(scope === "object" ? "Objects" : "Rule history", { selector: "button" }));
    if (scope === "object") fireEvent.click(getButtonsMatching(drawer, new RegExp(`^${page.objects[0].name}`))[0]);
  }
  const error = await screen.findByText(String(message));
  const code = status === 200 ? "INVALID_RESPONSE_SHAPE" : "HTTP_503";
  expect(error.closest("[data-error-code]")).toHaveAttribute("data-error-code", code);
  expect(debug).toHaveBeenCalledWith("policy-load", scope, code);
  expect(debug.mock.calls.flat()).not.toContain("Withheld in AIView");
}, 30_000); // each case mounts the full 200-rule page; 2-3 s idle, several times that on a loaded machine

it.each([
  [new Error("Empty policy response"), "INVALID_RESPONSE_SHAPE"],
  [new Error("Invalid history response"), "INVALID_RESPONSE_SHAPE"],
  [new Error("Invalid object response"), "INVALID_RESPONSE_SHAPE"],
  [{ status: 0, body: { error: "TIMEOUT" } }, "TIMEOUT"],
  [new SyntaxError("Withheld in AIView"), "INVALID_JSON"],
  [new TypeError("Withheld in AIView"), "NETWORK_OR_TYPE_ERROR"],
  [new Error("Withheld in AIView"), "CLIENT_ERROR"],
])("categorizes errors without logging their contents (%#)", (error, code) => {
  const debug = vi.spyOn(console, "debug").mockImplementation(() => {});
  expect(reportPolicyLoadError("rules", error)).toBe(code);
  expect(debug).toHaveBeenCalledTimes(1);
  expect(debug).toHaveBeenCalledWith("policy-load", "rules", code);
});
