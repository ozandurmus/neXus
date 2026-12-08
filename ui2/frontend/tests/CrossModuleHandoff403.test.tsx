import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { LAST_USED_MODULE_KEY } from "../src/app-shell/lastModule";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import {
  changesForDeviceHref,
  inventoryConfigChangesHref,
  inventoryDeviceHref,
  operationsClusterReadinessHref,
  policyForDeviceHref,
  recoveryBackupsHref,
  validateCanonicalDeepLink,
} from "../src/contracts/links";
import type { ProductModuleId } from "../src/contracts/modules";

/**
 * Anti-confused-deputy cross-module 403 hand-off and opaque deep-link tests
 * (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §6.1, §6.2, §9 row 7).
 *
 * Zero role-token strings are used by the frontend (`NoRoleConditionalRenderingInFrontendTest`);
 * sessions are expressed strictly via server-supplied `entitledModules` and plane flags.
 */

function sessionWithModules(
  entitledModules: readonly ProductModuleId[],
  permissions: readonly string[] = [],
): SessionInfo {
  return {
    displayName: "Synthetic scoped operator",
    roleTokens: [],
    entitledModules,
    canReadReports: false,
    canReadAdministration: false,
    canViewEngineeringSurfaces: false,
    permissions,
    onSignOut: () => {},
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.removeItem(LAST_USED_MODULE_KEY);
  window.history.replaceState(null, "", "/");
});

describe("§6.2 anti-confused-deputy cross-module 403 hand-off", () => {
  const CORRELATION_ID = "33333333-4444-4555-8666-777777777777";

  it.each<[string, readonly ProductModuleId[], string, string, string]>([
    [
      "recovery-only session following deep link into Policy Manager",
      ["recovery"],
      `${policyForDeviceHref("dev-opaque-1", { handoff: { from: "recovery", correlationId: CORRELATION_ID } })}&target_ref=forged-dev`,
      "Overwatch Policy Manager",
      "/policy",
    ],
    [
      "recovery-only session following deep link into Inventory device workspace",
      ["recovery"],
      `/m/inventory/devices/dev-opaque-1?from=recovery&correlation_id=${CORRELATION_ID}&target_ref=forged-dev`,
      "Overwatch Inventory",
      "/devices",
    ],
    [
      "recovery-only session following deep link into Operations HA readiness",
      ["recovery"],
      `${operationsClusterReadinessHref("CLS-ROMEO-01", { from: "recovery", correlationId: CORRELATION_ID })}&target_ref=CLS-ROMEO-01`,
      "Overwatch Operations",
      "/api/v2/cp-failover",
    ],
    [
      "policy-only session following deep link into Inventory config changes",
      ["policy"],
      `${inventoryConfigChangesHref("dev-opaque-1", { from: "policy", correlationId: CORRELATION_ID })}&target_ref=dev-opaque-1`,
      "Overwatch Inventory",
      "/devices",
    ],
    [
      "policy-only session following deep link into Recovery backup fleet",
      ["policy"],
      `${recoveryBackupsHref({ deviceId: "dev-opaque-1" }, { from: "policy", correlationId: CORRELATION_ID })}&target_ref=dev-opaque-1`,
      "Overwatch Recovery",
      "/backups",
    ],
    [
      "inventory+policy session following deep link into Recovery",
      ["inventory", "policy"],
      `${recoveryBackupsHref({ clusterRef: "CLS-ROMEO-01" }, { from: "inventory", correlationId: CORRELATION_ID })}&target_ref=CLS-ROMEO-01`,
      "Overwatch Recovery",
      "/backups",
    ],
    [
      "inventory+policy session following deep link into Operations",
      ["inventory", "policy"],
      `${operationsClusterReadinessHref("CLS-ROMEO-01", { from: "policy", correlationId: CORRELATION_ID })}&target_ref=CLS-ROMEO-01`,
      "Overwatch Operations",
      "/api/v2/cp-failover",
    ],
  ])(
    "refuses %s fail-closed with RestrictedPanel, strips target_ref, issues zero target API reads, and offers Back return link",
    async (_scenario, entitledModules, forgedHref, expectedRestrictedHeading, forbiddenApiPrefix) => {
      const fetchMock = vi.fn(async (_input: RequestInfo | URL) =>
        new Response(
          JSON.stringify({ error: "MODULE_ACCESS_DENIED", module: "restricted" }),
          { status: 403, headers: { "Content-Type": "application/json" } },
        ),
      );
      vi.stubGlobal("fetch", fetchMock);

      window.history.replaceState(null, "", forgedHref);
      const { unmount } = render(
        <SessionContext.Provider value={sessionWithModules(entitledModules)}>
          <App />
        </SessionContext.Provider>,
      );

      // Fail-closed RestrictedPanel naming the unentitled target module
      expect(await screen.findByRole("heading", { name: expectedRestrictedHeading })).toBeInTheDocument();
      expect(screen.getByText(/This account cannot view or change it/)).toBeInTheDocument();

      // Untrusted query-string `target_ref` is stripped immediately by canonicalization
      expect(new URLSearchParams(window.location.search).has("target_ref")).toBe(false);

      // Zero domain API requests were issued to the unentitled target module
      const calledUrls = fetchMock.mock.calls.map(([u]) => String(u));
      expect(calledUrls.filter((u) => u.includes(forbiddenApiPrefix))).toEqual([]);

      // Presentation-only `← Back to <Source Module>` link remains available when `from` is an entitled source module
      const returnBar = screen.getByTestId("cross-module-return");
      expect(within(returnBar).getByRole("link")).toHaveTextContent(/^← Back to /);

      unmount();
    },
  );

  it("refuses reserved unmounted `/m/change/*` routes fail-closed for every session, even when entitledModules includes all 4 active modules", async () => {
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    for (const path of [
      `/m/change/proposals?from=policy&target_ref=prop-1&correlation_id=${CORRELATION_ID}`,
      `/m/change/proposals/prop-opaque-7?from=policy&target_ref=prop-opaque-7`,
    ]) {
      window.history.replaceState(null, "", path);
      const { unmount } = render(
        <SessionContext.Provider
          value={sessionWithModules(["inventory", "policy", "operations", "recovery"])}
        >
          <App />
        </SessionContext.Provider>,
      );

      expect(await screen.findByRole("heading", { name: "Overwatch Change" })).toBeInTheDocument();
      expect(new URLSearchParams(window.location.search).has("target_ref")).toBe(false);
      expect(window.location.pathname.startsWith("/m/change/proposals")).toBe(true);
      unmount();
    }
  });

  it("tags in-app cross-module clicks with `&from=<source>` and transitions cleanly to RestrictedPanel when target module is unentitled, allowing return to source", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === "/api/v2/backups/deviations") {
          return new Response(
            JSON.stringify({
              window_days: 7,
              total_deviations_checked: 1,
              devices_known: 1,
              active_major_deviations: [
                {
                  device_id: "dev-opaque-4",
                  hostname: "FW-TANGO-04",
                  vendor: "check_point",
                  changed_at: "2026-12-07T10:00:00Z",
                  category: "ROUTING",
                  sections: ["Routing"],
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url === "/backups") return new Response(JSON.stringify({ backups: [], baselines: {} }), { status: 200 });
        if (url === "/api/v2/targets/summary") return new Response(JSON.stringify({ targets: [] }), { status: 200 });
        if (url === "/api/v2/backups/policy") return new Response(JSON.stringify({ schedule_enabled: false }), { status: 200 });
        if (url === "/api/v2/backups/quotas") return new Response(JSON.stringify({ stores: [] }), { status: 200 });
        return new Response("{}", { status: 200 });
      }),
    );

    window.history.replaceState(null, "", "/m/recovery/fleet");
    render(
      <SessionContext.Provider value={sessionWithModules(["recovery"], ["Config"])}>
        <App />
      </SessionContext.Provider>,
    );

    expect(await screen.findByRole("heading", { name: "Backups" })).toBeInTheDocument();

    // Open major deviations drawer and click cross-module link into Inventory (`inventoryConfigChangesHref`)
    const openDeviations = await screen.findByRole("link", { name: "Which devices →" });
    fireEvent.click(openDeviations);
    const crossModuleLink = await screen.findByRole("link", {
      name: "FW-TANGO-04: open the configuration changes",
    });

    // Verify built link carries only opaque ID (`dev-opaque-4`), never the masked/raw hostname `FW-TANGO-04`
    const href = crossModuleLink.getAttribute("href")!;
    expect(href).toBe("/m/inventory/devices?device_id=dev-opaque-4&tab=configuration&config_tab=changes");
    expect(href).not.toContain("FW-TANGO-04");
    expect(validateCanonicalDeepLink(href).valid).toBe(true);

    fireEvent.click(crossModuleLink);

    // Navigation switches to canonical `/m/inventory/devices` with `&from=recovery` tagged automatically,
    // and fails closed to RestrictedPanel because the session lacks `inventory` entitlement.
    expect(window.location.pathname).toBe("/m/inventory/devices");
    expect(new URLSearchParams(window.location.search).get("from")).toBe("recovery");
    expect(await screen.findByRole("heading", { name: "Overwatch Inventory" })).toBeInTheDocument();

    // Clicking `← Back to Recovery` returns cleanly to `/m/recovery/fleet`
    const backLink = within(screen.getByTestId("cross-module-return")).getByRole("link", {
      name: "← Back to Recovery",
    });
    expect(backLink).toHaveAttribute("href", "/m/recovery/fleet");
    fireEvent.click(backLink);
    expect(window.location.pathname).toBe("/m/recovery/fleet");
    expect(await screen.findByRole("heading", { name: "Backups" })).toBeInTheDocument();
  });

  it("enforces §6.1 Opaque Identifier Law across all cross-module builders", () => {
    const links = [
      inventoryDeviceHref("dev-opaque-4", { handoff: { from: "policy" } }),
      policyForDeviceHref("dev-opaque-4", { handoff: { from: "inventory" } }),
      changesForDeviceHref("dev-opaque-4", { handoff: { from: "operations" } }),
      operationsClusterReadinessHref("CLS-ROMEO-01", { handoff: { from: "inventory" } } as never),
      recoveryBackupsHref({ deviceId: "dev-opaque-4" }, { from: "inventory" }),
    ];
    for (const href of links) {
      expect(validateCanonicalDeepLink(href).valid, href).toBe(true);
      expect(href).not.toContain("target_ref");
    }
  });
});
