import type { DeviceSummary, JobPageView } from "../src/auth/adminApi";
import { baseURL } from "./settings.mjs";
import { LEGACY_REWRITES } from "./legacyRewrites";
import { browserGet, expect, test } from "./fixtures";

/**
 * Module structure step 7 E2E verification (`OVERWATCH_MODULE_STRUCTURE_CONTRACT.md` §6 & §9 row 7):
 * - Canonical Schema v1 URLs (`/home`, `/reports`, `/admin/<page>`, `/m/<module>/<entry>`) served directly by `ui2-service`
 * - Permanent legacy query-string (`/?screen=...`) rewrites to canonical URLs via `history.replaceState`
 * - Cross-module `&from=` deep-link hand-offs carrying opaque identifiers only (never raw hostnames/IPs or `target_ref`)
 * - Fail-closed anti-confused-deputy 403 refusal on unmounted/unentitled cross-module hand-offs
 */

test(
  "canonical /home, /reports, /admin/<page>, and /m/<module>/<entry> routes load directly and light their rail entries",
  { tag: ["@shell", "@mod-inventory", "@mod-policy", "@mod-operations", "@mod-recovery"] },
  async ({ page, safety }) => {
    const canonicalCases: ReadonlyArray<readonly [string, string, string]> = [
      ["/home", "Home", "Home"],
      ["/reports", "Reports", "Reports"],
      ["/admin/registry", "Device registry", "Device registry"],
      ["/admin/collection", "Scheduled jobs", "Collection and intake"],
      ["/admin/platform-status", "Platform status", "Platform status"],
      ["/m/inventory/devices", "Devices", "Devices"],
      ["/m/inventory/lifecycle", "Lifecycle and security", "Lifecycle and security"],
      ["/m/inventory/compliance", "Compliance", "Compliance"],
      ["/m/policy/rules", "Policy", "Policy"],
      ["/m/policy/trace", "Trace", "Trace"],
      ["/m/policy/changes", "Changes", "Changes and install"],
      ["/m/operations/ha", "Operations", "HA and failover"],
      ["/m/operations/jobs", "Operations", "Jobs"],
      ["/m/recovery/fleet", "Backups", "Backup fleet"],
    ];

    for (const [canonicalPath, expectedHeading, expectedRailLabel] of canonicalCases) {
      const response = await page.goto(canonicalPath);
      expect(response?.status(), `document load for ${canonicalPath}`).toBe(200);
      await expect(page.getByRole("heading", { name: expectedHeading, exact: true }).first()).toBeVisible();
      expect(new URL(page.url()).pathname).toBe(canonicalPath);
      expect(new URL(page.url()).searchParams.has("screen")).toBe(false);
      await safety.checkpoint();

      const nav = page.getByRole("navigation", { name: "Primary" });
      if (await nav.isVisible()) {
        // The rail folds to icons between 1100 and 1365 px (the default viewport is 1280 px), so an entry has an
        // accessible name but no text there: assert the name, which holds folded and open.
        let entries = nav;
        if (canonicalPath.startsWith("/admin/")) {
          const adminToggle = nav.getByRole("button", { name: "Administration" });
          if ((await adminToggle.getAttribute("aria-haspopup")) === "menu") {
            // Folded: Administration is a flyout menu outside the rail; the rail button only marks that it holds the page.
            await expect(nav.locator('[aria-current="page"]')).toHaveCount(0);
            await expect(adminToggle).toHaveAttribute("aria-current", "true");
            await adminToggle.click();
            entries = page.getByRole("menu", { name: "Administration" });
          } else if ((await adminToggle.getAttribute("aria-expanded")) === "false") {
            await adminToggle.click();
          }
        }
        const current = entries.locator('[aria-current="page"]');
        await expect(current).toHaveCount(1);
        await expect(current).toHaveAccessibleName(expectedRailLabel);
      }
    }
  },
);

test(
  "legacy query-string addresses permanently rewrite to canonical Schema v1 URLs and strip untrusted target_ref",
  { tag: ["@shell", "@mod-inventory", "@mod-policy", "@mod-operations", "@mod-recovery"] },
  async ({ page, safety }) => {
    for (const [legacyUrl, expectedPath, expectedSearch, expectedHeading] of LEGACY_REWRITES) {
      await page.goto(legacyUrl);
      await expect(page.getByRole("heading", { name: expectedHeading, exact: true }).first()).toBeVisible();
      const landed = new URL(page.url());
      expect(landed.pathname).toBe(expectedPath);
      expect(landed.search).toBe(expectedSearch);
      expect(landed.searchParams.has("target_ref")).toBe(false);
      await safety.checkpoint();
    }
  },
);

test(
  "cross-module hand-off carries opaque device_id only, strips forged target_ref, and enforces anti-confused-deputy 403 refusals",
  { tag: ["@mod-inventory", "@mod-policy", "@mod-operations", "@mod-recovery"] },
  async ({ page, safety }) => {
    await page.goto("/m/inventory/devices");
    await expect(page.getByRole("heading", { name: "Devices", exact: true }).first()).toBeVisible();
    await safety.checkpoint();

    const devices = await browserGet<{ devices: DeviceSummary[] }>(page, "/devices");
    expect(devices.status).toBe(200);
    expect(devices.body.devices.length, "Stored devices required for opaque hand-off verification").toBeGreaterThan(0);

    const sample = devices.body.devices[0]!;
    const opaqueId = sample.device_id;
    expect(/^\d{1,3}(?:\.\d{1,3}){3}$/.test(opaqueId), "device_id must be opaque, never an IPv4 literal").toBe(false);

    // 1. Entitled cross-module hand-off from Inventory -> Policy Manager carrying opaque device_id + forged target_ref
    const correlationId = "44444444-5555-4666-8777-888888888888";
    await page.goto(
      `/m/policy/rules?device_id=${encodeURIComponent(opaqueId)}&from=inventory&correlation_id=${correlationId}&target_ref=forged-ref`,
    );
    await expect(page.getByRole("heading", { name: "Policy", exact: true }).first()).toBeVisible();
    const policyUrl = new URL(page.url());
    expect(policyUrl.pathname).toBe("/m/policy/rules");
    expect(policyUrl.searchParams.get("device_id")).toBe(opaqueId);
    expect(policyUrl.searchParams.get("from")).toBe("inventory");
    expect(policyUrl.searchParams.get("correlation_id")).toBe(correlationId);
    expect(policyUrl.searchParams.has("target_ref")).toBe(false);
    await expect(page.getByTestId("cross-module-return").getByRole("link", { name: "← Back to Inventory" })).toHaveAttribute(
      "href",
      "/m/inventory/devices",
    );
    await safety.checkpoint();

    // 2. Reserved `/m/change/proposals` hand-off fails closed to RestrictedPanel with zero 4xx API calls
    await page.goto(`/m/change/proposals?from=policy&target_ref=forged-proposal`);
    await expect(page.getByRole("heading", { name: "Overwatch Change", exact: true })).toBeVisible();
    expect(new URL(page.url()).searchParams.has("target_ref")).toBe(false);
    await safety.checkpoint();

    // 3. Anti-confused-deputy backend HTTP 403 refusal: forged `?from=recovery&target_ref=...` on a forbidden action
    await page.goto("/m/operations/jobs?job_type=backup");
    await expect(page.getByRole("heading", { name: "Operations", exact: true }).first()).toBeVisible();
    await safety.checkpoint();
    const jobs = await browserGet<JobPageView>(page, "/api/v2/jobs?job_type=backup");
    expect(jobs.status).toBe(200);
    if (jobs.body.items.length > 0) {
      const transcriptPath = `/jobs/${encodeURIComponent(jobs.body.items[0]!.job_id)}/transcript`;
      safety.expectForbiddenTranscript(transcriptPath);
      const denied = await page.evaluate(async (p) => {
        const res = await fetch(`${p}?from=recovery&target_ref=forged-job`, {
          method: "GET",
          credentials: "include",
          redirect: "error",
        });
        if (res.status === 403) await res.arrayBuffer();
        else await res.body?.cancel();
        return res.status;
      }, transcriptPath);
      expect(denied, "forged ?from= and ?target_ref= must never weaken backend 403 enforcement").toBe(403);
      await safety.checkpoint();
    }

    // 4. Scoped single-module entitlement hand-off in the live browser fails closed without unentitled API calls
    const scopedUrlPrefix = `${baseURL()}/session/status`;
    let policyRequestsWhileUnentitled = 0;
    const countPolicyRequests = (req: { url(): string }) => {
      const p = new URL(req.url()).pathname;
      if (p.startsWith("/policy") || p.startsWith("/api/v2/policy")) {
        policyRequestsWhileUnentitled += 1;
      }
    };
    page.on("request", countPolicyRequests);
    await page.route(scopedUrlPrefix, async (route) => {
      const upstream = await route.fetch();
      const json = (await upstream.json()) as Record<string, unknown>;
      await route.fulfill({
        response: upstream,
        json: { ...json, entitled_modules: ["recovery"] },
      });
    });
    try {
      await page.goto(`/m/policy/rules?device_id=${encodeURIComponent(opaqueId)}&from=recovery&target_ref=forged-ref`);
      await expect(page.getByRole("heading", { name: "Overwatch Policy Manager", exact: true })).toBeVisible();
      expect(new URL(page.url()).searchParams.has("target_ref")).toBe(false);
      expect(policyRequestsWhileUnentitled, "Unentitled target module must issue zero Policy API reads").toBe(0);
      await safety.checkpoint();
    } finally {
      page.off("request", countPolicyRequests);
      await page.unroute(scopedUrlPrefix);
    }
  },
);
