import { expect, test, type Page, type Route } from "@playwright/test";

import { FIXTURE_DEVICE, logFindingsFixture } from "./logFindingsFixture";

/**
 * The 33-finding case of the device's log findings (PO 2026-12-23), measured in a browser: timeline height and place, row
 * height, panel height and no overlapping text, at two widths in both themes, with a screenshot of each. Offline and
 * synthetic: every API answer is stubbed here. Run with `playwright.log-findings-local.config.ts` after a build.
 */
const DEVICE_ID = "dev-tango";
const VIEWPORTS = [{ width: 1280, height: 800 }, { width: 1912, height: 1000 }] as const;

/** The server's day (`serverToday`): the timeline draws the seven days ending on it. */
const today = () => new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Istanbul", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());

async function serve(page: Page) {
  const day = today();
  const list = logFindingsFixture(day);
  const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P2", layers: ["A", "B"], time_basis: "DEVICE_LOCAL" };
  const days = Array.from({ length: 7 }, (_, i) => new Date(Date.parse(`${day}T00:00:00Z`) - i * 86_400_000).toISOString().slice(0, 10));
  const summary = { windows_total: 14, windows_evaluated: 13, by_state: { EVALUATED: 13, GAP: 1 }, counts: "recorded windows" };
  const coverage = {
    ...envelope, device_id: FIXTURE_DEVICE, window_days: 7, summary,
    sources: [{ source_key: "cp_messages", ...summary }],
    windows: days.map((d, i) => ({ source_key: "cp_messages", job_id: `job-${i}`, window_day: d, state: i === 3 ? "GAP" : "EVALUATED", reason: "R",
      history_days: 30, window_start: `${d}T00:00:00`, window_end: `${d}T23:59:00` })),
  };
  await page.route("**/*", async (route: Route) => {
    const request = route.request(), url = new URL(request.url()), path = url.pathname;
    if (url.hostname !== "127.0.0.1") { await route.abort("blockedbyclient"); return; }
    if (!(path.startsWith("/api/") || ["/session/status", "/notifications", "/project-plan", "/devices"].includes(path))) { await route.continue(); return; }
    const json = (body: unknown, status = 200) => route.fulfill({ status, contentType: "application/json", headers: { "X-Nexus-Masked": "true" }, body: JSON.stringify(body) });
    if (request.method() !== "GET") { await json({ error: "NOT_FOUND" }, 404); return; }
    if (path === "/session/status") await json({ authenticated: true, role_tokens: ["role:security_admin"], permissions: ["Admin", "Operations", "Devices"], csrf_token: "csrf-synthetic" });
    else if (path === "/devices") await json({ devices: [{ device_id: DEVICE_ID, vendor_hint: "check_point", enrollment_state: "ENROLLED", hostname: FIXTURE_DEVICE,
      model: "Quantum", software_version: "R81.20", ha_role: null, cluster_member_ref: null }] });
    else if (path === "/api/v2/log-findings/coverage") await json(coverage);
    else if (path === "/api/v2/log-findings") await json({ ...envelope, device_id: FIXTURE_DEVICE, days: 7, truncated: false, findings: list });
    else if (path === "/api/v2/log-suppressions") await json({ suppressions: [], include: "active", counts: "" });
    else if (path === "/notifications") await json({ notifications: [] });
    else if (path === "/project-plan") await json({});
    // Every other read of the device page fails: its panel says so and claims nothing.
    else await json({ error: "NOT_FOUND" }, 404);
  });
}

/** Pairs of visible text pieces whose boxes intersect, inside the findings panel. Clipped text counts only where it shows. */
function overlappingTexts(page: Page): Promise<string[]> {
  return page.getByTestId("log-findings-panel").evaluate((root) => {
    type Box = { left: number; top: number; right: number; bottom: number; node: number; text: string };
    const boxes: Box[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let index = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent?.trim() ?? "";
      const parent = node.parentElement;
      if (!text || !parent || getComputedStyle(parent).visibility === "hidden") continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      index++;
      for (const rect of Array.from(range.getClientRects())) {
        let { left, top, right, bottom } = rect;
        for (let el: Element | null = parent; el && el !== root; el = el.parentElement) {
          const style = getComputedStyle(el);
          if (style.overflowX === "visible" && style.overflowY === "visible") continue;
          const clip = el.getBoundingClientRect();
          left = Math.max(left, clip.left); top = Math.max(top, clip.top);
          right = Math.min(right, clip.right); bottom = Math.min(bottom, clip.bottom);
        }
        if (right - left > 2 && bottom - top > 2) boxes.push({ left, top, right, bottom, node: index, text: text.slice(0, 40) });
      }
    }
    const out: string[] = [];
    for (let a = 0; a < boxes.length; a++) {
      for (let b = a + 1; b < boxes.length; b++) {
        const p = boxes[a], q = boxes[b];
        if (p.node === q.node) continue;
        // Font boxes are a little taller than a tight line: more than 2 px in height is a real collision.
        if (Math.min(p.right, q.right) - Math.max(p.left, q.left) > 1 && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > 2) {
          out.push(`"${p.text}" over "${q.text}"`);
        }
      }
    }
    return out;
  });
}

for (const viewport of VIEWPORTS) {
  for (const mode of ["light", "dark"] as const) {
    test(`33 findings of 10 kinds: a short list at ${viewport.width} x ${viewport.height}, ${mode}`, { tag: ["@mod-inventory", "@module-devices"] }, async ({ page }, testInfo) => {
      await page.setViewportSize(viewport);
      await page.addInitScript((value) => window.localStorage.setItem("nx.mode", value), mode);
      await serve(page);
      await page.goto(`/?screen=inventory&device_id=${DEVICE_ID}&tab=logs`);
      const panel = page.getByTestId("log-findings-panel");
      const rows = panel.getByTestId("log-finding-row");
      await expect(rows).toHaveCount(10);
      await expect(panel.getByTestId("timeline-lane")).toHaveCount(7);

      // Target 1: headline and timeline are on the first screen, the timeline at most 260 px tall.
      const headline = (await panel.getByTestId("log-findings-headline").boundingBox())!;
      const timeline = (await panel.getByTestId("log-findings-timeline").boundingBox())!;
      const shot = (name: string) => testInfo.outputPath(`log-findings-${viewport.width}-${mode}-${name}.png`);
      await page.screenshot({ path: shot("first-screen") });
      // A tall viewport so the whole panel is in the picture; widths, and so every height, stay as they are.
      await page.setViewportSize({ width: viewport.width, height: 2000 });
      await panel.screenshot({ path: shot("panel") });
      const panelBox = (await panel.boundingBox())!;
      const rowHeights = await rows.evaluateAll((all) => all.map((row) => row.getBoundingClientRect().height));
      console.log(`${viewport.width} ${mode}: panel ${Math.round(panelBox.height)} px, timeline ${Math.round(timeline.height)} px `
        + `(ends at ${Math.round(timeline.y + timeline.height)} px), rows ${Math.round(Math.min(...rowHeights))}-${Math.round(Math.max(...rowHeights))} px`);

      expect(headline.y + headline.height).toBeLessThanOrEqual(viewport.height);
      expect(timeline.y + timeline.height).toBeLessThanOrEqual(viewport.height);
      expect(timeline.height).toBeLessThanOrEqual(260);
      // Target 2: one row per distinct finding, at most 48 px.
      for (const height of rowHeights) expect(height).toBeLessThanOrEqual(48);
      // Target 8: the whole panel with every row closed.
      expect(panelBox.height).toBeLessThanOrEqual(1100);
      expect(await overlappingTexts(page)).toEqual([]);

      // An opened row, for the eye: its occurrences and one occurrence's detail.
      await rows.first().getByTestId("log-finding-what").click();
      await expect(panel.getByTestId("log-finding-detail")).toBeVisible();
      await panel.screenshot({ path: shot("row-open") });
      expect(await overlappingTexts(page)).toEqual([]);
    });
  }
}
