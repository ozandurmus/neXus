import { SCREEN_IDS, type ScreenId } from "../src/contracts/screens";
import { test, expect, visit } from "./fixtures";
import { screenTag } from "./moduleTags";
import type { Page } from "@playwright/test";

import { SCREEN_HEADINGS as headings } from "../src/app-shell/tabCoverage";

async function screenHasData(page: Page, screen: ScreenId, settleReads: () => Promise<void>) {
  switch (screen) {
    case "overview":
      await expect(page.getByText(/Estate assurance · [1-9]\d* (enrolled )?devices/)).toBeVisible();
      break;
    case "inventory":
    case "configuration":
      await expect(page.getByRole("main").getByRole("button").filter({ has: page.getByText(/^(?:FW|CLS|MGR|DEV|GRID)-[A-Z]+-\d+(?:-M\d+)?$/) }).first()).toBeVisible();
      break;
    case "policy": {
      // Settle each lazy read before counting children; collection actions are never clicked.
      await settleReads();
      const tree = page.getByRole("navigation", { name: "Management policies" });
      // The tree lives in the scope bar's picker, closed on arrival.
      // Scoped to the screen's own scope bar (the shell rail and the gateways chip carry dialog buttons too); the picker is
      // its first dialog button in document order.
      const trigger = page.getByRole("main").getByRole("region", { name: "Policy scope", exact: true }).locator('button[aria-haspopup="dialog"]').first();
      const openPicker = async () => { if (await tree.count() === 0) { await trigger.click(); await settleReads(); } };
      // Wait for the data-ready state instead of counting once: the picker, or the empty-snapshot status.
      const noSnapshot = page.getByRole("status", { name: "No policy snapshot" });
      await expect(trigger.or(noSnapshot).first()).toBeVisible();
      if (await trigger.count() === 0) {
        await expect(noSnapshot).toBeVisible();
        break;
      }
      await openPicker();
      await expect(tree).toBeVisible();
      const sources = tree.getByRole("group", { name: "Policy source", exact: true });
      let selected = false;
      for (let s = 0; s < await sources.count() && !selected; s++) {
        const source = sources.nth(s);
        // The first source opens on its own; the source header is always the first button in its group.
        const header = source.getByRole("button").first();
        if (await header.getAttribute("aria-expanded") === "false") { await header.click(); await settleReads(); }
        await expect(header).toHaveAttribute("aria-expanded", "true");
        const containers = source.getByRole("group", { name: "Policy container", exact: true });
        if (await containers.count() === 0) {
          await expect(source.getByText("No policy containers in this snapshot.", { exact: true })).toBeVisible();
        }
        for (let c = 0; c < await containers.count() && !selected; c++) {
          const container = containers.nth(c);
          await container.getByRole("button", { expanded: false }).first().click();
          await settleReads();
          const policy = container.getByRole("button", { name: /^Policy / }).first();
          if (await policy.count() > 0) {
            await policy.click(); // choosing a policy closes the picker
            await settleReads();
            await openPicker();
            await expect(tree.locator('button[aria-pressed="true"]').first()).toBeVisible();
            await page.keyboard.press("Escape");
            await expect(page.getByRole("region", { name: "Policy content", exact: true })
              .getByRole("region", { name: "Policy rulebase", exact: true })).toBeVisible();
            selected = true;
          } else {
            await expect(container.getByText("No policies in this snapshot.", { exact: true })).toBeVisible();
          }
        }
      }
      if (!selected) await expect(page.getByRole("status", { name: "No collected policy" })).toBeVisible();
      break;
    }
    case "compliance": {
      const table = page.getByRole("table").filter({ has: page.getByRole("columnheader", { name: "Control", exact: true }) });
      // Five cells distinguish a real control from the one-cell loading/empty placeholder.
      await expect.poll(() => table.getByRole("row").nth(1).getByRole("cell").count()).toBe(5);
      break;
    }
    case "backups":
      // Switch for a role that can change the target, plain target text (role="img") for one that cannot.
      await expect(page.getByRole("checkbox", { name: /^Backup target / }).or(page.getByRole("img", { name: /^Backup target / })).first()).toBeVisible();
      break;
    case "operations": {
      const segments = page.getByRole("group", { name: "Readiness segments" });
      await expect(segments.getByRole("button")).toHaveCount(5);
      const table = page.getByRole("table", { name: "HA clusters", exact: true });
      for (const name of ["Status", "Cluster", "Roles", "Reason", "Checked"]) {
        await expect(table.getByRole("columnheader", { name, exact: true })).toBeVisible();
      }
      // Under aiview on "Can fail over now", failover execution is masked out so no visible row has an action and the
      // empty Action column is omitted (UI review lane M, M2).
      if (await segments.getByRole("button", { name: /^Can fail over now:/, pressed: true }).count() > 0) {
        await expect(table.getByRole("columnheader", { name: "Action", exact: true })).toHaveCount(0);
      }
      const firstRow = table.locator("tbody tr[data-readiness-row]").first();
      await expect(firstRow).toBeVisible();
      // Summary reads may reorder rows by status; keep inspecting the same opaque identity.
      const identity = await firstRow.getAttribute("data-readiness-row");
      expect(identity).not.toBeNull();
      const row = table.locator(`tbody tr[data-readiness-row=${JSON.stringify(identity)}]`);
      // aiview may start read-only readiness (AGENTS.md, PO decision 2026-10-04) when the server grants it, so the controls
      // are offered -- or locked with the role reason -- and this read-only run never clicks them (a POST is blocked anyway).
      await expect(page.getByTestId("toolbar-run-readiness")).toBeVisible();
      await expect(page.getByRole("toolbar", { name: "Bulk readiness actions" })).toHaveCount(0);
      const before = page.url();
      // A row click opens the one detail drawer (no inline expansion, no second verdict card).
      await row.getByRole("cell").nth(2).click();
      const drawer = page.getByRole("dialog", { name: "HA readiness detail" });
      await expect(drawer.getByRole("button", { name: "Close detail" })).toBeVisible();
      expect(page.url()).toBe(before);
      await drawer.getByRole("button", { name: "Close detail" }).click();
      await expect(table).toBeVisible();
      break;
    }
    case "administration":
      // The address alone opens the Device registry page on its first tab, Device management (navigation redesign 2026-11-12).
      // The aiview role holds no Admin plane, so the registry draws no selection column; a populated estate shows device rows.
      await expect(page.getByRole("tabpanel", { name: "Device management" }).getByRole("table", { name: "Device registry" }).getByRole("row").nth(1)).toBeVisible();
      break;
    case "trace":
      // Trace opens on the topology path; the old Path analysis form is its first mode.
      await expect(page.getByRole("tab", { name: "Topology path", selected: true })).toBeVisible();
      await expect(page.getByTestId("path-input-hint")).toBeVisible();
      break;
    case "changes":
      await expect(page.getByRole("tab", { name: "Timeline", selected: true })).toBeVisible();
      break;
  }
}

for (const screen of SCREEN_IDS) {
  test(`${screen}: renders its screen and populated estate data without loading errors`, screenTag(screen, true), async ({ page, safety }) => {
    await visit(page, `screen=${screen}`, headings[screen]);
    await screenHasData(page, screen, safety.checkpoint);
    if (screen === "configuration") {
      expect(new URL(page.url()).searchParams.get("screen"), "Legacy Configuration routes to Devices").toBe("inventory");
    }
    await safety.checkpoint();
  });

  test(`${screen}: aiview visible text passes canary and Transcript checks`, screenTag(screen), async ({ page, safety }) => {
    await visit(page, `screen=${screen}`, headings[screen]);
    await screenHasData(page, screen, safety.checkpoint);
    await safety.checkpoint();
  });
}
