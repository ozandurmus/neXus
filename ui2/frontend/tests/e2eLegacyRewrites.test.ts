import { expect, it } from "vitest";
import { LEGACY_REWRITES } from "../e2e/legacyRewrites";
import { rewriteToCanonicalUrl } from "../src/app-shell/legacyRoutes";
import { ADMIN_PAGES, SCREEN_HEADINGS, TAB_COVERAGE } from "../src/app-shell/tabCoverage";
import { RECOVERY_ENTRIES, recoveryEntryOf } from "../src/product-modules/recovery/recoveryEntry";

/** The heading the page at a canonical address shows, from the same tables the screens and the navigation use. */
function headingAt(pathname: string, search: string): string {
  const { screen } = rewriteToCanonicalUrl(pathname, search);
  if (screen === "backups") return RECOVERY_ENTRIES[recoveryEntryOf(pathname, search)].title;
  return ADMIN_PAGES.find(page => page.href === pathname)?.heading
    ?? TAB_COVERAGE.find(row => row.href === pathname && row.heading)?.heading
    ?? SCREEN_HEADINGS[screen];
}

it.each(LEGACY_REWRITES)("%s lands on %s%s under the heading the route walk waits for", (legacy, path, search, heading) => {
  const url = new URL(legacy, "https://example.invalid");
  const landed = rewriteToCanonicalUrl(url.pathname, url.search);
  expect([landed.pathname, landed.search]).toEqual([path, search]);
  expect(headingAt(landed.pathname, landed.search)).toBe(heading);
});
