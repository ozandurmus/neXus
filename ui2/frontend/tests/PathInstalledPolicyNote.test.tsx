import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PathResultView } from "../src/product-modules/policy/pathanalysis/PathResultView";
import { explain } from "../src/product-modules/policy/pathanalysis/pathWords";
import { PATH_ALLOWED, tangoHop } from "../src/preview/pathPreviewData";
import type { PathResult } from "../src/auth/adminApi";

const WORDS = "Several policies are assigned to this firewall; the one the management reports as installed was used.";

function text(result: PathResult): string {
  const view = render(<ThemeProvider theme={m3Theme}><PathResultView result={result} now={new Date("2026-11-04T08:30:00Z")} /></ThemeProvider>);
  const content = view.container.textContent ?? "";
  view.unmount();
  return content;
}

describe("the installed one of several assigned policies", () => {
  it("is said on the hop in plain words, with the age of the management's list", () => {
    expect(explain("POLICY_INSTALLED_ONE_OF_SEVERAL")).toBe(WORDS);
    const hop = { ...tangoHop(), notes: ["POLICY_INSTALLED_ONE_OF_SEVERAL"], policy_installed_list_collected_at: "2026-11-03T02:00:00Z" };
    const shown = text({ ...PATH_ALLOWED, branches: [{ ...PATH_ALLOWED.branches[0], hops: [hop] }] });
    expect(shown).toContain(WORDS);
    expect(shown).toContain("installed policy list read");
  });

  it("a hop with one policy names no list", () => {
    expect(text(PATH_ALLOWED)).not.toContain("installed policy list read");
  });
});
