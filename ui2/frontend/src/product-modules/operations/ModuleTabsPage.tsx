import type { ReactNode } from "react";

import { useLocationSearch, writeUrlParams } from "../../app-shell/urlParams";
import { M3Tabs } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import type { ScreenType } from "../../theme/tokens";

/** One tab of a module page: its address slug (`?tab=<slug>`), the words on the tab and the panel it opens. */
export interface ModuleTab {
  readonly slug: string;
  readonly label: string;
  readonly panel: ReactNode;
  /** Older or alternative `?tab=` words that open this tab (the address is never broken by a rename). */
  readonly aliases?: readonly string[];
  /** A tab the session's planes leave out of the strip; the address of a hidden tab still opens the first visible one. */
  readonly hidden?: boolean;
}

/** The tab an address names: the slug or an alias; an absent or unknown word opens the first tab. */
export function tabIndexFromSearch(tabs: readonly Pick<ModuleTab, "slug" | "aliases">[], search: string): number {
  const word = new URLSearchParams(search).get("tab");
  if (!word) return 0;
  const index = tabs.findIndex((t) => t.slug === word || (t.aliases ?? []).includes(word));
  return index < 0 ? 0 : index;
}

/**
 * One rail entry of a module as one page (module structure step 8d, OVERWATCH_MODULE_STRUCTURE_CONTRACT section 9 row 8):
 * the rail label is the title, the entry's sections are the tabs of one strip, and only the open tab is mounted so a
 * page that groups heavy panels reads one thing at a time. The open tab is part of the address (`?tab=<slug>`, replaced,
 * never pushed); the first tab is the address without a `tab`. `clearOnSwitch` names the params that belong to one
 * tab's content (an opened case, a sub-mode) and must not leak into the next tab.
 */
export function ModuleTabsPage({ title, subtitle, ariaLabel, tabs: allTabs, screenType = "list", clearOnSwitch = [], notice }: {
  readonly title: string;
  readonly subtitle: string;
  readonly ariaLabel: string;
  readonly tabs: readonly ModuleTab[];
  readonly screenType?: ScreenType;
  readonly clearOnSwitch?: readonly string[];
  /** A quiet line under the header, the same on every tab. */
  readonly notice?: ReactNode;
}) {
  const search = useLocationSearch();
  const tabs = allTabs.filter((t) => !t.hidden);
  const active = tabIndexFromSearch(tabs, search);
  const select = (next: number) => {
    const changes: Record<string, string | null> = { tab: next === 0 ? null : tabs[next].slug };
    for (const name of clearOnSwitch) changes[name] = null;
    writeUrlParams(changes, "replace");
  };
  return (
    <ScreenRoot screenType={screenType}>
      <ScreenHeader title={title} subtitle={subtitle} />
      {notice}
      <M3Tabs
        ariaLabel={ariaLabel}
        value={active}
        onChange={select}
        tabs={tabs.map((t) => ({ label: t.label, panel: t.panel }))}
      />
    </ScreenRoot>
  );
}
