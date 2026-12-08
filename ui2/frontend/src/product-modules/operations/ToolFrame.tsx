import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { m3 } from "../../theme/m3Theme";

/**
 * The frame of a tool page. On its own route it is the screen scaffold (root + header); inside a module page's tab
 * (`ModuleTabsPage`, module structure step 8d) the page already carries the title, so only the tool's contract sentence
 * stays, as the one calm line above the tool. No second heading, no second page padding.
 */
export function ToolFrame({ embedded = false, title, subtitle, children }: {
  readonly embedded?: boolean;
  readonly title: string;
  readonly subtitle: string;
  readonly children: ReactNode;
}) {
  if (embedded) {
    return (
      <Box sx={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
        <Typography variant="body2" data-testid="tool-contract" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>{subtitle}</Typography>
        {children}
      </Box>
    );
  }
  return (
    <ScreenRoot screenType="tool">
      <ScreenHeader title={title} subtitle={subtitle} />
      {children}
    </ScreenRoot>
  );
}
