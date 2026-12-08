import Box from "@mui/material/Box";

import { moduleEntryHref, parseFromModule } from "../contracts/links";
import {
  PRODUCT_MODULE_SHORT_NAMES,
  isActiveBusinessModuleId,
  type ProductModuleId,
} from "../contracts/modules";
import { m3 } from "../theme/m3Theme";
import { entitledBusinessModules, type NavSessionGrants } from "./navModel";
import { handleInAppLinkClick } from "./urlParams";

/**
 * Presentation-only cross-module return strip (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 6.2 item 3):
 * Validates `&from=<ProductModuleId>` against `{inventory, policy, operations, recovery, change, shell}`
 * (rejecting invalid strings, reserved `change`, same-module links, and unentitled source modules) and
 * renders a quiet `← Back to <Module>` return link without ever influencing authorization.
 */
export function CrossModuleReturnBar({
  search,
  currentOwner,
  session,
}: {
  readonly search: string;
  readonly currentOwner: Exclude<ProductModuleId, "change">;
  readonly session: NavSessionGrants | null | undefined;
}) {
  const from = parseFromModule(search);
  if (!from || from === currentOwner) return null;

  if (isActiveBusinessModuleId(from)) {
    const entitled = entitledBusinessModules(session);
    if (!entitled.includes(from)) return null;
  }

  const label = `← Back to ${PRODUCT_MODULE_SHORT_NAMES[from]}`;
  const href = moduleEntryHref(from);

  return (
    <Box
      component="nav"
      aria-label="Cross-module return"
      data-testid="cross-module-return"
      onClick={(e) => {
        handleInAppLinkClick(e);
      }}
      sx={{
        display: "flex",
        alignItems: "center",
        px: { xs: 2, md: 3 },
        py: 0.75,
        bgcolor: m3.scLow,
        borderBottom: `1px solid ${m3.outlineVar}`,
      }}
    >
      <Box
        component="a"
        href={href}
        data-return-module={from}
        sx={{
          display: "inline-flex",
          alignItems: "center",
          fontSize: 13,
          lineHeight: "20px",
          fontWeight: 500,
          color: m3.primary,
          textDecoration: "none",
          "&:hover": { textDecoration: "underline" },
          "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
        }}
      >
        {label}
      </Box>
    </Box>
  );
}
