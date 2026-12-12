import { Box } from "@mui/material";
import { m3 } from "../../theme/m3Theme";

/** The words of the name-identity flag; the rule viewer's own tag carries the same label and title. */
export const NAME_IDENTITY_LABEL = "Name identity";
export const NAME_IDENTITY_TITLE = "Identified by name only; the source did not keep a stable identifier";

/**
 * Evidence identity is the rule key, never a display name (Policy Insights next-phase design section 3): a rule the source
 * gave no stable identifier is identified by its name, so a rename changes what a proposal item points at. The tag says so
 * wherever a proposal item or a basket row is shown. Renders nothing for a keyed rule or an unknown flag, which makes no claim.
 */
export function NameIdentityTag({ identityFallback }: { identityFallback: boolean | null | undefined }) {
  if (identityFallback !== true) return null;
  return <Box component="span" data-name-identity title={NAME_IDENTITY_TITLE}
    sx={{ display: "inline-flex", alignItems: "center", height: 16, px: 0.5, borderRadius: "4px", fontSize: 10, fontWeight: 700, letterSpacing: "0.04em", textTransform: "uppercase", bgcolor: m3.scHigh, color: m3.onSurfaceVar, flex: "none" }}>{NAME_IDENTITY_LABEL}</Box>;
}

/**
 * Whether a basket row's rule key is the name-based history key. A basket row is not stored yet, so it has no stored flag; its
 * key is the history rule key the server derives (V120): "uuid:" for a rule with its own identifier, "name:" when it has none.
 * A key of any other shape is neither, so the answer is null (no claim), never false. The saved proposal stores the server's
 * own flag at save time.
 */
export function basketKeyIsNameOnly(ruleKey: string): boolean | null {
  if (ruleKey.startsWith("name:")) return true;
  if (ruleKey.startsWith("uuid:")) return false;
  return null;
}
