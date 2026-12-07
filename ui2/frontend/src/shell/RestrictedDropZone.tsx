import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";
import { m3 } from "../theme/m3Theme";
import { ROLE_LOCK_LABEL } from "./actionAccess";

/**
 * The one drop zone a role that may not upload sees (UI review 2026-12-07, lane F): the same dashed outline as a live
 * zone, on the page surface instead of a grey filled block that reads as broken, its title ending in the shared role
 * suffix and an optional caption beneath it. Presentation only; the server still decides every upload.
 */
export function RestrictedDropZone({ label, title, children }: { readonly label: string; readonly title: string; readonly children?: ReactNode }) {
  return (
    <Box role="group" aria-label={label} aria-disabled="true" data-restricted-dropzone
      sx={{ my: 2, p: 2.5, border: `1px dashed ${m3.outlineVar}`, borderRadius: 2, textAlign: "center", color: m3.onSurfaceVar, bgcolor: "transparent" }}>
      <Typography>{title} · {ROLE_LOCK_LABEL}</Typography>
      {children && <Typography variant="caption" display="block">{children}</Typography>}
    </Box>
  );
}
