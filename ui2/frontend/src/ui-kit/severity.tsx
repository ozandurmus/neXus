import Box from "@mui/material/Box";

import { m3 } from "../theme/m3Theme";
import { RADIUS, ROLE_COLORS, TYPE, UNKNOWN_HATCH, type StateRole } from "../theme/tokens";

/**
 * The one severity mapping (PO decision D3, 2026-12-07): CRITICAL = filled bad, HIGH = outlined bad, MEDIUM = warn,
 * LOW = neutral. Policy, Changes, Compliance, Operations and Log detection all draw a severity from here. ATTENTION
 * (the log detection word for a finding that needs a look) is warn, INFO and NONE are neutral, and any other word is
 * the hatched unknown, never a softer red.
 */
export type SeverityEmphasis = "filled" | "outlined" | "plain";

export interface SeverityLook {
  readonly tone: StateRole;
  readonly emphasis: SeverityEmphasis;
}

export function severityLook(severity: string | null | undefined): SeverityLook {
  switch (String(severity ?? "").trim().toUpperCase()) {
    case "CRITICAL": return { tone: "bad", emphasis: "filled" };
    case "HIGH": return { tone: "bad", emphasis: "outlined" };
    case "MEDIUM":
    case "ATTENTION": return { tone: "warn", emphasis: "plain" };
    case "LOW":
    case "INFO":
    case "NONE": return { tone: "neutral", emphasis: "plain" };
    default: return { tone: "unknown", emphasis: "plain" };
  }
}

export function severityTone(severity: string | null | undefined): StateRole {
  return severityLook(severity).tone;
}

/** The MUI `sx` colours of a severity chip or badge. */
export function severitySx(severity: string | null | undefined) {
  const { tone, emphasis } = severityLook(severity);
  const c = ROLE_COLORS[tone];
  if (emphasis === "filled") return { bgcolor: m3.error, color: m3.onError, border: `1px solid ${m3.error}`, backgroundImage: "none" } as const;
  if (emphasis === "outlined") return { bgcolor: "transparent", color: m3.onErrorContainer, border: `1px solid ${m3.error}`, backgroundImage: "none" } as const;
  return { bgcolor: c.bg, color: c.fg, border: `1px solid ${c.border}`, backgroundImage: c.hatched ? UNKNOWN_HATCH : "none" } as const;
}

/** A severity word as a pill drawn by the one mapping. */
export function SeverityPill({ severity, label, dense = false, title, fact }: {
  readonly severity: string | null | undefined; readonly label?: string; readonly dense?: boolean; readonly title?: string; readonly fact?: string;
}) {
  const { tone, emphasis } = severityLook(severity);
  return (
    <Box component="span" title={title} data-pill={tone} data-severity={String(severity ?? "UNKNOWN").toUpperCase()} data-emphasis={emphasis} data-fact={fact}
      sx={{ display: "inline-flex", alignItems: "center", height: dense ? 20 : 22, px: 1, borderRadius: `${RADIUS.pill}px`, whiteSpace: "nowrap",
        fontSize: TYPE.label.fontSize, lineHeight: TYPE.label.lineHeight, fontWeight: emphasis === "plain" ? 500 : 600, ...severitySx(severity) }}>
      {label ?? String(severity ?? "UNKNOWN")}
    </Box>
  );
}
