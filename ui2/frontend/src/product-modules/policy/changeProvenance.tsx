import { useState } from "react";
import Box from "@mui/material/Box";

import type { AttributionState, ChangedAtBasis } from "../../auth/adminApi";
import { m3, MONO } from "../../theme/m3Theme";
import { RADIUS, TYPE } from "../../theme/tokens";

/**
 * Who and when of a stored rule revision, rendered as separate facts (design 2026-12-02, Part B): an actor badge that
 * says why a name is missing instead of one generic "UNKNOWN (observed by collection)", and a time line that says
 * whether the instant is the vendor's change stamp or only the collection time. Pure presentation of the closed
 * words the server projects; nothing here infers an actor or a change time.
 */

const REASON_WORDS: Readonly<Record<string, string>> = {
  READER_OFF_FOR_SOURCE: "Config-log reading is not enabled for this management source.",
  READER_BACKLOG: "The log was not read up to this collection yet.",
  NO_COMMIT_SEEN: "No commit in the stored log covers this collection window.",
  WINDOW_NOT_COVERED: "No commit in the stored log covers this collection window.",
  NO_ENTRY: "The log covers the window but holds no entry naming this rule.",
  RULE_REF_UNAVAILABLE: "This rule cannot be referenced in the management log.",
  EVIDENCE_AGED_OUT: "Not resolved within 14 days; no longer retried.",
  REMOVED_RULE_NO_VENDOR_STAMP: "The vendor stamps the modifier on the rule; a removed rule carries none.",
  VENDOR_STAMP_PREDATES_WINDOW: "The rule's last-modified stamp is older than the previous collection.",
  VENDOR_RECORDS_NO_RULE_AUTHOR: "This platform's configuration carries no per-rule author.",
  KEY_UNAVAILABLE: "Internal: the attribution join could not run.",
  RESOLVER_FAILED: "Internal: the attribution join could not run.",
  NO_LINK_RECORDED: "No attribution was recorded for this revision.",
  UNCLASSIFIED: "No attribution proof is stored for this revision.",
};
export function reasonWording(code: string | null | undefined): string | null {
  return code ? REASON_WORDS[code] ?? REASON_WORDS.UNCLASSIFIED : null;
}
export function timeBasisWord(basis: ChangedAtBasis | null | undefined): string {
  return basis === "VENDOR_STAMP" ? "Changed at" : "Observed at collection";
}

const badge = (ink: string, bg: string, border: string) => ({
  display: "inline-block", px: 1, lineHeight: "20px", fontSize: TYPE.label.fontSize, fontWeight: 600, borderRadius: `${RADIUS.pill}px`,
  color: ink, bgcolor: bg, border: `1px solid ${border}`, whiteSpace: "nowrap" as const,
});

/** The actor of one revision: a name badge, or UNKNOWN / UNSUPPORTED / AMBIGUOUS with the closed reason on its own line. */
export function ActorBadge({ name, state, reason }: { readonly name: string | null | undefined; readonly state: AttributionState | null | undefined; readonly reason: string | null | undefined }) {
  const word = state === "UNSUPPORTED" ? "UNSUPPORTED" : state === "AMBIGUOUS" ? "AMBIGUOUS" : name ? name : "UNKNOWN";
  const named = word === name;
  const why = reasonWording(reason);
  return (
    <Box component="span" data-actor-state={state ?? "UNKNOWN"} sx={{ display: "inline-flex", flexDirection: "column", gap: 0.25, minWidth: 0 }}>
      <Box component="span" data-actor-badge sx={named ? badge(m3.onPrimaryContainer, m3.primaryContainer, m3.primary) : badge(m3.onSurfaceVar, m3.scLow, m3.outlineVar)}>{word}</Box>
      {why && <Box component="span" data-actor-reason={reason ?? undefined} sx={{ fontSize: TYPE.label.fontSize, color: m3.onSurfaceVar, whiteSpace: "normal" }}>{why}</Box>}
    </Box>
  );
}

/** Gateway names: inline up to three, otherwise a "N gateways" pill whose click or hover shows the list. */
export function GatewayPill({ names, title }: { readonly names: readonly string[]; readonly title?: string }) {
  const [open, setOpen] = useState(false);
  if (names.length === 0) return <Box component="span" sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>Unassigned</Box>;
  if (names.length <= 3) return <Box component="span" data-gateways="inline" title={title} sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>{names.join(", ")}</Box>;
  return (
    <Box component="span" data-gateways="pill" sx={{ position: "relative", display: "inline-block" }}>
      <Box component="button" type="button" aria-expanded={open} title={names.join("\n")} onClick={() => setOpen((on) => !on)}
        sx={{ font: "inherit", fontSize: TYPE.label.fontSize, fontWeight: 500, lineHeight: "20px", px: 1.25, cursor: "pointer", borderRadius: `${RADIUS.pill}px`,
              border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, color: m3.onSurface, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
        {`${names.length} gateways`}
      </Box>
      {open && (
        <Box component="ul" aria-label="Gateways" sx={{ position: "absolute", zIndex: 2, left: 0, top: "100%", m: 0, mt: 0.5, p: 1, pl: 3, minWidth: 180, bgcolor: m3.scLowest,
                border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.pill}px`, fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>
          {names.map((n, i) => <li key={`${n}:${i}`}>{n}</li>)}
        </Box>
      )}
    </Box>
  );
}
