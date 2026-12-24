import { Box, Button, Link, Typography } from "@mui/material";
import { LabelFilter, type ApprovedLabelsRead } from "./LabelFilter";
import { canonicalInventoryEntryHref } from "../contracts/links";
import { m3 } from "../theme/m3Theme";

export const LABEL_RULE_WORDS = "Approved labels only. Any chosen label within a group matches; every group with a choice must match.";
export const LABEL_SCREEN_HREF = canonicalInventoryEntryHref("labels");

/** The server's refusal of a label that is not in use any more, in its own words; null for every other failure. */
export function labelRefusalText(failure: unknown): string | null {
  const body = (failure as { body?: { error?: unknown; message?: unknown } } | null)?.body;
  return body?.error === "UNKNOWN_LABEL" && typeof body.message === "string" ? body.message : null;
}

/**
 * The label filter of Policy > Insights, the risky-rules table, the object search across containers and the report form: the
 * shared one-menu-per-group control with the counts of the policies, the matching rule in one line and the way to the label
 * screen. The service does the narrowing. A report over firewalls passes `kind="DEVICE"`; the report form has no list of
 * targets and passes no ids.
 */
export function InsightsLabelFilter({ read, policyIds, value, onChange, kind = "POLICY" }: {
  readonly read: ApprovedLabelsRead;
  readonly policyIds?: readonly string[];
  readonly kind?: "DEVICE" | "POLICY";
  readonly value: readonly string[];
  readonly onChange: (next: readonly string[]) => void;
}) {
  const noControl = !read.labels || read.labels.groups.length === 0;
  return (
    <Box data-testid="insights-label-filter" sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
      <LabelFilter read={read} kind={kind} ids={policyIds} value={value} onChange={onChange} />
      {noControl && value.length > 0 && <Box><Button size="small" onClick={() => onChange([])}>Clear labels</Button></Box>}
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        {LABEL_RULE_WORDS} <Link href={LABEL_SCREEN_HREF} sx={{ color: "inherit" }}>{kind === "DEVICE" ? "Label firewalls" : "Label policies"}</Link>
      </Typography>
    </Box>
  );
}
