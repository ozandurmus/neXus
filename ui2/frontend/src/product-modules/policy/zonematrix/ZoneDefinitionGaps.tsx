import { useMemo } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { StatusChip } from "../../../ui-kit/M3Widgets";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { Hint, SectionTitle, panelSx } from "./zoneMatrixUi";
import { SummaryReadFailure, type ZoneSummaryHandle } from "./zoneMatrixSummaryUi";
import type { SummaryZoneDefinitionGap, ZoneMatrixSummaryResponse } from "./zoneMatrixApi";

/** What a zone definition gap is (contract 3.3), said once at the top of the section. */
export const GAP_DEFINITION =
  "A zone definition gap is a rule whose addresses reach private space that no zone holds, so the rule's cells are "
  + "evaluated against UNASSIGNED. Assigning those ranges to a zone, or accepting UNASSIGNED, is the operator's decision; "
  + "nothing here refuses either.";

export const GAPS_NOT_EVIDENCED =
  "No zone definition gap evidence is stored yet; this is not a result of none found.";
export const GAPS_NONE_FOUND =
  "No rule touches an unassigned private range in the latest complete run of each policy.";
export const GAPS_NONE_FOUND_FILTERED =
  "No rule touches an unassigned private range in the latest complete run of the policy selected on the Violations tab.";
export const GAPS_NO_ADDRESSES = "The count is the number of unassigned private ranges the rule touches; addresses are not shown in this list.";

/** The policy viewer's own deep link, the same one the Violations tab rows use (`?screen=policy&policy_id=..&rule=..`). */
export function gapRuleHref(policyId: string, ruleId: string | null): string | null {
  return policyId && ruleId
    ? `?screen=policy&policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}&standard=1`
    : null;
}

const isCount = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0;

function gapRuleLabel(g: SummaryZoneDefinitionGap): string {
  const number = isCount(g.rule_number) ? `#${g.rule_number}` : "#?";
  return `${number} ${g.rule_name || "UNKNOWN"}`;
}

function rangeCountText(n: number | null | undefined): string {
  return isCount(n) ? `${n} unassigned private ${n === 1 ? "range" : "ranges"}` : "UNKNOWN number of unassigned private ranges";
}

/** The sentence that says what the total counts, as an exact count or as a lower bound. */
function totalText(rows: number, total: number | null | undefined, complete: boolean, filtered: boolean): string {
  const exact = complete && isCount(total);
  const n = isCount(total) ? total : rows;
  const scope = filtered ? "the latest complete run of the policy selected on the Violations tab" : "the latest complete run of each policy";
  const what = `${n === 1 ? "rule touches" : "rules touch"} an unassigned private range`;
  return exact
    ? `${n} ${what} in ${scope}.`
    : `At least ${n} ${what} in ${scope}. The recorded rows are partial evidence, not an exact count.`;
}

/**
 * What the section shows until the summary has a response: the reading line, the restricted panel, or the failure words of
 * the other summary tabs with their Retry. The failure is a status here, not an alert: the same read also feeds the coverage
 * strip, and a second alert for one failed read would announce it twice.
 */
function gapGate(summary: ZoneSummaryHandle) {
  if (summary.data !== null) return null;
  if (summary.error === null) return <StatePanel variant="empty" title="Reading the stored summary…" announce="status" />;
  if (isRestricted(summary.rawError)) return <RestrictedPanel area="Zone definition gaps" />;
  return (
    <StatePanel variant="error" title="The stored summary could not be read" body={summary.error} announce="status"
      action={<M3Button emphasis="outlined" onClick={summary.reload}>Retry</M3Button>} />
  );
}

/**
 * The "Zone definition gaps" section of the Zones tab (contract 3.3, 7.1): the rules of the stored summary whose addresses
 * touch unassigned private ranges. It reads the summary the screen already holds, so it makes no request of its own, and it
 * never turns "nothing stored" into "none found": a missing list is UNKNOWN, a partial list is a lower bound.
 */
export function ZoneDefinitionGaps({ summary }: { readonly summary: ZoneSummaryHandle }) {
  const { data } = summary;
  const gate = gapGate(summary);
  // Non-masked callers with policy_names_masked hold zone_matrix_read without policy_read: no policy viewer link (contract 3.4, 7.1).
  const canOpenPolicyViewer = data?.masked === true || data?.policy_names_masked !== true;

  const columns: readonly DataColumn<SummaryZoneDefinitionGap>[] = useMemo(() => [
    { key: "number", header: "#", width: 64, mono: true, align: "right",
      render: (g) => (isCount(g.rule_number) ? String(g.rule_number) : "UNKNOWN") },
    { key: "rule", header: "Rule", wrap: true, render: (g) => g.rule_name || "UNKNOWN" },
    { key: "section", header: "Section", width: 170, wrap: true, render: (g) => g.section_name || "UNKNOWN" },
    { key: "policy", header: "Policy", width: 190, wrap: true, render: (g) => g.policy_name || "UNKNOWN" },
    { key: "count", header: "Unassigned private ranges", width: 220, render: (g) => rangeCountText(g.range_count) },
    { key: "open", header: "Action", width: 120, render: (g) => {
      const href = gapRuleHref(g.policy_source_id, g.rule_id);
      return href !== null && canOpenPolicyViewer
        ? <a href={href} aria-label={`Open rule ${gapRuleLabel(g)} in the policy viewer`}>Open rule</a>
        : <Typography component="span" variant="body2" sx={{ color: m3.onSurfaceVar }}>Not available</Typography>;
    } },
  ], [canOpenPolicyViewer]);

  return (
    <Box data-testid="zone-definition-gaps" component="section" aria-label="Zone definition gaps" sx={panelSx}>
      <SectionTitle note={GAP_DEFINITION}>Zone definition gaps</SectionTitle>
      {gate !== null ? gate : data === null ? null : <GapBody data={data} columns={columns} summary={summary} />}
    </Box>
  );
}

function GapBody({ data, columns, summary }: {
  readonly data: ZoneMatrixSummaryResponse;
  readonly columns: readonly DataColumn<SummaryZoneDefinitionGap>[];
  readonly summary: ZoneSummaryHandle;
}) {
  const rows = data.zone_definition_gaps;
  const complete = data.zone_definition_gaps_complete === true;
  const filtered = Boolean(data.filters?.policy_id);
  return (
    <Stack gap={1.25}>
      <SummaryReadFailure summary={summary} />
      {filtered ? (
        <Hint>
          The list is narrowed to one policy by the filter on the Violations tab; clear that filter to see every policy.
        </Hint>
      ) : null}
      {rows == null ? (
        // The server sends no list when it recorded no gap row and cannot say the set is complete: UNKNOWN, never zero.
        <Box data-testid="zone-definition-gaps-unknown" sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
          <StatusChip dense tone="unknown" label="UNKNOWN" />
          <Typography variant="body2">{GAPS_NOT_EVIDENCED}</Typography>
        </Box>
      ) : rows.length === 0 && complete ? (
        <Typography variant="body2" data-testid="zone-definition-gaps-none">
          {filtered ? GAPS_NONE_FOUND_FILTERED : GAPS_NONE_FOUND}
        </Typography>
      ) : rows.length === 0 ? (
        <StatePanel variant="empty" title="No gap rows are recorded, and the recorded set is not known to be complete"
          body="This is partial evidence, not a result of none found." />
      ) : (
        <>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-testid="zone-definition-gaps-total">
            {!complete ? <StatusChip dense tone="warn" label="Partial evidence" /> : null}
            <Typography variant="body2" sx={{ fontWeight: 600 }}>{totalText(rows.length, data.zone_definition_gaps_total, complete, filtered)}</Typography>
          </Stack>
          <DataTable
            ariaLabel="Zone definition gap rules"
            columns={columns}
            rows={rows}
            rowKey={(g) => `${g.policy_source_id}\u0000${g.rule_id ?? ""}\u0000${g.rule_number ?? ""}`}
            emptyText="No gap rows."
          />
          <GapMore data={data} />
          <Hint>
            {GAPS_NO_ADDRESSES} {`Showing ${rows.length} ${rows.length === 1 ? "rule" : "rules"}`}
            {isCount(data.zone_definition_gaps_total) ? ` of ${complete ? "" : "at least "}${data.zone_definition_gaps_total} recorded.` : "."}
          </Hint>
        </>
      )}
    </Stack>
  );
}

/** `+N more` when the server capped the list; the server's own text wins, the count rebuilds it if the text is missing. */
function GapMore({ data }: { readonly data: ZoneMatrixSummaryResponse }) {
  const more = data.zone_definition_gaps_more;
  const capped = data.zone_definition_gaps_capped === true || (isCount(more) && more > 0);
  if (!capped) return null;
  const text = data.zone_definition_gaps_more_text || (isCount(more) ? `+${more} more` : null);
  return (
    <Typography variant="body2" data-testid="zone-definition-gaps-more" sx={{ color: m3.onSurfaceVar }}>
      {text === null ? "More rules are not shown." : `${text} rules touching an unassigned private range are not shown.`}
    </Typography>
  );
}
