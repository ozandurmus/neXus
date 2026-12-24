import { useEffect, useState } from "react";
import { Box, Chip, Table, TableBody, TableCell, TableHead, TableRow, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";

import { getPolicyInsightFleet, type PolicyInsightFleet, type PolicyInsightFleetCard, type PolicyInsightFleetPackage } from "../../auth/adminApi";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { plural } from "../../ui-kit/plural";
import { M3Button } from "../../ui-kit/M3Widgets";
import { m3 } from "../../theme/m3Theme";
import { ACTION_QUEUE_ORDER, type ActionQueueSlug } from "./policyInsightActions";
import { OPEN_IN_INSIGHTS, insightsLink } from "./policyInsightsDeepLink";
import { useLabelFilter } from "../../shared-domain/LabelFilter";
import { formatLabelFilter } from "../../shared-domain/labelModel";
import { labelRefusalText } from "../../shared-domain/InsightsLabelFilter";

/** Policy Insights S5 (count storage contract section 10): the fleet overview of stored insight counts per package -- "Where to start". */
export const FLEET_PAGE_SIZE = 50;
export const FLEET_HEADING = "Where to start";
/** The anchor of the existing fleet hygiene table the not-covered vendors point to (set by PolicyHygieneFleet). */
export const HYGIENE_TABLE_ANCHOR = "policy-hygiene-by-container";

/** The titles of the six card queues, as the package Insights tab prints them. */
export const FLEET_QUEUE_TITLES: Readonly<Record<ActionQueueSlug, string>> = {
  expired: "Expired or expiring", disabled: "Disabled", shadowed: "Shadowed", unused: "Unused", broad: "Broad scope", reorder: "Reorder & merge",
};

const VENDOR_WORDS: Readonly<Record<string, string>> = { CP: "Check Point", PAN: "Palo Alto", ASA: "Cisco ASA", FGT: "FortiGate" };
export const vendorWord = (vendor: string | null | undefined): string => (vendor ? VENDOR_WORDS[vendor] ?? vendor : "UNKNOWN");

/** Why a count is UNKNOWN, in words; a reason this build does not know is printed as the word, never hidden. */
export function unknownReasonWords(reason: string | null | undefined): string {
  switch (reason) {
    case "NOT_COUNTED_YET": return "no collection of this package is counted yet";
    case "COLLECTION_INCOMPLETE": return "the collection was incomplete, so nothing was counted";
    case "ENGINE_FAILED": return "counting this collection failed";
    case "NOT_EVALUABLE_FOR_PACKAGE": return "the stored evidence cannot decide this queue for the whole package";
    case "NO_COUNTER_RETURNED": return "the manager returned no hit counter for this package";
    case null: case undefined: case "": return "the stored evidence gives no count";
    default: return reason;
  }
}

export const STATUS_CHIP_LABELS: Readonly<Record<string, string>> = {
  CURRENT: "Current", OLDER_COLLECTION: "Older collection", LAST_COLLECTION_INCOMPLETE: "Last collection incomplete", COUNT_FAILED: "Count failed", NOT_COUNTED_YET: "Not counted yet",
};

/**
 * The sentence under a package that says what its numbers are: the status in words and the time its numbers are of. An older, failed or
 * incomplete package says so and labels its numbers "as of <collection time>"; a package nothing is counted for says its counts are UNKNOWN.
 */
export function statusSentence(row: Pick<PolicyInsightFleetPackage, "countStatus" | "snapshotCollectedAt">): string {
  const asOf = row.snapshotCollectedAt ? `as of ${formatStamp(row.snapshotCollectedAt)}` : null;
  switch (row.countStatus) {
    case "CURRENT": return "Counts are of the current collection.";
    case "OLDER_COLLECTION": return `Counts are from an older collection (${asOf ?? "time UNKNOWN"}); the current collection is not counted yet.`;
    case "LAST_COLLECTION_INCOMPLETE": return `The last collection was incomplete and is not counted. ${asOf ? `Numbers shown are ${asOf}.` : "No earlier collection is counted: counts are UNKNOWN."}`;
    case "COUNT_FAILED": return `Counting the last collection failed. ${asOf ? `Numbers shown are ${asOf}.` : "No earlier collection is counted: counts are UNKNOWN."}`;
    case "NOT_COUNTED_YET": return "No collection of this package is counted yet: counts are UNKNOWN.";
    default: return `${row.countStatus}${asOf ? ` (${asOf})` : ""}`;
  }
}

/** The "counts as of" cell: the age of the collection for a current package, the collection time itself for every other one; UNKNOWN without one. */
export function countsAsOf(row: Pick<PolicyInsightFleetPackage, "countStatus" | "snapshotCollectedAt">, now: Date): string {
  if (!row.snapshotCollectedAt) return "UNKNOWN";
  if (row.countStatus === "CURRENT") return `as of collection, ${relativeAge(row.snapshotCollectedAt, now)}`;
  return `as of ${formatStamp(row.snapshotCollectedAt)} (${relativeAge(row.snapshotCollectedAt, now)})`;
}

const chipColor = (status: string) => status === "CURRENT" ? m3.goodInk : status === "NOT_COUNTED_YET" ? m3.onSurfaceVar : m3.warningInk;

/** True for a payload this screen can render: the packages array is the proof (any other answer is "cannot be read", never an empty table). */
export function isFleetAnswer(value: unknown): value is PolicyInsightFleet {
  const v = value as Partial<PolicyInsightFleet> | null;
  return !!v && Array.isArray(v.packages) && typeof v.total === "number" && Array.isArray(v.notCovered ?? []);
}

function cardOf(row: PolicyInsightFleetPackage, queue: ActionQueueSlug): PolicyInsightFleetCard | undefined {
  return row.cards.find(card => card.findingQueue === queue);
}

function CountCell({ row, queue, selected }: { readonly row: PolicyInsightFleetPackage; readonly queue: ActionQueueSlug; readonly selected: boolean }) {
  const card = cardOf(row, queue);
  const title = FLEET_QUEUE_TITLES[queue];
  const cell = { px: 1, py: 0.75, ...(selected ? { fontWeight: 700, bgcolor: m3.scLow } : {}) };
  if (!card || typeof card.count !== "number" || !Number.isFinite(card.count) || card.count < 0) {
    const reason = unknownReasonWords(card?.unknownReason ?? row.unknownReason);
    return <TableCell align="right" sx={cell} data-queue={queue} title={`UNKNOWN: ${reason}`}>UNKNOWN</TableCell>;
  }
  const more = typeof card.notEvaluableCount === "number" && card.notEvaluableCount > 0 ? card.notEvaluableCount : 0;
  // Only rows the queue can list make "+N" a link; engine totals without a row per rule stay plain text.
  const listable = more > 0 && typeof card.notEvaluableRows === "number" && card.notEvaluableRows > 0;
  const linkStyle = { color: "inherit", textDecoration: "underline", textUnderlineOffset: 2 } as const;
  return (
    <TableCell align="right" sx={cell} data-queue={queue}>
      {card.count === 0 ? card.count
        : <a href={insightsLink(row.policyId, { queue })} aria-label={`${card.count} ${title}: ${OPEN_IN_INSIGHTS}`} title={`${OPEN_IN_INSIGHTS}: ${title}`}
          style={linkStyle}>{card.count}</a>}
      {more > 0 && <Typography component="span" variant="caption" sx={{ display: "block", color: "text.secondary", fontWeight: 400, whiteSpace: "nowrap" }}>
        {listable ? <a href={insightsLink(row.policyId, { queue, show: "not_evaluable" })} aria-label={`+${more} not evaluable ${title}: ${OPEN_IN_INSIGHTS}`}
          title={`${OPEN_IN_INSIGHTS}: ${title}, not evaluable`} style={linkStyle}>+{more} not evaluable</a> : <>+{more} not evaluable</>}</Typography>}
    </TableCell>
  );
}

function scrollToHygieneTable(event: { preventDefault: () => void }) {
  event.preventDefault();
  document.getElementById(HYGIENE_TABLE_ANCHOR)?.scrollIntoView?.({ behavior: "smooth", block: "start" });
}

/**
 * "Where to start": one row per Check Point and Palo Alto package, read only from the stored counts of each package's newest counted collection
 * (no package is analysed on request). The queue selector ranks the rows; every count says which collection it is of; a count nobody made is
 * UNKNOWN with its reason, never zero; each count opens the package's Insights tab on that queue. No fleet or container sum is shown: a shared
 * layer or an inherited rule is counted once per package that holds it. Other vendors are listed as not covered and point to the fleet hygiene table.
 */
export function PolicyInsightFleetOverview({ now }: { readonly now: Date }) {
  const [queue, setQueue] = useState<ActionQueueSlug>(ACTION_QUEUE_ORDER[0]);
  // The label filter of the address (the control sits above the fleet). Page and answer belong to the filter they were asked for.
  const [labelValues] = useLabelFilter();
  const labels = formatLabelFilter(labelValues) ?? "";
  const [paged, setPaged] = useState({ labels, page: 0 });
  const page = paged.labels === labels ? paged.page : 0;
  const setPage = (next: number) => setPaged({ labels, page: next });
  const [answer, setAnswer] = useState<{ labels: string; data: PolicyInsightFleet } | null>(null);
  const data = answer && answer.labels === labels ? answer.data : null;
  const [failed, setFailed] = useState(false);
  const [refusal, setRefusal] = useState("");
  useEffect(() => {
    let active = true;
    setFailed(false); setRefusal("");
    getPolicyInsightFleet(queue, page, FLEET_PAGE_SIZE, labels).then(result => {
      if (!active) return;
      // An answer that does not say it was filtered is not shown as the filtered one.
      if (isFleetAnswer(result) && (!labels || result.labelFilter)) { setAnswer({ labels, data: result }); setFailed(false); } else { setAnswer(null); setFailed(true); }
    }).catch(failure => { if (active) { setAnswer(null); setRefusal(labelRefusalText(failure) ?? ""); setFailed(true); } });
    return () => { active = false; };
  }, [queue, page, labels]);

  const shownFrom = data && data.listed > 0 ? data.page * data.pageSize + 1 : 0;
  const shownTo = data ? data.page * data.pageSize + data.listed : 0;
  return (
    <Box component="section" aria-label="Where to start: stored insight counts per package" sx={{ display: "flex", flexDirection: "column", gap: 1.25 }}>
      <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600 }}>{FLEET_HEADING}</Typography>
      <Typography variant="body2" sx={{ color: "text.secondary", maxWidth: 820 }}>
        One row per Check Point and Palo Alto package, ranked by the stored count of the queue you choose. Counts are read from each package's newest counted collection and are as of that collection, not as of now; nothing is analysed when you open this view. A count the stored evidence cannot give is UNKNOWN, never 0. Counts are per package and are not added up: a shared layer or an inherited rule appears in every package that holds it.
      </Typography>
      <ToggleButtonGroup exclusive size="small" value={queue} aria-label="Rank packages by"
        onChange={(_event, value: ActionQueueSlug | null) => { if (value) { setQueue(value); setPage(0); } }}>
        {ACTION_QUEUE_ORDER.map(slug => <ToggleButton key={slug} value={slug} sx={{ textTransform: "none", px: 1.5 }}>{FLEET_QUEUE_TITLES[slug]}</ToggleButton>)}
      </ToggleButtonGroup>
      {failed && <Typography variant="body2" sx={{ color: m3.warningInk, fontWeight: 600 }}>{refusal || "The stored counts could not be read (UNKNOWN). Nothing is shown as zero."}</Typography>}
      {!failed && !data && <Typography variant="body2" sx={{ color: "text.secondary" }}>Reading the stored counts…</Typography>}
      {data && data.packages.length === 0 && <Typography variant="body2" sx={{ color: "text.secondary" }}>{labels ? "No Check Point or Palo Alto package carries the chosen labels." : "No Check Point or Palo Alto package is stored yet, so there is nothing to rank."}</Typography>}
      {data && data.packages.length > 0 && (
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="Packages ranked by stored insight counts">
            <TableHead><TableRow>
              <TableCell scope="col" sx={{ px: 1, py: 0.75 }}>Package</TableCell>
              <TableCell scope="col" sx={{ px: 1, py: 0.75 }}>Counts are</TableCell>
              {ACTION_QUEUE_ORDER.map(slug => <TableCell key={slug} scope="col" align="right" sx={{ px: 1, py: 0.75, ...(slug === data.findingQueue ? { fontWeight: 700 } : {}) }}
                aria-sort={slug === data.findingQueue ? "descending" : undefined}>{FLEET_QUEUE_TITLES[slug]}</TableCell>)}
              <TableCell scope="col" sx={{ px: 1, py: 0.75 }}>Counts as of</TableCell>
            </TableRow></TableHead>
            <TableBody>
              {data.packages.map(row => (
                <TableRow key={row.policyId} data-status={row.countStatus}>
                  <TableCell sx={{ px: 1, py: 0.75 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>{row.policyName ?? "UNKNOWN"}</Typography>
                    <Typography variant="caption" sx={{ color: "text.secondary", display: "block" }}>
                      {vendorWord(row.vendor)} · {row.containerName ?? "UNKNOWN container"}{row.sourceName ? ` · ${row.sourceName}` : ""}
                    </Typography>
                  </TableCell>
                  <TableCell sx={{ px: 1, py: 0.75, maxWidth: 260 }}>
                    <Chip size="small" variant="outlined" label={STATUS_CHIP_LABELS[row.countStatus] ?? row.countStatus} title={row.countStatus}
                      sx={{ height: 20, fontSize: "0.7rem", fontWeight: 600, color: chipColor(row.countStatus), borderColor: m3.outlineVar }} />
                    {row.countStatus !== "CURRENT" && <Typography variant="caption" sx={{ display: "block", color: "text.secondary", mt: 0.25 }}>{statusSentence(row)}</Typography>}
                  </TableCell>
                  {ACTION_QUEUE_ORDER.map(slug => <CountCell key={slug} row={row} queue={slug} selected={slug === data.findingQueue} />)}
                  <TableCell sx={{ px: 1, py: 0.75, whiteSpace: "nowrap" }} title={row.snapshotCollectedAt ?? undefined}>{countsAsOf(row, now)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      )}
      {data && data.total > 0 && (
        <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, flexWrap: "wrap" }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>
            Showing {shownFrom}–{shownTo} of {plural(data.total, "package")}, ranked by {FLEET_QUEUE_TITLES[(data.findingQueue as ActionQueueSlug)] ?? data.findingQueue} (highest first; packages with no count last).
          </Typography>
          {data.page > 0 && <M3Button emphasis="outlined" onClick={() => setPage(data.page - 1)}>Previous {data.pageSize}</M3Button>}
          {data.moreCount > 0 && <M3Button emphasis="outlined" onClick={() => setPage(data.page + 1)}>Next {Math.min(data.pageSize, data.moreCount)}</M3Button>}
          {data.moreCount > 0 && <Typography variant="caption" sx={{ color: "text.secondary", fontWeight: 600 }}>+{data.moreCount} more</Typography>}
        </Box>
      )}
      {data?.statusCounts && data.total > 0 && (
        <Typography variant="caption" sx={{ color: "text.secondary" }}>
          Of {plural(data.total, "package")}: {(["CURRENT", "OLDER_COLLECTION", "LAST_COLLECTION_INCOMPLETE", "COUNT_FAILED", "NOT_COUNTED_YET"] as const)
            .filter(status => typeof data.statusCounts?.[status] === "number" && (data.statusCounts[status] ?? 0) > 0)
            .map(status => `${data.statusCounts?.[status]} ${STATUS_CHIP_LABELS[status].toLowerCase()}`).join(" · ") || "none counted"}.
        </Typography>
      )}
      <Typography variant="body2" sx={{ color: "text.secondary", maxWidth: 820 }}>
        Not covered here: Cisco ASA and FortiGate policies are not counted by Insights, and no number is shown for them (they are not zero).{" "}
        {data && data.notCovered.length > 0 && `Stored outside the counted vendors: ${data.notCovered.map(other => `${vendorWord(other.vendor)} ${plural(other.packages, "package")}`).join(", ")} (NOT_COVERED). `}
        Their findings are in the <a href={`#${HYGIENE_TABLE_ANCHOR}`} onClick={scrollToHygieneTable} style={{ color: "inherit", textDecoration: "underline", textUnderlineOffset: 2 }}>fleet hygiene table below</a>.
      </Typography>
    </Box>
  );
}
