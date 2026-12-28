import { useMemo, useState } from "react";
import { Box, Button, Stack, TextField, Typography } from "@mui/material";
import type {
  ProposalState,
  StoredProposalDetail,
  StoredProposalHeader,
  StoredProposalItem,
} from "../../auth/adminApi";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { DetailDrawer } from "../../ui-kit/DetailDrawer";
import { FilterToolbar, type ToolbarFilter } from "../../ui-kit/FilterToolbar";
import { Loadable } from "../../ui-kit/Loadable";
import { StatusPill } from "../../ui-kit/StatusPill";
import { formatCount } from "../../ui-kit/format";
import { actorLabel, statusWord } from "../../ui-kit/presenters";
import { formatStamp } from "../../ui-kit/time";
import { MONO, m3 } from "../../theme/m3Theme";
import { RADIUS, type StateRole } from "../../theme/tokens";
import {
  CHANGE_LIST_NOTICE,
  INSTALL_CAVEAT,
  OPTION_SHORT_LABEL,
  buildRecertificationHistoryHref,
  driftReasonLabel,
  formatCappedItems,
  formatProposalFreeText,
  formatProposalTitle,
  itemObservationMeta,
  mergeObservationPills,
  proposalObservationMeta,
  recertificationBadgeMeta,
  serverEffectToBasket,
  type OptionKind,
  type ParsedProposalDriftError,
} from "./policyInsightActions";
import { PolicyReportButtons } from "./PolicyReportButtons";
import { MergeShapeView } from "./MergeShapeView";

/** A typed reason has at most 2000 characters; only the plan of a narrowing is longer, and it is shown short until asked for. */
export function ItemReason({ text }: { readonly text: string }) {
  const [all, setAll] = useState(false);
  if (text.length <= 2000) return <>{text}</>;
  return <>{all ? text : `${text.slice(0, 500)} … `}{" "}
    <Button size="small" sx={{ p: 0, minWidth: 0, verticalAlign: "baseline" }} aria-expanded={all} onClick={() => setAll(!all)}>
      {all ? "Show fewer" : `Show all ${text.length.toLocaleString("en-US")} characters`}
    </Button></>;
}

const MAX_INLINE_PROPOSAL_ITEMS = 10;
const MAX_INLINE_DRIFT_ITEMS = 5;

export interface ActiveDriftPrompt extends ParsedProposalDriftError {
  readonly proposalId?: string;
  readonly source: "proposal" | "basket" | "reorder";
}

function proposalStateMeta(state: ProposalState | string): { word: string; tone: StateRole } {
  switch (state) {
    case "DRAFT": return { word: "Draft", tone: "neutral" };
    case "SUBMITTED": return { word: "Submitted", tone: "warn" };
    case "APPROVED": return { word: "Approved", tone: "neutral" };
    case "REJECTED": return { word: "Rejected", tone: "warn" };
    case "WITHDRAWN": return { word: "Withdrawn", tone: "neutral" };
    default: return { word: "UNKNOWN", tone: "unknown" };
  }
}

function latestItemObservedAt(items: readonly StoredProposalItem[] | undefined): string | null {
  if (!items || items.length === 0) return null;
  let latest: string | null = null;
  for (const item of items) {
    if (!item.observedAt) continue;
    if (!latest || item.observedAt > latest) latest = item.observedAt;
  }
  return latest;
}

function equivalenceSummaryWord(eq: string | null | undefined): string {
  switch (eq) {
    case "EQUIVALENT": return "PROVEN no behaviour change";
    case "CHANGES": return "Verdict-safe, inspection changes";
    case "MIXED_NON_EQUIVALENT": return "Behaviour or retention may change";
    case "NOT_PROVEN": return "Equivalence not proven";
    default: return "UNKNOWN";
  }
}

function summarizeStoredItems(items: readonly StoredProposalItem[]) {
  const counts: Record<OptionKind, number> = {
    DISABLE_RULE: 0,
    DELETE_RULE: 0,
    REORDER_RULE: 0,
    MERGE_RULES: 0,
    KEEP_WITH_REASON: 0,
  };
  let noChange = 0;
  let inspection = 0;
  let mayChange = 0;
  let retention = 0;
  for (const item of items) {
    if (item.optionKind in counts) counts[item.optionKind as OptionKind]++;
    if (item.changeEffect === "NO_BEHAVIOUR_CHANGE") noChange++;
    else if (item.changeEffect === "VERDICT_SAFE_INSPECTION_CHANGES") inspection++;
    else if (item.changeEffect === "RETENTION_NOTE") retention++;
    else mayChange++;
  }
  return { counts, noChange, inspection, mayChange, retention };
}

export function ProposalDriftRefreshBanner({
  drift,
  busy,
  onRefresh,
  onDismiss,
}: {
  readonly drift: ActiveDriftPrompt;
  readonly busy: boolean;
  readonly onRefresh: () => void;
  readonly onDismiss: () => void;
}) {
  const capped = formatCappedItems(drift.driftedItems, MAX_INLINE_DRIFT_ITEMS);
  const refreshLabel = drift.proposalId
    ? "Refresh draft against latest snapshot"
    : "Refresh insights against latest snapshot";

  return (
    <Box
      role="alert"
      data-drift-refresh-prompt={drift.code}
      sx={{
        my: 1.5,
        p: 1.5,
        border: `1px solid ${m3.warning}`,
        borderRadius: `${RADIUS.card}px`,
        bgcolor: m3.warningContainer,
        color: m3.onWarningContainer,
      }}
    >
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        <StatusPill dense tone="warn" word="Snapshot changed while reviewing" />
        <Typography variant="body2" sx={{ fontWeight: 600, flex: 1 }}>
          {drift.message}
        </Typography>
        <Box component="span" sx={{ fontFamily: MONO, fontSize: 12 }}>
          {drift.code}
        </Box>
      </Stack>
      {capped.shown.length > 0 && (
        <Box component="ul" aria-label="Drifted proposal items" sx={{ m: 0, mt: 0.75, pl: 2.5, display: "grid", gap: 0.25 }}>
          {capped.shown.map(d => (
            <Box component="li" key={`${d.stepOrder}:${d.itemId ?? ""}:${d.driftReason}`} data-drifted-step={d.stepOrder} sx={{ fontSize: 12.5 }}>
              <b>Step #{formatCount(d.stepOrder)}</b>: {driftReasonLabel(d.driftReason)}{" "}
              <Box component="span" sx={{ fontFamily: MONO, fontSize: 11.5 }}>({d.driftReason})</Box>
            </Box>
          ))}
          {capped.moreLabel && (
            <Box component="li" data-more-count sx={{ fontSize: 12 }}>
              {capped.moreLabel}
            </Box>
          )}
        </Box>
      )}
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }}>
        <Button
          size="small"
          variant="contained"
          data-refresh-drifted-draft
          disabled={busy}
          onClick={onRefresh}
        >
          {busy ? "Refreshing…" : refreshLabel}
        </Button>
        <Button size="small" variant="outlined" disabled={busy} onClick={onDismiss}>
          Dismiss
        </Button>
      </Stack>
    </Box>
  );
}

export function LegacyChangeListImportBanner({
  changeCount,
  clientDraftCount,
  busy,
  onImportAndClear,
  onClearOnly,
}: {
  readonly changeCount: number;
  readonly clientDraftCount: number;
  readonly busy: boolean;
  readonly onImportAndClear: () => void;
  readonly onClearOnly: () => void;
}) {
  const parts: string[] = [];
  if (changeCount > 0) {
    parts.push(`${formatCount(changeCount)} planned ${changeCount === 1 ? "change" : "changes"} in the legacy browser change list`);
  }
  if (clientDraftCount > 0) {
    parts.push(`${formatCount(clientDraftCount)} local browser ${clientDraftCount === 1 ? "draft" : "drafts"}`);
  }
  return (
    <Box
      role="region"
      aria-label="Legacy browser change list import"
      data-legacy-import-banner
      sx={{
        my: 1.5,
        p: 1.5,
        border: `1px solid ${m3.outlineVar}`,
        borderRadius: `${RADIUS.card}px`,
        bgcolor: m3.scLowest,
      }}
    >
      <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap">
        <Box sx={{ flex: 1, minWidth: 240 }}>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            One-time import of browser-only planned changes ({parts.join(" and ")})
          </Typography>
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
            Import rule items into a server-ledgered draft proposal for this package and clear the legacy browser storage. {CHANGE_LIST_NOTICE}
          </Typography>
        </Box>
        <Button
          size="small"
          variant="contained"
          data-import-legacy-changelist
          disabled={busy}
          onClick={onImportAndClear}
        >
          {busy ? "Importing…" : "Import legacy change list to draft"}
        </Button>
        <Button
          size="small"
          variant="outlined"
          data-clear-legacy-changelist
          disabled={busy}
          onClick={onClearOnly}
        >
          Clear legacy change list
        </Button>
      </Stack>
    </Box>
  );
}

export interface ProposalActionCallbacks {
  readonly mayWrite: boolean;
  readonly mayApprove: boolean;
  readonly masked: boolean;
  readonly busyProposalId: string | null;
  readonly recertificationAvailable?: boolean;
  readonly onOpenRecertificationHistory?: (args: { policyId: string; ruleId: string; proposalId: string }) => void;
  readonly onSubmit: (proposalId: string) => void;
  readonly onApprove: (proposalId: string) => void;
  readonly onReject: (proposalId: string, reason: string) => void;
  readonly onWithdraw: (proposalId: string) => void;
  readonly onClone: (proposalId: string) => void;
  readonly onEditInBasket: (proposalId: string) => void;
  readonly onInspect: (proposalId: string) => void;
  readonly onExportCsv?: (detail: StoredProposalDetail) => void;
}

function ProposalActionsRow({
  proposal,
  detail,
  callbacks,
  showInspectButton = true,
}: {
  readonly proposal: StoredProposalHeader;
  readonly detail?: StoredProposalDetail;
  readonly callbacks: ProposalActionCallbacks;
  readonly showInspectButton?: boolean;
}) {
  const [rejectOpen, setRejectOpen] = useState(false);
  const [rejectReason, setRejectReason] = useState("");
  const [rejectError, setRejectError] = useState("");

  const { mayWrite, mayApprove, busyProposalId } = callbacks;
  const isBusy = busyProposalId === proposal.proposalId;
  const state = proposal.proposalState;
  const isDraft = state === "DRAFT";
  const isSubmitted = state === "SUBMITTED";

  const confirmReject = () => {
    const trimmed = rejectReason.trim();
    if (trimmed.length < 10 || trimmed.length > 2000) {
      setRejectError("Enter a rejection reason of 10 to 2,000 characters.");
      return;
    }
    setRejectError("");
    callbacks.onReject(proposal.proposalId, trimmed);
    setRejectOpen(false);
    setRejectReason("");
  };

  return (
    <Box sx={{ mt: 1 }}>
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        {/* Server-decided actions only (may_write / may_approve); never role-conditional */}
        {(isDraft || isSubmitted) && mayApprove && (
          <Button
            size="small"
            variant="contained"
            data-proposal-action="approve"
            disabled={isBusy}
            onClick={() => callbacks.onApprove(proposal.proposalId)}
          >
            {isBusy ? "Working…" : "Approve proposal"}
          </Button>
        )}
        {isDraft && mayWrite && (
          <Button
            size="small"
            variant={mayApprove ? "outlined" : "contained"}
            data-proposal-action="submit"
            disabled={isBusy}
            onClick={() => callbacks.onSubmit(proposal.proposalId)}
          >
            Submit for approval
          </Button>
        )}
        {isSubmitted && mayApprove && (
          <Button
            size="small"
            variant="outlined"
            data-proposal-action="reject"
            disabled={isBusy}
            onClick={() => { setRejectOpen(prev => !prev); setRejectError(""); }}
          >
            Reject
          </Button>
        )}
        {isDraft && mayWrite && (
          <Button
            size="small"
            variant="outlined"
            data-proposal-action="edit"
            disabled={isBusy}
            onClick={() => callbacks.onEditInBasket(proposal.proposalId)}
          >
            Edit in basket
          </Button>
        )}
        {mayWrite && (
          <Button
            size="small"
            variant="outlined"
            data-proposal-action="clone"
            disabled={isBusy}
            onClick={() => callbacks.onClone(proposal.proposalId)}
          >
            Clone to draft
          </Button>
        )}
        {(isDraft || isSubmitted) && mayWrite && (
          <Button
            size="small"
            data-proposal-action="withdraw"
            disabled={isBusy}
            onClick={() => callbacks.onWithdraw(proposal.proposalId)}
          >
            Withdraw
          </Button>
        )}
        {showInspectButton && (
          <Button
            size="small"
            variant="outlined"
            data-proposal-action="inspect"
            onClick={() => callbacks.onInspect(proposal.proposalId)}
          >
            Inspect details
          </Button>
        )}
        {detail && callbacks.onExportCsv && (
          <Button
            size="small"
            variant="outlined"
            data-proposal-action="export-csv"
            onClick={() => callbacks.onExportCsv!(detail)}
          >
            Export CSV
          </Button>
        )}
      </Stack>

      {/* Lane R-6: the one-click POL-01 report of this stored proposal (PDF, CSV, Excel) with the Reports History link. */}
      <Box sx={{ mt: 1 }} data-proposal-report={proposal.proposalId}>
        <PolicyReportButtons scope={`proposal-${proposal.proposalId}`} label="Report of this proposal"
          target={{ kind: "proposal", proposalId: proposal.proposalId, correlationId: proposal.correlationId }} />
      </Box>

      {rejectOpen && isSubmitted && mayApprove && (
        <Box
          data-reject-form={proposal.proposalId}
          sx={{ mt: 1, pt: 1, borderTop: `1px solid ${m3.outlineVar}` }}
        >
          <Stack direction="row" gap={1} alignItems="flex-start" flexWrap="wrap">
            <TextField
              size="small"
              label="Rejection reason (10–2,000 characters)"
              placeholder="State why this proposal is rejected"
              value={rejectReason}
              error={Boolean(rejectError)}
              helperText={rejectError || undefined}
              onChange={e => { setRejectReason(e.target.value); if (rejectError) setRejectError(""); }}
              sx={{ flex: 1, minWidth: 260 }}
            />
            <Button
              size="small"
              variant="contained"
              data-confirm-reject
              disabled={isBusy}
              onClick={confirmReject}
            >
              Confirm reject
            </Button>
            <Button
              size="small"
              onClick={() => { setRejectOpen(false); setRejectError(""); }}
            >
              Cancel
            </Button>
          </Stack>
        </Box>
      )}
    </Box>
  );
}

export function PolicySavedProposalsList({
  proposals,
  proposalsNote,
  detailsById,
  loading,
  error,
  onRetry,
  callbacks,
}: {
  readonly proposals: readonly StoredProposalHeader[];
  readonly proposalsNote?: string;
  readonly detailsById: ReadonlyMap<string, StoredProposalDetail>;
  readonly loading: boolean;
  readonly error: string;
  readonly onRetry: () => void;
  readonly callbacks: ProposalActionCallbacks;
}) {
  const [stateFilter, setStateFilter] = useState<string>("all");
  const [searchTerm, setSearchTerm] = useState<string>("");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const { masked, mayWrite, mayApprove } = callbacks;

  const stateCounts = useMemo(() => {
    const counts = {
      DRAFT: 0,
      SUBMITTED: 0,
      APPROVED: 0,
      CLOSED: 0,
      WAITING_COLLECTION: 0,
      OBSERVED_PARTIAL: 0,
      OBSERVED_COMPLETE: 0,
      STALE_SNAPSHOT: 0,
    };
    for (const p of proposals) {
      if (p.proposalState === "DRAFT") counts.DRAFT++;
      else if (p.proposalState === "SUBMITTED") counts.SUBMITTED++;
      else if (p.proposalState === "APPROVED") {
        counts.APPROVED++;
        if (p.observationState === "WAITING_COLLECTION") counts.WAITING_COLLECTION++;
        else if (p.observationState === "OBSERVED_PARTIAL") counts.OBSERVED_PARTIAL++;
        else if (p.observationState === "OBSERVED_COMPLETE") counts.OBSERVED_COMPLETE++;
        else if (p.observationState === "STALE_SNAPSHOT") counts.STALE_SNAPSHOT++;
      } else counts.CLOSED++;
    }
    return counts;
  }, [proposals]);

  const filters: readonly ToolbarFilter[] = useMemo(() => [
    {
      id: "state",
      label: "State",
      kind: "chips",
      value: stateFilter,
      defaultValue: "all",
      onChange: setStateFilter,
      options: [
        { value: "all", label: `All · ${formatCount(proposals.length)}` },
        { value: "DRAFT", label: `Draft · ${formatCount(stateCounts.DRAFT)}` },
        { value: "SUBMITTED", label: `Submitted · ${formatCount(stateCounts.SUBMITTED)}` },
        { value: "APPROVED", label: `Approved · ${formatCount(stateCounts.APPROVED)}` },
        { value: "CLOSED", label: `Rejected / Withdrawn · ${formatCount(stateCounts.CLOSED)}` },
      ],
    },
  ], [proposals.length, stateCounts, stateFilter]);

  const filtered = useMemo(() => {
    const byState = proposals.filter(p => {
      if (stateFilter === "all") return true;
      if (stateFilter === "CLOSED") return p.proposalState === "REJECTED" || p.proposalState === "WITHDRAWN";
      return p.proposalState === stateFilter;
    });
    const q = searchTerm.trim().toLowerCase();
    if (!q) return byState;
    return byState.filter(p =>
      [formatProposalTitle(p, masked), p.proposalId, p.proposalState, p.observationState]
        .some(field => (field ?? "").toLowerCase().includes(q)),
    );
  }, [proposals, stateFilter, searchTerm, masked]);

  return (
    <Box role="region" aria-label="Saved proposals" data-saved-proposals sx={{ my: 1.5 }}>
      <Box sx={{ p: 1.5, mb: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
        <Stack direction="row" gap={1} alignItems="baseline" flexWrap="wrap">
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            Saved proposals · {formatCount(proposals.length)} stored {proposals.length === 1 ? "proposal" : "proposals"}
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            ({formatCount(stateCounts.APPROVED)} approved · {formatCount(stateCounts.SUBMITTED)} submitted · {formatCount(stateCounts.DRAFT)} draft · {formatCount(stateCounts.CLOSED)} rejected or withdrawn)
          </Typography>
        </Stack>
        <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
          {proposalsNote ?? "All stored proposals of this policy."} Version-pinned to stored rule and object hashes; Overwatch records proposed policy changes and approvals without modifying any firewall. {INSTALL_CAVEAT}
        </Typography>
        {stateCounts.APPROVED > 0 && (
          <Typography variant="caption" display="block" data-saved-proposals-observation-summary sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
            Passive post-collection observation ({formatCount(stateCounts.APPROVED)} approved {stateCounts.APPROVED === 1 ? "proposal" : "proposals"}):{" "}
            {formatCount(stateCounts.OBSERVED_COMPLETE)} observed complete · {formatCount(stateCounts.OBSERVED_PARTIAL)} observed partial · {formatCount(stateCounts.WAITING_COLLECTION)} waiting for collection · {formatCount(stateCounts.STALE_SNAPSHOT)} stale snapshot
          </Typography>
        )}
        {!mayWrite && !mayApprove && (
          <Typography variant="caption" display="block" data-proposal-readonly-notice sx={{ color: m3.onSurfaceVar, mt: 0.5 }}>
            Read-only view: your session can inspect stored proposals; creating, submitting, or approving proposals is not enabled for this session.
          </Typography>
        )}
      </Box>

      {error && (
        <Box role="alert" sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.error}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" sx={{ flex: 1 }}>{error}</Typography>
            <Button size="small" variant="outlined" onClick={onRetry}>Retry saved proposals</Button>
          </Stack>
        </Box>
      )}

      <Loadable loading={loading && proposals.length === 0} label="Loading saved proposals…">
        {proposals.length > 0 && (
          <FilterToolbar
            ariaLabel="Filter saved proposals"
            search={{
              label: "Filter proposals",
              placeholder: "Title, ID, or state",
              value: searchTerm,
              onChange: setSearchTerm,
            }}
            filters={filters}
          />
        )}

        {proposals.length === 0 && !error && (
          <Typography role="status" sx={{ color: m3.onSurfaceVar, py: 2 }}>
            No stored proposals for this package.{mayWrite ? " Select rules in an Action Queue to save or approve a proposal." : ""}
          </Typography>
        )}

        {proposals.length > 0 && filtered.length === 0 && (
          <Stack direction="row" gap={1} alignItems="center" sx={{ py: 2 }}>
            <Typography role="status" sx={{ color: m3.onSurfaceVar }}>No rows match these filters.</Typography>
            <Button size="small" onClick={() => { setStateFilter("all"); setSearchTerm(""); }}>Clear filters</Button>
          </Stack>
        )}

        <Stack gap={1.5} sx={{ mt: 1.5 }}>
          {filtered.map(proposal => {
            const detail = detailsById.get(proposal.proposalId);
            const stateBadge = proposalStateMeta(proposal.proposalState);
            const obsBadge = proposalObservationMeta(proposal.observationState);
            const isExpanded = Boolean(expanded[proposal.proposalId]);
            const items = detail?.items ?? [];
            const latestObsAt = latestItemObservedAt(items);
            const itemSummary = items.length > 0 ? summarizeStoredItems(items) : null;
            const cappedItems = formatCappedItems(items, isExpanded ? items.length : MAX_INLINE_PROPOSAL_ITEMS);
            const creator = actorLabel(proposal.createdBy);
            const approver = proposal.approvedBy ? actorLabel(proposal.approvedBy) : null;
            const recertActive = Boolean(
              callbacks.recertificationAvailable
              || detail?.recertification?.available
              || proposal.recertification?.available
              || callbacks.onOpenRecertificationHistory,
            );

            return (
              <Box
                key={proposal.proposalId}
                data-saved-proposal={proposal.proposalId}
                data-proposal-state={proposal.proposalState}
                data-proposal-observation={proposal.observationState}
                sx={{
                  p: 1.5,
                  border: `1px solid ${m3.outlineVar}`,
                  borderRadius: `${RADIUS.card}px`,
                  bgcolor: m3.scLowest,
                }}
              >
                <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
                  <Typography variant="subtitle2" sx={{ mr: "auto" }}>
                    {formatProposalTitle(proposal, masked)}
                  </Typography>
                  <StatusPill dense tone={stateBadge.tone} word={stateBadge.word} />
                  {obsBadge && (
                    <Box component="span" data-observation-badge={proposal.observationState}>
                      <StatusPill dense tone={obsBadge.tone} word={obsBadge.word} />
                    </Box>
                  )}
                  {proposal.snapshotComplete === false && (
                    <StatusPill dense tone="warn" word="Snapshot incomplete" />
                  )}
                </Stack>

                <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
                  {formatCount(proposal.itemCount)} {proposal.itemCount === 1 ? "rule" : "rules"}
                  {" · "}{equivalenceSummaryWord(proposal.packageEquivalence)}
                  {" · "}Evidence: snapshot collected {proposal.snapshotCollectedAt ? formatStamp(proposal.snapshotCollectedAt) : "UNKNOWN"}
                  {latestObsAt ? ` · Last observed ${formatStamp(latestObsAt)}` : ""}
                  {proposal.createdAt ? ` · Created ${formatStamp(proposal.createdAt)} by ${creator.label}` : ""}
                  {proposal.approvedAt && approver ? ` · Approved ${formatStamp(proposal.approvedAt)} by ${approver.label}` : ""}
                </Typography>

                <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap" sx={{ mt: 0.25 }}>
                  {(detail?.proposalDigest ?? proposal.proposalDigest) && (
                    <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurfaceVar }}>
                      Digest: {(detail?.proposalDigest ?? proposal.proposalDigest)!.slice(0, 16)}…
                    </Typography>
                  )}
                  {proposal.changeTicketRef && (
                    <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                      Ticket: {formatProposalFreeText(proposal.changeTicketRef, masked)}
                    </Typography>
                  )}
                  {proposal.supersedesProposalId && (
                    <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                      Supersedes: <Box component="span" sx={{ fontFamily: MONO }}>{proposal.supersedesProposalId.slice(0, 8)}</Box>
                    </Typography>
                  )}
                </Stack>

                {proposal.summaryNote && (
                  <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
                    Summary note: {formatProposalFreeText(proposal.summaryNote, masked)}
                  </Typography>
                )}

                {proposal.proposalState === "REJECTED" && proposal.rejectionReason && (
                  <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.warningInk, fontWeight: 600 }}>
                    Rejection reason: {formatProposalFreeText(proposal.rejectionReason, masked)}
                  </Typography>
                )}

                {itemSummary && (
                  <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
                    {formatCount(itemSummary.counts.DISABLE_RULE)} Disable · {formatCount(itemSummary.counts.DELETE_RULE)} Delete · {formatCount(itemSummary.counts.REORDER_RULE)} Reorder · {formatCount(itemSummary.counts.MERGE_RULES)} Merge · {formatCount(itemSummary.counts.KEEP_WITH_REASON)} Keep
                    {" · "}{formatCount(itemSummary.noChange)} PROVEN no-change · {formatCount(itemSummary.mayChange)} Behaviour may change
                    {itemSummary.inspection > 0 ? ` · ${formatCount(itemSummary.inspection)} Verdict-safe, inspection changes` : ""}
                    {itemSummary.retention > 0 ? ` · ${formatCount(itemSummary.retention)} Retention note` : ""}
                  </Typography>
                )}

                {cappedItems.shown.length > 0 && (
                  <Box component="ul" sx={{ m: 0, mt: 1, pl: 2.5, display: "grid", gap: 0.35 }}>
                    {cappedItems.shown.map(item => {
                      const itemObs = itemObservationMeta(item.itemObservation, item.optionKind);
                      const s12Pills = item.optionKind === "MERGE_RULES" ? mergeObservationPills(item.mergeObservation) : [];
                      const showObsBadge = proposal.proposalState === "APPROVED"
                        || s12Pills.length > 0
                        || (item.itemObservation && item.itemObservation !== "PENDING");
                      return (
                        <Box component="li" key={item.itemId} sx={{ fontSize: 12 }}>
                          <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap">
                            <Box component="span" sx={{ fontWeight: 600, whiteSpace: "nowrap" }}>
                              #{item.number > 0 ? item.number : "?"} {item.ruleName}
                            </Box>
                            <span>· {OPTION_SHORT_LABEL[item.optionKind as OptionKind] ?? item.optionKind}</span>
                            <span>· {serverEffectToBasket(item.changeEffect)}</span>
                            {showObsBadge && (
                              s12Pills.length > 0 ? (
                                <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap" component="span" data-item-observation={item.itemObservation}>
                                  {s12Pills.map(p => (
                                    <Box
                                      component="span"
                                      key={p.key}
                                      data-merge-new-rule-observation={p.kind === "new-rule" ? p.code : undefined}
                                      data-merge-member-observation={p.kind === "member" ? p.code : undefined}
                                    >
                                      <StatusPill dense tone={p.tone} word={p.word} />
                                    </Box>
                                  ))}
                                </Stack>
                              ) : (
                                <Box component="span" data-item-observation={item.itemObservation}>
                                  <StatusPill dense tone={itemObs.tone} word={itemObs.word} />
                                </Box>
                              )
                            )}
                            {item.observedAt && (
                              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                                observed {formatStamp(item.observedAt)}
                              </Typography>
                            )}
                            {item.recertificationBadge && (
                              <Box component="span" data-recertification-badge={item.recertificationBadge.recertificationState}>
                                <StatusPill
                                  dense
                                  tone={recertificationBadgeMeta(item.recertificationBadge.recertificationState).tone}
                                  word={recertificationBadgeMeta(item.recertificationBadge.recertificationState).word}
                                />
                              </Box>
                            )}
                            {item.decisionReason && (
                              <span>· Reason: <ItemReason text={formatProposalFreeText(item.decisionReason, masked)} /></span>
                            )}
                            {item.optionKind === "MERGE_RULES" && (
                              <Box sx={{ flexBasis: "100%" }}><MergeShapeView shape={item.mergeShape} /></Box>
                            )}
                            {item.optionKind === "KEEP_WITH_REASON" && recertActive && item.ruleId && (
                              <Box
                                component="a"
                                data-recertification-history-link={item.ruleId}
                                href={buildRecertificationHistoryHref(proposal.policyId, item.ruleId)}
                                onClick={e => {
                                  if (callbacks.onOpenRecertificationHistory) {
                                    e.preventDefault();
                                    callbacks.onOpenRecertificationHistory({
                                      policyId: proposal.policyId,
                                      ruleId: item.ruleId,
                                      proposalId: proposal.proposalId,
                                    });
                                  }
                                }}
                                sx={{ fontSize: 12, color: m3.primary }}
                              >
                                Recertification history
                              </Box>
                            )}
                          </Stack>
                        </Box>
                      );
                    })}
                    {cappedItems.moreLabel && (
                      <Box component="li" data-proposal-more sx={{ fontSize: 12, color: m3.onSurfaceVar }}>
                        {cappedItems.moreLabel}{" "}
                        <Button size="small" onClick={() => setExpanded(prev => ({ ...prev, [proposal.proposalId]: true }))}>
                          Show all
                        </Button>
                      </Box>
                    )}
                  </Box>
                )}

                <ProposalActionsRow proposal={proposal} detail={detail} callbacks={callbacks} />
              </Box>
            );
          })}
        </Stack>
      </Loadable>
    </Box>
  );
}

export function PolicySavedProposalsDrawer({
  open,
  onClose,
  proposals,
  detailsById,
  selectedProposalId,
  onSelectProposal,
  loadingDetail,
  callbacks,
}: {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly proposals: readonly StoredProposalHeader[];
  readonly detailsById: ReadonlyMap<string, StoredProposalDetail>;
  readonly selectedProposalId: string | null;
  readonly onSelectProposal: (proposalId: string | null) => void;
  readonly loadingDetail: boolean;
  readonly callbacks: ProposalActionCallbacks;
}) {
  const { masked } = callbacks;
  const selectedHeader = selectedProposalId
    ? proposals.find(p => p.proposalId === selectedProposalId) ?? detailsById.get(selectedProposalId) ?? null
    : null;
  const selectedDetail = selectedProposalId ? detailsById.get(selectedProposalId) : undefined;
  const recertDrawerActive = Boolean(
    callbacks.recertificationAvailable
    || selectedDetail?.recertification?.available
    || selectedHeader?.recertification?.available
    || callbacks.onOpenRecertificationHistory,
  );
  const selectedPolicyId = selectedHeader?.policyId ?? "";
  const selectedIdForLinks = selectedHeader?.proposalId ?? "";

  const itemColumns: ReadonlyArray<DataColumn<StoredProposalItem>> = useMemo(() => [
    {
      key: "step",
      header: "#",
      width: 44,
      align: "right",
      priority: 1,
      render: row => formatCount(row.stepOrder),
    },
    {
      key: "rule",
      header: "Rule",
      priority: 1,
      render: row => (
        <Box component="span" sx={{ whiteSpace: "nowrap", fontWeight: 600 }}>
          #{row.number > 0 ? row.number : "?"} {row.ruleName}
        </Box>
      ),
    },
    {
      key: "option",
      header: "Decision",
      width: 96,
      priority: 1,
      render: row => OPTION_SHORT_LABEL[row.optionKind as OptionKind] ?? row.optionKind,
    },
    {
      key: "effect",
      header: "Effect",
      width: 190,
      priority: 1,
      render: row => {
        const word = serverEffectToBasket(row.changeEffect);
        const tone: StateRole = word === "Behaviour may change" || word === "Verdict-safe, inspection changes" ? "warn" : "neutral";
        return <StatusPill dense tone={tone} word={word} />;
      },
    },
    {
      key: "finding",
      header: "Finding",
      width: 112,
      priority: 2,
      render: row => `${row.insightType} · ${row.evidenceGrade}`,
    },
    {
      key: "hashes",
      header: "Rule / objects hash",
      width: 156,
      mono: true,
      priority: 2,
      render: row => {
        const rShort = row.ruleHash ? row.ruleHash.slice(0, 8) : "UNKNOWN";
        const oShort = row.objectsHashUnknown ? "UNKNOWN" : (row.objectsHash ? row.objectsHash.slice(0, 8) : "UNKNOWN");
        return `${rShort} / ${oShort}`;
      },
    },
    {
      key: "observation",
      header: "Observation",
      width: 210,
      priority: 2,
      render: row => {
        const obs = itemObservationMeta(row.itemObservation, row.optionKind);
        const s12Pills = row.optionKind === "MERGE_RULES" ? mergeObservationPills(row.mergeObservation) : [];
        return (
          <Stack gap={0.35} alignItems="flex-start">
            {s12Pills.length > 0 ? (
              <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap" data-item-observation={row.itemObservation}>
                {s12Pills.map(p => (
                  <Box
                    component="span"
                    key={p.key}
                    data-merge-new-rule-observation={p.kind === "new-rule" ? p.code : undefined}
                    data-merge-member-observation={p.kind === "member" ? p.code : undefined}
                  >
                    <StatusPill dense tone={p.tone} word={p.word} />
                  </Box>
                ))}
              </Stack>
            ) : (
              <Box component="span" data-item-observation={row.itemObservation}>
                <StatusPill dense tone={obs.tone} word={obs.word} />
              </Box>
            )}
            {row.observedAt && (
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                Observed {formatStamp(row.observedAt)}
              </Typography>
            )}
            {row.recertificationBadge && (
              <Box component="span" data-recertification-badge={row.recertificationBadge.recertificationState}>
                <StatusPill
                  dense
                  tone={recertificationBadgeMeta(row.recertificationBadge.recertificationState).tone}
                  word={recertificationBadgeMeta(row.recertificationBadge.recertificationState).word}
                />
              </Box>
            )}
            {row.optionKind === "KEEP_WITH_REASON" && recertDrawerActive && row.ruleId && selectedPolicyId && (
              <Box
                component="a"
                data-recertification-history-link={row.ruleId}
                href={buildRecertificationHistoryHref(selectedPolicyId, row.ruleId)}
                onClick={e => {
                  if (callbacks.onOpenRecertificationHistory) {
                    e.preventDefault();
                    callbacks.onOpenRecertificationHistory({
                      policyId: selectedPolicyId,
                      ruleId: row.ruleId,
                      proposalId: selectedIdForLinks,
                    });
                  }
                }}
                sx={{ fontSize: 12, color: m3.primary }}
              >
                Recertification history
              </Box>
            )}
          </Stack>
        );
      },
    },
  ], [recertDrawerActive, selectedPolicyId, selectedIdForLinks, callbacks.onOpenRecertificationHistory]);

  const title = selectedHeader
    ? formatProposalTitle(selectedHeader, masked)
    : `Saved proposals (${formatCount(proposals.length)})`;

  const drawerActions = selectedHeader && proposals.length > 1 ? (
    <Button size="small" onClick={() => onSelectProposal(null)}>
      All saved proposals ({formatCount(proposals.length)})
    </Button>
  ) : undefined;

  return (
    <DetailDrawer
      open={open}
      onClose={onClose}
      title={title}
      width="full"
      actions={drawerActions}
    >
      {!selectedHeader ? (
        <Stack gap={1.25} data-saved-proposals-drawer-list>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            {formatCount(proposals.length)} stored {proposals.length === 1 ? "proposal" : "proposals"} for this package. {CHANGE_LIST_NOTICE}
          </Typography>
          {proposals.length === 0 && (
            <Typography role="status" sx={{ color: m3.onSurfaceVar, py: 2 }}>
              No stored proposals for this package yet.
            </Typography>
          )}
          {proposals.map(p => {
            const st = proposalStateMeta(p.proposalState);
            const obs = proposalObservationMeta(p.observationState);
            return (
              <Box
                key={p.proposalId}
                data-drawer-proposal-row={p.proposalId}
                data-proposal-observation={p.observationState}
                sx={{ py: 1.25, borderBottom: `1px solid ${m3.outlineVar}` }}
              >
                <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
                  <Typography variant="subtitle2" sx={{ mr: "auto" }}>
                    {formatProposalTitle(p, masked)}
                  </Typography>
                  <StatusPill dense tone={st.tone} word={st.word} />
                  {obs && (
                    <Box component="span" data-observation-badge={p.observationState}>
                      <StatusPill dense tone={obs.tone} word={obs.word} />
                    </Box>
                  )}
                </Stack>
                <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
                  {formatCount(p.itemCount)} {p.itemCount === 1 ? "rule" : "rules"}
                  {" · "}Evidence: snapshot collected {p.snapshotCollectedAt ? formatStamp(p.snapshotCollectedAt) : "UNKNOWN"}
                </Typography>
                <ProposalActionsRow
                  proposal={p}
                  detail={detailsById.get(p.proposalId)}
                  callbacks={{ ...callbacks, onInspect: id => onSelectProposal(id) }}
                />
              </Box>
            );
          })}
        </Stack>
      ) : (
        <Box data-proposal-detail-sheet={selectedHeader.proposalId} data-proposal-observation={selectedHeader.observationState}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mb: 1.5 }}>
            <StatusPill dense tone={proposalStateMeta(selectedHeader.proposalState).tone} word={proposalStateMeta(selectedHeader.proposalState).word} />
            {proposalObservationMeta(selectedHeader.observationState) && (
              <Box component="span" data-observation-badge={selectedHeader.observationState}>
                <StatusPill dense tone={proposalObservationMeta(selectedHeader.observationState)!.tone} word={proposalObservationMeta(selectedHeader.observationState)!.word} />
              </Box>
            )}
            {selectedHeader.snapshotComplete === false && (
              <StatusPill dense tone="warn" word="Snapshot incomplete" />
            )}
          </Stack>

          <ProposalActionsRow
            proposal={selectedHeader}
            detail={selectedDetail}
            callbacks={callbacks}
            showInspectButton={false}
          />

          {/* Two-column key-value definition grid (UI Design Language v2 §9: 144 px label column + hairlines) */}
          <Box
            component="dl"
            aria-label="Proposal metadata"
            sx={{
              m: 0,
              mt: 2,
              display: "grid",
              gridTemplateColumns: "144px minmax(0, 1fr)",
              "& > dt, & > dd": {
                m: 0,
                py: 0.75,
                borderBottom: `1px solid ${m3.outlineVar}`,
                fontSize: 13,
              },
              "& > dt": { color: m3.onSurfaceVar },
            }}
          >
            <dt>Proposal ID</dt>
            <dd style={{ fontFamily: MONO, fontSize: 12 }}>{selectedHeader.proposalId}</dd>
            <dt>Correlation ID</dt>
            <dd style={{ fontFamily: MONO, fontSize: 12 }}>{selectedHeader.correlationId}</dd>
            <dt>Evidence snapshot</dt>
            <dd>
              {selectedHeader.snapshotCollectedAt ? formatStamp(selectedHeader.snapshotCollectedAt) : "UNKNOWN"}
              {" · "}{selectedHeader.snapshotComplete ? "Complete" : "Incomplete"}
            </dd>
            <dt>Passive observation</dt>
            <dd>
              {proposalObservationMeta(selectedHeader.observationState)?.word ?? statusWord(selectedHeader.observationState)}
              {latestItemObservedAt(selectedDetail?.items)
                ? ` · Last observed ${formatStamp(latestItemObservedAt(selectedDetail?.items)!)}`
                : ""}
            </dd>
            <dt>Proposal digest</dt>
            <dd style={{ fontFamily: MONO, fontSize: 12, overflowWrap: "anywhere" }}>
              {(selectedDetail?.proposalDigest ?? selectedHeader.proposalDigest) ?? "UNKNOWN"}
              {selectedHeader.digestPinned ? " (pinned)" : " (draft preview)"}
            </dd>
            <dt>Equivalence</dt>
            <dd>{equivalenceSummaryWord(selectedHeader.packageEquivalence)}{selectedHeader.acrossSections ? " · Across sections enabled" : ""}</dd>
            <dt>Ticket reference</dt>
            <dd>{formatProposalFreeText(selectedHeader.changeTicketRef, masked)}</dd>
            <dt>Summary note</dt>
            <dd>{formatProposalFreeText(selectedHeader.summaryNote, masked)}</dd>
            <dt>Created</dt>
            <dd>{selectedHeader.createdAt ? `${formatStamp(selectedHeader.createdAt)} · ${actorLabel(selectedHeader.createdBy).label}` : "UNKNOWN"}</dd>
            {selectedHeader.submittedAt && (
              <>
                <dt>Submitted</dt>
                <dd>{formatStamp(selectedHeader.submittedAt)} · {actorLabel(selectedHeader.submittedBy).label}</dd>
              </>
            )}
            {selectedHeader.approvedAt && (
              <>
                <dt>Approved</dt>
                <dd>{formatStamp(selectedHeader.approvedAt)} · {actorLabel(selectedHeader.approvedBy).label}</dd>
              </>
            )}
            {selectedHeader.rejectedAt && (
              <>
                <dt>Rejected</dt>
                <dd>
                  {formatStamp(selectedHeader.rejectedAt)} · {actorLabel(selectedHeader.rejectedBy).label}
                  {selectedHeader.rejectionReason ? ` · ${formatProposalFreeText(selectedHeader.rejectionReason, masked)}` : ""}
                </dd>
              </>
            )}
            {selectedHeader.supersedesProposalId && (
              <>
                <dt>Supersedes</dt>
                <dd style={{ fontFamily: MONO, fontSize: 12 }}>{selectedHeader.supersedesProposalId}</dd>
              </>
            )}
          </Box>

          <Typography variant="subtitle2" sx={{ mt: 2.5, mb: 1 }}>
            Ordered rule decisions ({formatCount(selectedDetail?.items.length ?? selectedHeader.itemCount)})
          </Typography>
          <Loadable loading={loadingDetail && !selectedDetail} label="Loading proposal items…">
            {selectedDetail && (
              <>
                <DataTable
                  ariaLabel="Proposal items"
                  columns={itemColumns}
                  rows={selectedDetail.items}
                  rowKey={row => row.itemId}
                  emptyText="No rule items recorded in this proposal."
                />
                {selectedDetail.items.some(i => i.decisionReason || i.policyWarnings.length > 0) && (
                  <Box component="ul" aria-label="Item reasons and warnings" sx={{ m: 0, mt: 1, pl: 2.5, display: "grid", gap: 0.35 }}>
                    {selectedDetail.items.filter(i => i.decisionReason || i.policyWarnings.length > 0).map(i => (
                      <Box component="li" key={`note-${i.itemId}`} sx={{ fontSize: 12 }}>
                        <Box component="span" sx={{ fontWeight: 600, whiteSpace: "nowrap" }}>
                          #{i.number > 0 ? i.number : "?"} {i.ruleName}
                        </Box>
                        {i.decisionReason ? <> · Reason: <ItemReason text={formatProposalFreeText(i.decisionReason, masked)} /></> : ""}
                        {i.policyWarnings.length > 0 ? ` · Warnings: ${i.policyWarnings.join(", ")}` : ""}
                      </Box>
                    ))}
                  </Box>
                )}
              </>
            )}
          </Loadable>

          {selectedDetail?.events && selectedDetail.events.length > 0 && (
            <>
              <Typography variant="subtitle2" sx={{ mt: 2.5, mb: 0.75 }}>
                Approval ledger events ({formatCount(selectedDetail.events.length)})
              </Typography>
              <Box component="ol" aria-label="Proposal ledger events" sx={{ m: 0, pl: 2.5, display: "grid", gap: 0.35 }}>
                {selectedDetail.events.map(ev => {
                  const transitionText = ev.eventType === "OBSERVATION_RECORDED"
                    ? (ev.toState ? statusWord(ev.toState) : "Approved")
                    : `${ev.fromState ? `${statusWord(ev.fromState)} → ` : ""}${statusWord(ev.toState)}`;
                  return (
                    <Box component="li" key={ev.eventId} data-proposal-event={ev.eventType} sx={{ fontSize: 12 }}>
                      <b>{statusWord(ev.eventType)}</b> ({transitionText})
                      {" · "}{ev.occurredAt ? formatStamp(ev.occurredAt) : "UNKNOWN"}
                      {ev.eventType === "OBSERVATION_RECORDED" && ev.snapshotCollectedAt
                        ? ` · snapshot collected ${formatStamp(ev.snapshotCollectedAt)}`
                        : ""}
                      {" · "}{actorLabel(ev.actor).label}
                    </Box>
                  );
                })}
              </Box>
            </>
          )}
        </Box>
      )}
    </DetailDrawer>
  );
}
