import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { StatePanel, Ts } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { Hint, SectionTitle, mono, panelSx } from "./zoneMatrixUi";
import {
  addressCount, createZone, getIpamZoneProposal, zoneErrorLines,
  type IpamProposedZone, type IpamZoneProposalResponse, type IpamZoneStatus,
} from "./zoneMatrixApi";

export const NO_CELL_LINE = "No matrix cell is proposed: which zone may talk to which is a decision of people.";

/** The most blocks one printed list shows; "+N more" says the rest. */
export const PROPOSAL_LIST_CAP = 20;

const STATUS: Record<IpamZoneStatus, { readonly label: string; readonly tone: "attn" | "warn" | "unknown" | "mem" }> = {
  NEW: { label: "New zone", tone: "attn" },
  SAME: { label: "Same addresses as the zone", tone: "mem" },
  DIFFERS: { label: "Differs, not changed", tone: "warn" },
  NAME_CLASH: { label: "Name differs only in letter case, not added", tone: "warn" },
  NAME_NOT_USABLE: { label: "Value cannot be a zone name", tone: "warn" },
  TOO_MANY_BLOCKS: { label: "Too many blocks for one zone", tone: "warn" },
  NOTHING_TO_ADD: { label: "No block left to add", tone: "warn" },
  NOT_COMPARED: { label: "Not compared in this view", tone: "unknown" },
};

function BlockList({ title, blocks, count }: {
  readonly title: string; readonly blocks: readonly string[] | undefined; readonly count: number | undefined;
}) {
  if (!blocks || !count) return null;
  const shown = blocks.slice(0, PROPOSAL_LIST_CAP);
  return (
    <Box sx={{ whiteSpace: "normal" }}>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{title} ({count} {count === 1 ? "block" : "blocks"})</Typography>
      <Typography component="span" variant="body2" sx={{ ...mono, wordBreak: "break-all" }}>
        {shown.join(", ")}{count > shown.length ? `, +${count - shown.length} more` : ""}
      </Typography>
    </Box>
  );
}

/**
 * Draft zones proposed from the stored IPAM networks (PO 2026-12-23): a preview, then, only for a new zone a person
 * ticks, one call each to the ordinary zone route, with its validation. An existing zone is never changed (the
 * difference is shown), no cell is set and nothing is published.
 */
export function IpamZoneProposal({ canAdd, onClose, onFinished }: {
  readonly canAdd: boolean;
  readonly onClose: () => void;
  /** After zones were sent: what happened. The screen reloads the draft. */
  readonly onFinished: (notice: { readonly kind: "done" | "refused"; readonly lines: readonly string[] }) => void;
}) {
  const [proposal, setProposal] = useState<IpamZoneProposalResponse | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [unticked, setUnticked] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    getIpamZoneProposal()
      .then((answer) => { if (live) setProposal(answer); })
      .catch((err: unknown) => { if (live) setFailure(zoneErrorLines(err).join(" ")); });
    return () => { live = false; };
  }, []);

  const addable = canAdd && proposal && !proposal.masked ? proposal.zones.filter((z) => z.status === "NEW" && z.blocks) : [];
  const chosen = addable.filter((z) => !unticked.has(z.value));

  const add = async () => {
    if (!proposal) return;
    setBusy(true);
    const imported = proposal.last_import_at?.slice(0, 10) ?? "unknown date";
    const added: string[] = [];
    let revision = proposal.draft_revision;
    for (const zone of chosen) {
      const blocks = zone.blocks ?? [];
      try {
        const result = await createZone(revision, {
          name: zone.value, description: `Proposed from the IPAM import of ${imported}.`, role: null, blocks,
        });
        revision = result.revision;
        added.push(zone.value);
      } catch (err) {
        onFinished({ kind: "refused", lines: [
          `Zone ${zone.value} was not added.`, ...zoneErrorLines(err, blocks),
          added.length > 0 ? `Already added to the draft: ${added.join(", ")}. The draft is not published.` : "Nothing was added.",
        ] });
        return;
      }
    }
    onFinished({ kind: "done", lines: [
      `${added.length} ${added.length === 1 ? "zone was" : "zones were"} added to the draft: ${added.join(", ")}. The draft is not published.`,
      NO_CELL_LINE,
    ] });
  };

  const toggle = (value: string) => setUnticked((current) => {
    const next = new Set(current);
    if (!next.delete(value)) next.add(value);
    return next;
  });

  const columns: DataColumn<IpamProposedZone>[] = [
    ...(addable.length > 0 ? [{ key: "add", header: "Add", width: 64, title: () => undefined,
      render: (z: IpamProposedZone) => (z.status === "NEW" && z.blocks ? (
        <Checkbox size="small" checked={!unticked.has(z.value)} disabled={busy} onChange={() => toggle(z.value)}
          inputProps={{ "aria-label": `Add zone ${z.value}` }} />
      ) : null) }] : []),
    { key: "value", header: "IPAM zone value", width: 170, wrap: true, render: (z) => z.value },
    { key: "networks", header: "Networks", width: 95, align: "right", render: (z) => z.networks },
    { key: "blocks", header: "Blocks after merging", width: 120, align: "right", render: (z) => z.block_count },
    { key: "addresses", header: "Addresses", width: 120, align: "right", title: (z) => z.addresses, render: (z) => addressCount(z.addresses) },
    { key: "status", header: "Against the zones", wrap: true, title: () => undefined, render: (z) => (
      <Stack gap={0.5} alignItems="flex-start">
        <StatusChip dense tone={STATUS[z.status]?.tone ?? "unknown"} label={STATUS[z.status]?.label ?? "UNKNOWN"} />
        {z.status === "DIFFERS" ? <>
          <BlockList title="Only in the IPAM networks" blocks={z.ipam_only} count={z.ipam_only_count} />
          <BlockList title="Only in the zone" blocks={z.zone_only} count={z.zone_only_count} />
        </> : null}
        <BlockList title="Held by another zone, left out" blocks={z.held_elsewhere} count={z.held_elsewhere_count} />
      </Stack>
    ) },
  ];

  const counts = proposal?.counts;
  const conflicts = proposal?.conflicts ?? [];
  return (
    <Box component="section" aria-label="Zone proposal from IPAM" sx={panelSx}>
      <Stack direction="row" gap={1.5} alignItems="flex-start" justifyContent="space-between">
        <SectionTitle note="A preview. Nothing is saved until you add a zone to the draft, and nothing is published.">
          Zone proposal from IPAM
        </SectionTitle>
        <M3Button emphasis="text" disabled={busy} onClick={onClose}>Close</M3Button>
      </Stack>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{NO_CELL_LINE}</Typography>
      {failure ? <Typography variant="body2" role="alert" sx={{ color: m3.error }}>{failure}</Typography> : null}
      {!proposal && !failure ? <StatePanel variant="empty" title="Reading the IPAM networks…" announce="status" /> : null}
      {proposal && counts ? <>
        <Typography variant="body2" data-testid="proposal-source">
          {proposal.last_import_at === null ? "No IPAM import is stored." : <>
            Last IPAM import ({proposal.import_sources.join(", ") || "UNKNOWN"}): <Ts at={proposal.last_import_at} />.{" "}
            {counts.person_zone} of the {counts.used} networks used carry a zone set by a person in Overwatch; the others carry the IPAM value.
          </>}
        </Typography>
        <Typography variant="body2" data-testid="proposal-counts">
          {counts.total} IPAM networks: {counts.used} in proposed zones, {counts.unzoned} without a zone value (not guessed),{" "}
          {counts.link_only} that only link devices (Interface Net, Node, Nat; left out), {counts.disabled} disabled and{" "}
          {counts.missing} missing from the last import (left out), {counts.conflicted} in {proposal.conflict_count}{" "}
          conflicting {proposal.conflict_count === 1 ? "block" : "blocks"}
          {counts.unreadable > 0 ? `, ${counts.unreadable} with a block that cannot be read (UNKNOWN)` : ""}.
        </Typography>
        {proposal.compared_with ? (
          <Hint>Compared with {proposal.compared_with === "DRAFT" ? "the draft" : "the active version"}. A zone that already exists is never changed here.</Hint>
        ) : null}
        <DataTable ariaLabel="Proposed zones" columns={columns} rows={[...proposal.zones]}
          rowKey={(z) => `${proposal.zones.indexOf(z)}`} emptyText="No network has a zone value, so no zone is proposed." />
        {conflicts.length > 0 ? (
          <Box>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              Conflicts ({proposal.conflict_count}): the same block under two zone values goes into neither.
            </Typography>
            <Box component="ul" aria-label="Conflicting blocks" sx={{ m: 0, pl: 2.5 }}>
              {conflicts.slice(0, PROPOSAL_LIST_CAP).map((c) => (
                <li key={c.block}><Typography variant="body2"><Box component="span" sx={mono}>{c.block}</Box>: {c.values.join(" and ")}</Typography></li>
              ))}
            </Box>
            {proposal.conflict_count > PROPOSAL_LIST_CAP
              ? <Typography variant="body2">+{proposal.conflict_count - PROPOSAL_LIST_CAP} more</Typography> : null}
          </Box>
        ) : null}
        <BlockList title="Without a zone value" blocks={proposal.unzoned} count={proposal.unzoned_count} />
        {addable.length > 0 ? (
          <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap">
            <M3Button emphasis="filled" disabled={busy || chosen.length === 0} onClick={() => { void add(); }}>
              {busy ? "Adding…" : `Add ${chosen.length} ${chosen.length === 1 ? "zone" : "zones"} to the draft`}
            </M3Button>
            <Hint>Another person publishes the draft; no zone takes effect before that</Hint>
          </Stack>
        ) : null}
      </> : null}
    </Box>
  );
}
