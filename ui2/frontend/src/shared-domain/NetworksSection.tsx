/**
 * The Networks tab of the Labels page (PO 2026-12-23): the IPAM network list with a filter per column, a person's zone, role
 * and environment for many rows at once, and the approval of the label suggestions. A value nobody gave is an empty cell,
 * never a guess; the IPAM value itself is in the row detail. A value is an operator's classification, not evidence.
 */
import { useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Chip from "@mui/material/Chip";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import {
  assignNetworks, decideNetworkLabels, getNetworks, NETWORK_EMPTY, type FacetValue, type NetworkField, type NetworkFilter,
  type NetworkFilterKey, type NetworkPage, type NetworkRow, type NetworkSelection,
} from "../modules/platform-shared/ipamApi";
import type { LabelCatalog } from "../modules/platform-shared/labelsApi";
import { describeApiError } from "../ui-kit/apiErrorText";
import { formatTimestamp } from "../ui-kit/format";
import { plural } from "../ui-kit/plural";
import { SelectField } from "../ui-kit/SelectField";
import { m3 } from "../theme/m3Theme";

export const NETWORK_PAGE_SIZE = 100;

const FIELDS: readonly { readonly field: NetworkField; readonly title: string }[] = [
  { field: "zone", title: "Zone" }, { field: "role", title: "Role" }, { field: "environment", title: "Environment" },
];
const STATE_WORDS: Record<string, string> = { ACTIVE: "Active", DISABLED: "Disabled", MISSING: "Missing from the last import" };
const IPAM_WORDS: readonly (readonly [string, string])[] = [
  ["zone", "IPAM zone"], ["role", "IPAM role"], ["environment", "IPAM environment"], ["ipType", "IP type"], ["lbRole", "LB role"],
  ["company", "Company"], ["location", "Location"], ["node", "Node"], ["applicationOrigin", "Application origin"],
  ["internalDependencyStatus", "Internal dependency status"], ["disabled", "Disabled in the IPAM"],
];

interface Pending {
  readonly title: string;
  readonly text: string;
  readonly confirm: () => Promise<string>;
}

type Run = (work: () => Promise<unknown>) => Promise<boolean>;

export function NetworksSection({ catalog, busy, run }: { readonly catalog: LabelCatalog; readonly busy: boolean; readonly run: Run }) {
  const [filter, setFilter] = useState<NetworkFilter>({});
  const [typed, setTyped] = useState({ block: "", vlan: "", description: "" });
  const [page, setPage] = useState(0);
  const [data, setData] = useState<NetworkPage | null>(null);
  const [failed, setFailed] = useState("");
  const [version, setVersion] = useState(0);
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [everyMatch, setEveryMatch] = useState(false);
  const [field, setField] = useState<NetworkField>("zone");
  const [value, setValue] = useState("");
  const [labelId, setLabelId] = useState("");
  const [pending, setPending] = useState<Pending | null>(null);
  const [done, setDone] = useState("");
  const [detail, setDetail] = useState<NetworkRow | null>(null);
  const filterKey = JSON.stringify(filter);

  useEffect(() => {
    let live = true;
    getNetworks(JSON.parse(filterKey) as NetworkFilter, page, NETWORK_PAGE_SIZE).then(
      (next) => { if (live) { setData(next); setFailed(""); } },
      (err) => { if (live) { setData(null); setFailed(describeApiError(err)); } },
    );
    return () => { live = false; };
  }, [filterKey, page, version]);

  /** A new filter starts at its first page with nothing selected: a selection never outlives what was looked at. */
  const narrow = (key: NetworkFilterKey, next: string) => {
    setFilter((current) => (current[key] ?? "") === next ? current : { ...current, [key]: next || undefined });
    setPage(0);
    setPicked(new Set());
    setEveryMatch(false);
    setDone("");
  };

  // The text filters ask the server shortly after typing stops.
  useEffect(() => {
    const timer = setTimeout(() => {
      (["block", "vlan", "description"] as const).forEach((key) => {
        const current = filter[key] ?? "";
        if (current !== NETWORK_EMPTY && current !== typed[key].trim()) narrow(key, typed[key].trim());
      });
    }, 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only typing starts the wait
  }, [typed]);

  if (failed) return <Alert severity="error">The network list could not be read: {failed}</Alert>;
  if (!data) return <Typography role="status">Loading networks…</Typography>;

  const manage = data.canManage;
  const masked = data.masked;
  const rows = data.rows;
  const names = new Map(catalog.groups.flatMap((g) => g.labels.map((l) => [l.id, `${g.name}: ${l.name}`] as const)));
  const nameOf = (id: string) => names.get(id) ?? "Label";
  const count = everyMatch ? data.total : picked.size;
  const selection: NetworkSelection = everyMatch ? { filter } : { ids: [...picked] };
  const pageSelected = rows.length > 0 && rows.every((row) => everyMatch || picked.has(row.id));
  const pages = Math.max(1, Math.ceil(data.total / NETWORK_PAGE_SIZE));

  const toggle = (id: string) => setPicked((current) => {
    const next = new Set(current);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const togglePage = () => {
    if (everyMatch) { setEveryMatch(false); setPicked(new Set()); return; }
    setPicked((current) => {
      const next = new Set(current);
      rows.forEach((row) => { if (pageSelected) next.delete(row.id); else next.add(row.id); });
      return next;
    });
  };

  const title = FIELDS.find((f) => f.field === field)!.title;
  const networks = plural(count, "network");
  const askAssign = (next: string | null) => setPending({
    title: next === null ? `Remove the assigned ${title.toLowerCase()}?` : `Assign ${title.toLowerCase()}?`,
    text: next === null
      ? `The ${title.toLowerCase()} a person assigned is removed from ${networks}. The IPAM value shows again.`
      : `${title} “${next}” is set on ${networks}. It stays through later imports.`,
    confirm: async () => {
      const result = await assignNetworks(selection, field, next, count);
      const warned = result.warnings?.includes("VALUE_SUGGESTS_NO_LABEL") ? " This value suggests no label." : "";
      return `${plural(result.networks, "network")} updated.${warned}`;
    },
  });
  const askDecide = (action: "APPROVE" | "REJECT") => setPending({
    title: action === "APPROVE" ? "Approve the suggested labels?" : "Reject the suggested labels?",
    text: `${labelId ? `The suggested label ${nameOf(labelId)}` : "Every suggested label"} of ${networks} is ${action === "APPROVE" ? "approved" : "rejected"}.`,
    confirm: async () => {
      const result = await decideNetworkLabels(selection, labelId || null, action, count);
      return `${plural(result.changed, "suggestion")} ${action === "APPROVE" ? "approved" : "rejected"} on ${plural(result.networks, "network")}.`;
    },
  });
  const confirm = async () => {
    const work = pending;
    setPending(null);
    setDone("");
    if (!work) return;
    let message = "";
    if (await run(async () => { message = await work.confirm(); })) {
      setDone(message);
      setPicked(new Set());
      setEveryMatch(false);
    }
    setVersion((current) => current + 1);
  };

  const facetOptions = (values: readonly FacetValue[], words: Record<string, string> = {}) => [
    { value: "", label: "All" },
    ...values.map((entry) => entry.value === null
      ? { value: NETWORK_EMPTY, label: `empty (${entry.count})` }
      // "Other" in a masked answer stands for several values and cannot be filtered.
      : { value: entry.value, label: `${words[entry.value] ?? entry.value} (${entry.count})`, disabled: masked && entry.value === "Other" }),
  ];
  const textFilter = (key: "block" | "vlan" | "description", label: string, canBeEmpty: boolean) => (
    <Box sx={{ display: "flex", gap: 0.5, alignItems: "center" }}>
      <TextField size="small" label={label} value={typed[key]} disabled={filter[key] === NETWORK_EMPTY}
        onChange={(e) => setTyped((current) => ({ ...current, [key]: e.target.value }))} />
      {canBeEmpty && toggleChip(`${label} empty`, filter[key] === NETWORK_EMPTY, () => {
        setTyped((current) => ({ ...current, [key]: "" }));
        narrow(key, filter[key] === NETWORK_EMPTY ? "" : NETWORK_EMPTY);
      })}
    </Box>
  );
  const needs = data.counts.needsDecision;

  return (
    <Box data-testid="networks-section" sx={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      <Typography variant="body2" data-testid="network-counts">
        {data.counts.all === 0 ? "No network has been imported yet." : (
          <>
            {plural(data.counts.all, "network")} · {data.total} match the filter · needs a decision: zone {needs.zone}, role {needs.role},
            {" "}environment {needs.environment} · {data.counts.conflicts} with a comment conflict · {data.counts.missing} missing from
            the last import · last import {formatTimestamp(data.lastImportAt)}
          </>
        )}
      </Typography>
      <Box role="group" aria-label="Filter networks" sx={{ display: "flex", gap: 1, flexWrap: "wrap", alignItems: "center" }}>
        {!masked && textFilter("block", "Block", false)}
        {!masked && textFilter("vlan", "VLAN", true)}
        {!masked && textFilter("description", "Description", true)}
        {FIELDS.map((f) => (
          <SelectField key={f.field} label={f.title} minWidth={160} value={filter[f.field] ?? ""} onChange={(next) => narrow(f.field, next)}
            options={facetOptions(data.values[f.field])} />
        ))}
        <SelectField label="State" minWidth={160} value={filter.state ?? ""} onChange={(next) => narrow("state", next)}
          options={facetOptions(data.values.state, STATE_WORDS)} />
        {toggleChip("With suggestions", filter.suggested === "any", () => narrow("suggested", filter.suggested ? "" : "any"))}
        {toggleChip("Comment conflicts", filter.conflict === "true", () => narrow("conflict", filter.conflict ? "" : "true"))}
      </Box>
      {done && <Alert severity="success" onClose={() => setDone("")}>{done}</Alert>}
      {manage && (
        <Box role="group" aria-label="Change selected networks" sx={{ display: "flex", gap: 1, flexWrap: "wrap", alignItems: "center" }}>
          <Typography variant="caption" data-testid="network-selected">
            {everyMatch ? `All ${data.total} matching the filter selected` : `${picked.size} selected`}
          </Typography>
          {!everyMatch && data.total > 0 && (
            <Button size="small" onClick={() => setEveryMatch(true)}>Select all {data.total} matching the filter</Button>
          )}
          {count > 0 && <Button size="small" onClick={() => { setEveryMatch(false); setPicked(new Set()); }}>Clear selection</Button>}
          <SelectField label="Field" minWidth={140} value={field} onChange={(next) => { setField(next as NetworkField); setValue(""); }}
            options={FIELDS.map((f) => ({ value: f.field, label: f.title }))} />
          <TextField size="small" label="Value" value={value} onChange={(e) => setValue(e.target.value)}
            inputProps={{ list: "network-values", maxLength: 64 }} />
          <datalist id="network-values">
            {data.values[field].filter((entry) => entry.value !== null).map((entry) => <option key={entry.value} value={entry.value!} />)}
          </datalist>
          <Button size="small" variant="contained" disabled={busy || !count || !value.trim()} onClick={() => askAssign(value.trim())}>Assign</Button>
          <Button size="small" variant="outlined" disabled={busy || !count} onClick={() => askAssign(null)}>Remove assigned value</Button>
          <SelectField label="Suggested label" value={labelId} onChange={setLabelId} options={[
            { value: "", label: "Every suggested label" },
            ...catalog.groups.filter((g) => !g.retired).flatMap((g) => g.labels.filter((l) => !l.retired)
              .map((l) => ({ value: l.id, label: `${g.name}: ${l.name}` }))),
          ]} />
          <Button size="small" variant="outlined" disabled={busy || !count} onClick={() => askDecide("APPROVE")}>Approve suggestions</Button>
          <Button size="small" variant="outlined" disabled={busy || !count} onClick={() => askDecide("REJECT")}>Reject suggestions</Button>
        </Box>
      )}
      <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label="Networks">
          <TableHead>
            <TableRow>
              {manage && (
                <TableCell padding="checkbox">
                  <Checkbox size="small" inputProps={{ "aria-label": `Select all ${rows.length} on this page` }} checked={pageSelected}
                    onChange={togglePage} />
                </TableCell>
              )}
              {!masked && <TableCell>Block</TableCell>}
              {!masked && <TableCell>VLAN</TableCell>}
              {!masked && <TableCell>Description</TableCell>}
              <TableCell>Zone</TableCell>
              <TableCell>Role</TableCell>
              <TableCell>Environment</TableCell>
              <TableCell>State</TableCell>
              <TableCell>Labels and suggestions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map((row) => (
              <TableRow key={row.id} data-testid="network-row">
                {manage && (
                  <TableCell padding="checkbox">
                    <Checkbox size="small" inputProps={{ "aria-label": `Select ${row.block}` }} disabled={everyMatch}
                      checked={everyMatch || picked.has(row.id)} onChange={() => toggle(row.id)} />
                  </TableCell>
                )}
                {!masked && (
                  <TableCell sx={{ whiteSpace: "nowrap" }}>
                    <Button size="small" aria-label={`Details of ${row.block}`} onClick={() => setDetail(row)}>{row.block}</Button>
                  </TableCell>
                )}
                {!masked && <TableCell sx={{ overflowWrap: "anywhere" }}>{row.vlan}</TableCell>}
                {!masked && <TableCell sx={{ overflowWrap: "anywhere", whiteSpace: "pre-line" }}>{row.description}</TableCell>}
                {FIELDS.map((f) => <TableCell key={f.field} data-testid={`network-${f.field}`}>{row[f.field]}</TableCell>)}
                <TableCell>
                  {STATE_WORDS[row.state]}
                  {row.conflict && <Chip size="small" variant="outlined" label="comment conflict" sx={{ ml: 0.5 }} />}
                </TableCell>
                <TableCell>
                  <Box sx={{ display: "flex", gap: 0.5, flexWrap: "wrap" }}>
                    {row.labels.map((label) => (
                      <Chip key={label.labelId} size="small" variant={label.state === "APPROVED" ? "filled" : "outlined"}
                        label={label.state === "APPROVED" ? nameOf(label.labelId) : `${nameOf(label.labelId)} suggested`}
                        sx={label.state === "APPROVED" ? undefined : { borderStyle: "dashed" }} />
                    ))}
                  </Box>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      {rows.length === 0 && data.counts.all > 0 && <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No network matches the filter.</Typography>}
      {pages > 1 && (
        <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}>
          <Button size="small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous page</Button>
          <Typography variant="caption">Page {page + 1} of {pages}</Typography>
          <Button size="small" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next page</Button>
        </Box>
      )}
      <Dialog open={pending !== null} onClose={() => setPending(null)} aria-labelledby="network-confirm-title">
        <DialogTitle id="network-confirm-title">{pending?.title}</DialogTitle>
        <DialogContent><Typography variant="body2">{pending?.text}</Typography></DialogContent>
        <DialogActions>
          <Button onClick={() => setPending(null)}>Cancel</Button>
          <Button variant="contained" disabled={busy} onClick={() => void confirm()}>Confirm</Button>
        </DialogActions>
      </Dialog>
      {detail && <NetworkDetail row={detail} close={() => setDetail(null)} />}
    </Box>
  );
}

function toggleChip(label: string, on: boolean, onClick: () => void) {
  return (
    <Chip size="small" clickable aria-pressed={on} label={label} onClick={onClick}
      sx={{ borderRadius: "8px", border: `1px solid ${on ? m3.primary : m3.outlineVar}`, bgcolor: on ? m3.secondaryContainer : m3.scLow }} />
  );
}

function NetworkDetail({ row, close }: { readonly row: NetworkRow; readonly close: () => void }) {
  const shown = (value: string | boolean | null | undefined) => value === true ? "yes" : value === false ? "no" : value ?? "";
  const lines: (readonly [string, string])[] = [
    ...IPAM_WORDS.map(([key, title]) => [title, shown(row.ipam?.[key])] as const),
    ...FIELDS.flatMap((f) => {
      const assigned = row.assigned?.[f.field];
      if (!assigned) return [];
      const who = `by ${assigned.by}, ${formatTimestamp(assigned.at)}`;
      return [[`Assigned ${f.title.toLowerCase()}`, assigned.value === null ? `removed ${who}` : `${assigned.value} ${who}`] as const];
    }),
    ["Comment names another value", (row.conflicts ?? []).map((c) => c.replace(":", " ").toLowerCase()).join(", ")],
    ["Network view", row.view ?? ""],
    ["Source", row.source ?? ""],
    ["Last imported", formatTimestamp(row.importedAt)],
    ...(row.missingSince ? [["Missing since", formatTimestamp(row.missingSince)] as const] : []),
  ];
  return (
    <Dialog open onClose={close} fullWidth maxWidth="sm" aria-labelledby="network-detail-title">
      <DialogTitle id="network-detail-title">{row.block}</DialogTitle>
      <DialogContent>
        <Box component="dl" sx={{ display: "grid", gridTemplateColumns: "max-content 1fr", columnGap: 2, rowGap: 0.5, m: 0 }}>
          {lines.map(([title, value]) => (
            <Box key={title} sx={{ display: "contents" }}>
              <Typography component="dt" variant="body2" sx={{ color: m3.onSurfaceVar }}>{title}</Typography>
              <Typography component="dd" variant="body2" sx={{ m: 0, overflowWrap: "anywhere" }}>{value}</Typography>
            </Box>
          ))}
        </Box>
      </DialogContent>
      <DialogActions><Button onClick={close}>Close</Button></DialogActions>
    </Dialog>
  );
}
