/**
 * The Labels page (PO decision 2026-12-23): the unlabelled firewalls and policies first, the suggestions from stored names
 * and (on request) from the connected IPAM networks with what led to each, approve / change / reject for many at once, the IPAM networks (their own tab) and the groups and
 * labels themselves. A security_admin
 * edits (the server says so as `canManage`); everyone else reads. A label is an operator's classification, not evidence.
 */
import { useCallback, useEffect, useState, type ReactNode } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Chip from "@mui/material/Chip";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import IconButton from "@mui/material/IconButton";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import {
  createLabel, createLabelGroup, decideLabels, getLabelCatalog, getLabelTargets, renameLabelGroup, reorderLabelGroups,
  reorderLabels, restoreLabel, restoreLabelGroup, retireLabel, retireLabelGroup, suggestLabels, suggestLabelsFromNetworks,
  updateLabel, type CatalogGroup, type CatalogLabel, type LabelCatalog, type LabelDecision, type LabelTargetRow,
  type LabelTargets, type NetworkCounts, type NetworkReason, type TargetLabel,
} from "../modules/platform-shared/labelsApi";
import { describeApiError } from "../ui-kit/apiErrorText";
import { urlParam, useUrlParamSync, writeUrlParams } from "../ui-kit/locationStore";
import { M3Tabs } from "../ui-kit/M3Widgets";
import { SelectField } from "../ui-kit/SelectField";
import { relativeAge } from "../ui-kit/time";
import { m3 } from "../theme/m3Theme";
import { NetworksSection } from "./NetworksSection";

/** Rows drawn at once; the rest is named as "+N more" and reached with the search. */
export const LABEL_ROWS_SHOWN = 200;

type Section = "firewalls" | "policies" | "networks" | "groups";
const SECTIONS: readonly Section[] = ["firewalls", "policies", "networks", "groups"];
const sectionOf = (raw: string | null): Section => SECTIONS.find((s) => s === raw) ?? "firewalls";

const REASON_WORDS: Record<string, string> = {
  DEVICE_NAME: "device name",
  CLUSTER_NAME: "cluster name",
  POLICY_NAME: "policy name",
  INSTALLED_FIREWALL: "label of a firewall it is installed on",
};

const nameReason = (reason: string | null, matchedPart?: string | null): string => {
  const words = REASON_WORDS[reason ?? ""] ?? "name";
  return matchedPart ? `from ${words} “${matchedPart}”` : `from ${words}`;
};

const counted = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

function networkReason(network: NetworkReason): string {
  const values = network.values.map((v) => `${v.attribute.toLowerCase()} ${v.value}`).join(", ");
  const where = network.virtualSystems ? ` in ${counted(network.virtualSystems, "virtual system")}` : "";
  const old = network.stale ? ", older than 24 h" : "";
  return `${counted(network.interfaces, "connected interface")}${where} (${values}), inventory ${relativeAge(network.collectedAt)}${old}`;
}

/** Everything that says why: the name, the connected networks, or both. */
export function suggestionReason(label: TargetLabel): string {
  if (label.source !== "NETWORK_SUGGESTION") {
    const name = nameReason(label.reason, label.matchedPart);
    return label.network ? `${name} · also from ${networkReason(label.network)}` : name;
  }
  const network = label.network ? `from ${networkReason(label.network)}`
    : "from connected networks earlier; the latest inventory no longer shows it";
  return label.alsoFromName ? `${network} · also ${nameReason(label.alsoFromName.reason, label.alsoFromName.matchedPart)}` : network;
}

/** Why a firewall may lack a network suggestion. Nothing when its inventory is fresh. */
function inventoryNote(row: LabelTargetRow): string {
  const inventory = row.networkInventory;
  if (!inventory || inventory.state === "FRESH") return "";
  if (inventory.state === "MISSING") return "Networks: no inventory with interface addresses, so no network suggestion.";
  if (inventory.state === "STALE") {
    return `Networks: inventory ${relativeAge(inventory.collectedAt)}, older than 24 h, so no new network suggestion.`;
  }
  return "Networks: not every cluster member has inventory under 24 h old, so no network suggestion is withdrawn.";
}

function networkRunText(added: number, withdrawn: number, c: NetworkCounts): string {
  return `${added} added, ${withdrawn} withdrawn. Firewalls by inventory: ${c.devicesFresh} under 24 h, ${c.devicesStale} older, `
    + `${c.devicesMissing} without. ${c.addresses} interface addresses read from the fresh ones: `
    + `${c.suggesting} gave a label, ${c.noNetwork} matched no network, ${c.noValue} matched a network whose values give no label, `
    + `${c.linkNetwork} link-only network, ${c.management} management, ${c.sync} cluster sync, ${c.loopback} loopback, `
    + `${c.linkLocal} link-local, ${c.viewsDisagree} where network views disagree. Routes are not used.`;
}

const failureText = (err: unknown): string => {
  const message = (err as { body?: { message?: unknown } })?.body?.message;
  return typeof message === "string" ? message : describeApiError(err);
};

export function LabelsPage() {
  const [section, setSection] = useState<Section>(() => sectionOf(urlParam("section")));
  useUrlParamSync("section", useCallback((raw: string | null) => setSection(sectionOf(raw)), []));
  const [catalog, setCatalog] = useState<LabelCatalog | null>(null);
  const [targets, setTargets] = useState<LabelTargets | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const nextCatalog = await getLabelCatalog();
    const nextTargets = await getLabelTargets();
    setCatalog(nextCatalog);
    setTargets(nextTargets);
  }, []);

  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const first = await getLabelCatalog();
        if (!live) return;
        // Suggestions for firewalls and policies that appeared since the last visit are made when the page is opened by
        // someone who can approve them: no scheduler and no polling.
        if (first.canManage) {
          try { await suggestLabels(); } catch (err) { if (live) setError(`New suggestions could not be made: ${failureText(err)}`); }
        }
        await load();
      } catch (err) {
        if (live) setError(failureText(err));
      }
    })();
    return () => { live = false; };
  }, [load]);

  /** One write, then the page is read again. Resolves to false when it was refused. */
  const run = useCallback(async (work: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setError("");
    try {
      await work();
      await load();
      return true;
    } catch (err) {
      setError(failureText(err));
      return false;
    } finally {
      setBusy(false);
    }
  }, [load]);

  const choose = (next: number) => {
    const chosen = SECTIONS[next] ?? "firewalls";
    setSection(chosen);
    writeUrlParams({ section: chosen === "firewalls" ? null : chosen }, "push");
  };
  const loaded = (panel: (catalog: LabelCatalog, targets: LabelTargets) => ReactNode) =>
    catalog && targets ? panel(catalog, targets) : error ? null : <Typography role="status">Loading labels…</Typography>;

  return (
    <Box data-testid="labels-page" sx={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
        A label is an operator&apos;s classification. It is not evidence, and it does not place an address in a Zone Matrix zone.
      </Typography>
      {error && <Alert severity="error" onClose={() => setError("")}>{error}</Alert>}
      {/* The tab is part of the address (`section=`). The labels stay literal: tests/tabCoverage.test.ts reads them here. */}
      <M3Tabs ariaLabel="Labels sections" value={SECTIONS.indexOf(section)} onChange={choose} tabs={[
        { label: "Firewalls", panel: loaded((c, t) => (
          <TargetsSection kind="DEVICE" readable={t.devicesReadable} rows={t.devices ?? []} catalog={c} busy={busy} run={run} />
        )) },
        { label: "Policies", panel: loaded((c, t) => (
          <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            {t.policiesReadable && t.policiesComplete === false && (
              <Alert severity="warning">Part of the policy list could not be read. This list is partial.</Alert>
            )}
            <TargetsSection kind="POLICY" readable={t.policiesReadable} rows={t.policies ?? []} catalog={c} busy={busy} run={run} />
          </Box>
        )) },
        { label: "Networks", panel: catalog ? <NetworksSection catalog={catalog} busy={busy} run={run} />
          : error ? null : <Typography role="status">Loading labels…</Typography> },
        { label: "Groups and labels", panel: loaded((c) => <GroupsSection catalog={c} busy={busy} run={run} />) },
      ]} />
    </Box>
  );
}

type Run = (work: () => Promise<unknown>) => Promise<boolean>;
type Show = "all" | "unlabelled" | "suggested";

const approvedOf = (row: LabelTargetRow) => row.labels.filter((l) => l.state === "APPROVED");
const suggestedOf = (row: LabelTargetRow) => row.labels.filter((l) => l.state === "SUGGESTED");
const searchText = (row: LabelTargetRow) =>
  [row.name, row.cluster, row.containerName, ...(row.firewalls ?? [])].filter(Boolean).join(" ").toLowerCase();

function TargetsSection({ kind, readable, rows, catalog, busy, run }: {
  readonly kind: "DEVICE" | "POLICY";
  readonly readable: boolean;
  readonly rows: readonly LabelTargetRow[];
  readonly catalog: LabelCatalog;
  readonly busy: boolean;
  readonly run: Run;
}) {
  const [show, setShow] = useState<Show>("all");
  const [search, setSearch] = useState("");
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [chosenLabel, setChosenLabel] = useState("");
  const [networkRun, setNetworkRun] = useState("");
  const noun = kind === "DEVICE" ? "firewalls" : "policies";
  if (!readable) return <Alert severity="info">Your role cannot read {noun}, so their labels are not listed here.</Alert>;

  const names = new Map(catalog.groups.flatMap((g) => g.labels.map((l) => [l.id, { name: l.name, group: g.name }] as const)));
  const nameOf = (labelId: string) => names.get(labelId)?.name ?? "Label";
  const manage = catalog.canManage;
  const term = search.trim().toLowerCase();
  const filtered = rows.filter((row) =>
    (show === "all" || (show === "unlabelled" ? approvedOf(row).length === 0 : suggestedOf(row).length > 0))
    && (!term || searchText(row).includes(term)));
  const shown = filtered.slice(0, LABEL_ROWS_SHOWN);
  const selected = shown.filter((row) => picked.has(row.id));
  const unlabelled = rows.filter((row) => approvedOf(row).length === 0).length;
  const withSuggestions = rows.filter((row) => suggestedOf(row).length > 0).length;

  const decide = async (decisions: LabelDecision[]) => {
    if (decisions.length && await run(() => decideLabels(decisions))) setPicked(new Set());
  };
  const one = (row: LabelTargetRow, labelId: string, action: LabelDecision["action"]): LabelDecision =>
    ({ targetKind: kind, targetId: row.id, labelId, action });
  const suggestions = (action: LabelDecision["action"]) => selected.flatMap((row) => suggestedOf(row).map((l) => one(row, l.labelId, action)));
  const addable = chosenLabel
    ? selected.filter((row) => !approvedOf(row).some((l) => l.labelId === chosenLabel)).map((row) => one(row, chosenLabel, "APPROVE")) : [];
  const removable = chosenLabel
    ? selected.filter((row) => row.labels.some((l) => l.labelId === chosenLabel)).map((row) => one(row, chosenLabel, "REJECT")) : [];
  const fromNetworks = () => {
    setNetworkRun("");
    void run(async () => {
      const result = await suggestLabelsFromNetworks();
      setNetworkRun(networkRunText(result.added, result.withdrawn, result.networkEvidence));
    });
  };
  const toggle = (id: string) => setPicked((current) => {
    const next = new Set(current);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const nameText = (row: LabelTargetRow) => row.name || "Name unknown";

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      <Typography variant="body2" data-testid="label-target-counts">
        {rows.length} {noun} · {unlabelled} not labelled · {withSuggestions} with suggestions
      </Typography>
      <Box sx={{ display: "flex", gap: 0.75, flexWrap: "wrap", alignItems: "center" }}>
        {([["all", "All"], ["unlabelled", "Not labelled"], ["suggested", "With suggestions"]] as const).map(([value, label]) => (
          <Chip key={value} size="small" clickable aria-pressed={show === value} label={label} onClick={() => setShow(value)}
            sx={{ borderRadius: "8px", border: `1px solid ${show === value ? m3.primary : m3.outlineVar}`,
              bgcolor: show === value ? m3.secondaryContainer : m3.scLow }} />
        ))}
        <TextField size="small" label={`Search ${noun}`} value={search} onChange={(e) => setSearch(e.target.value)} />
      </Box>
      {manage && (
        <Box role="group" aria-label="Change selected" sx={{ display: "flex", gap: 1, flexWrap: "wrap", alignItems: "center" }}>
          <Typography variant="caption">{selected.length} selected</Typography>
          <Button size="small" variant="contained" disabled={busy || !suggestions("APPROVE").length} onClick={() => void decide(suggestions("APPROVE"))}>
            Approve suggestions · {suggestions("APPROVE").length}
          </Button>
          <Button size="small" variant="outlined" disabled={busy || !suggestions("REJECT").length} onClick={() => void decide(suggestions("REJECT"))}>
            Reject suggestions · {suggestions("REJECT").length}
          </Button>
          <SelectField label="Label" value={chosenLabel} onChange={setChosenLabel} options={[
            { value: "", label: "Choose a label" },
            ...catalog.groups.filter((g) => !g.retired).flatMap((g) => g.labels.filter((l) => !l.retired)
              .map((l) => ({ value: l.id, label: `${g.name}: ${l.name}` }))),
          ]} />
          <Button size="small" variant="outlined" disabled={busy || !addable.length} onClick={() => void decide(addable)}>Add label · {addable.length}</Button>
          <Button size="small" variant="outlined" disabled={busy || !removable.length} onClick={() => void decide(removable)}>Remove label · {removable.length}</Button>
          {kind === "DEVICE" && <Button size="small" variant="outlined" disabled={busy} onClick={fromNetworks}>Suggest from networks</Button>}
        </Box>
      )}
      {networkRun && <Typography variant="caption" role="status" data-testid="label-network-run">{networkRun}</Typography>}
      <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label={kind === "DEVICE" ? "Firewalls and their labels" : "Policies and their labels"}>
          <TableHead>
            <TableRow>
              {manage && (
                <TableCell padding="checkbox">
                  <Checkbox size="small" inputProps={{ "aria-label": `Select all ${shown.length} shown` }}
                    checked={shown.length > 0 && selected.length === shown.length}
                    indeterminate={selected.length > 0 && selected.length < shown.length}
                    onChange={() => setPicked(selected.length === shown.length ? new Set() : new Set(shown.map((r) => r.id)))} />
                </TableCell>
              )}
              <TableCell>{kind === "DEVICE" ? "Firewall" : "Policy"}</TableCell>
              <TableCell>Labels and suggestions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {shown.map((row) => (
              <TableRow key={row.id}>
                {manage && (
                  <TableCell padding="checkbox">
                    <Checkbox size="small" inputProps={{ "aria-label": `Select ${nameText(row)}` }} checked={picked.has(row.id)} onChange={() => toggle(row.id)} />
                  </TableCell>
                )}
                <TableCell sx={{ verticalAlign: "top", overflowWrap: "anywhere" }}>
                  <Typography variant="body2">{nameText(row)}</Typography>
                  <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
                    {kind === "DEVICE"
                      ? [row.vendor, row.cluster && `cluster ${row.cluster}`].filter(Boolean).join(" · ")
                      : [row.vendor, row.containerName, row.firewalls?.length
                          ? `on ${row.firewalls.slice(0, 3).join(", ")}${row.firewalls.length > 3 ? ` +${row.firewalls.length - 3} more` : ""}`
                          : "no firewall recorded"].filter(Boolean).join(" · ")}
                  </Typography>
                </TableCell>
                <TableCell sx={{ verticalAlign: "top" }}>
                  <Box sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
                    <Box sx={{ display: "flex", gap: 0.5, flexWrap: "wrap", alignItems: "center" }}>
                      {approvedOf(row).map((l) => (
                        <Chip key={l.labelId} size="small" label={nameOf(l.labelId)} title={names.get(l.labelId)?.group}
                          onDelete={manage && !busy ? () => void decide([one(row, l.labelId, "REJECT")]) : undefined} />
                      ))}
                      {approvedOf(row).length === 0 && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>not labelled</Typography>}
                    </Box>
                    {suggestedOf(row).map((l) => (
                      <Box key={l.labelId} data-testid="label-suggestion" sx={{ display: "flex", gap: 0.5, flexWrap: "wrap", alignItems: "center" }}>
                        <Chip size="small" variant="outlined" label={`${nameOf(l.labelId)} suggested`} sx={{ borderStyle: "dashed" }} />
                        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{suggestionReason(l)}</Typography>
                        {l.conflict && <Chip size="small" color="warning" variant="outlined" label="Conflict" />}
                        {manage && (
                          <>
                            <IconButton size="small" disabled={busy} aria-label={`Approve ${nameOf(l.labelId)} for ${nameText(row)}`}
                              onClick={() => void decide([one(row, l.labelId, "APPROVE")])}>✓</IconButton>
                            <IconButton size="small" disabled={busy} aria-label={`Reject ${nameOf(l.labelId)} for ${nameText(row)}`}
                              onClick={() => void decide([one(row, l.labelId, "REJECT")])}>✕</IconButton>
                          </>
                        )}
                      </Box>
                    ))}
                    {!!row.conflicts?.length && (
                      <Typography variant="caption" sx={{ color: m3.warningInk }}>
                        Name and network suggestions disagree in {row.conflicts.join(", ")}. Both are shown; neither is chosen.
                      </Typography>
                    )}
                    {inventoryNote(row) && (
                      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{inventoryNote(row)}</Typography>
                    )}
                    {row.ambiguous && (
                      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                        Ambiguous name{row.ambiguousParts?.length ? ` (“${row.ambiguousParts.join("”, “")}”)` : ""}: no suggestion from it.
                      </Typography>
                    )}
                  </Box>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      {filtered.length === 0 && <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No {noun} to show.</Typography>}
      {filtered.length > shown.length && (
        <Typography variant="caption">+{filtered.length - shown.length} more {noun}. Narrow the list with the search.</Typography>
      )}
    </Box>
  );
}

interface NameEdit {
  readonly title: string;
  readonly name: string;
  /** Present for a label: its name parts. */
  readonly parts?: string;
  readonly save: (name: string, parts: string) => Promise<unknown>;
}

interface InUse {
  readonly name: string;
  readonly devices: number;
  readonly policies: number;
  readonly networks: number;
  readonly confirm: () => Promise<unknown>;
}

const moved = (ids: readonly string[], index: number, by: -1 | 1): string[] => {
  const next = [...ids];
  [next[index], next[index + by]] = [next[index + by], next[index]];
  return next;
};

function GroupsSection({ catalog, busy, run }: { readonly catalog: LabelCatalog; readonly busy: boolean; readonly run: Run }) {
  const [edit, setEdit] = useState<NameEdit | null>(null);
  const [inUse, setInUse] = useState<InUse | null>(null);
  const manage = catalog.canManage;
  const groups = catalog.groups.filter((g) => !g.retired);
  const retiredGroups = catalog.groups.filter((g) => g.retired);
  const retiredLabels = groups.flatMap((g) => g.labels.filter((l) => l.retired).map((l) => ({ group: g, label: l })));

  // The first call never confirms: something in use answers how many carry it, and the dialog asks.
  const remove = (name: string, retire: (confirm: boolean) => Promise<unknown>) => run(async () => {
    try {
      await retire(false);
    } catch (err) {
      const body = (err as { body?: { error?: unknown; devices?: unknown; policies?: unknown; networks?: unknown } })?.body;
      if (body?.error !== "IN_USE") throw err;
      setInUse({ name, devices: Number(body.devices), policies: Number(body.policies), networks: Number(body.networks ?? 0),
        confirm: () => retire(true) });
    }
  });

  const editLabel = (label: CatalogLabel) => setEdit({
    title: `Edit label ${label.name}`, name: label.name, parts: (label.nameParts ?? []).join(", "),
    save: (name, parts) => updateLabel(label.id, name, parts),
  });
  const addLabel = (group: CatalogGroup) => setEdit({
    title: `Add a label to ${group.name}`, name: "", parts: "", save: (name, parts) => createLabel(group.id, name, parts),
  });

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 0 }}>
      {groups.map((group, groupIndex) => {
        const labels = group.labels.filter((l) => !l.retired);
        const labelIds = labels.map((l) => l.id);
        return (
          <Box key={group.id} component="section" aria-label={`Label group ${group.name}`}>
            <Box sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
              <Typography variant="subtitle1" component="h3">{group.name}</Typography>
              {manage && (
                <>
                  <Button size="small" disabled={busy} onClick={() => addLabel(group)}>Add label</Button>
                  <Button size="small" disabled={busy}
                    onClick={() => setEdit({ title: `Rename group ${group.name}`, name: group.name, save: (name) => renameLabelGroup(group.id, name) })}>Rename group</Button>
                  <Button size="small" disabled={busy || groupIndex === 0} aria-label={`Move group ${group.name} up`}
                    onClick={() => void run(() => reorderLabelGroups(moved(groups.map((g) => g.id), groupIndex, -1)))}>↑</Button>
                  <Button size="small" disabled={busy || groupIndex === groups.length - 1} aria-label={`Move group ${group.name} down`}
                    onClick={() => void run(() => reorderLabelGroups(moved(groups.map((g) => g.id), groupIndex, 1)))}>↓</Button>
                  <Button size="small" color="error" disabled={busy}
                    onClick={() => void remove(group.name, (confirm) => retireLabelGroup(group.id, confirm))}>Remove group</Button>
                </>
              )}
            </Box>
            <Box sx={{ overflowX: "auto" }}>
              <Table size="small" aria-label={`Labels of ${group.name}`}>
                <TableHead>
                  <TableRow>
                    <TableCell>Label</TableCell>
                    <TableCell>Name parts used for suggestions</TableCell>
                    <TableCell>Carried by (approved)</TableCell>
                    {manage && <TableCell>Change</TableCell>}
                  </TableRow>
                </TableHead>
                <TableBody>
                  {labels.map((label, index) => (
                    <TableRow key={label.id}>
                      <TableCell>{label.name}</TableCell>
                      <TableCell>{label.nameParts ? (label.nameParts.join(", ") || "none: no suggestions") : "not shown in AIView"}</TableCell>
                      <TableCell>
                        {label.deviceCount} firewalls or devices · {label.policyCount} policies
                        {label.networkCount ? ` · ${label.networkCount} networks` : ""}
                      </TableCell>
                      {manage && (
                        <TableCell sx={{ whiteSpace: "nowrap" }}>
                          <Button size="small" disabled={busy} aria-label={`Edit ${label.name}`} onClick={() => editLabel(label)}>Edit</Button>
                          <Button size="small" disabled={busy || index === 0} aria-label={`Move ${label.name} up`}
                            onClick={() => void run(() => reorderLabels(group.id, moved(labelIds, index, -1)))}>↑</Button>
                          <Button size="small" disabled={busy || index === labels.length - 1} aria-label={`Move ${label.name} down`}
                            onClick={() => void run(() => reorderLabels(group.id, moved(labelIds, index, 1)))}>↓</Button>
                          <Button size="small" color="error" disabled={busy} aria-label={`Remove ${label.name}`}
                            onClick={() => void remove(label.name, (confirm) => retireLabel(label.id, confirm))}>Remove</Button>
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          </Box>
        );
      })}
      {manage && (
        <Box>
          <Button size="small" variant="outlined" disabled={busy}
            onClick={() => setEdit({ title: "Add a group", name: "", save: (name) => createLabelGroup(name) })}>Add group</Button>
        </Box>
      )}
      {manage && (retiredGroups.length > 0 || retiredLabels.length > 0) && (
        <Box component="section" aria-label="Removed groups and labels">
          <Typography variant="subtitle1" component="h3">Removed</Typography>
          {retiredGroups.map((group) => (
            <Box key={group.id} sx={{ display: "flex", gap: 1, alignItems: "center" }}>
              <Typography variant="body2">Group {group.name}</Typography>
              <Button size="small" disabled={busy} aria-label={`Bring back group ${group.name}`}
                onClick={() => void run(() => restoreLabelGroup(group.id))}>Bring back</Button>
            </Box>
          ))}
          {retiredLabels.map(({ group, label }) => (
            <Box key={label.id} sx={{ display: "flex", gap: 1, alignItems: "center" }}>
              <Typography variant="body2">{group.name}: {label.name}</Typography>
              <Button size="small" disabled={busy} aria-label={`Bring back ${label.name}`}
                onClick={() => void run(() => restoreLabel(label.id))}>Bring back</Button>
            </Box>
          ))}
        </Box>
      )}
      {edit && <NameDialog edit={edit} busy={busy} close={() => setEdit(null)} run={run} />}
      <Dialog open={inUse !== null} onClose={() => setInUse(null)} aria-labelledby="label-in-use-title">
        <DialogTitle id="label-in-use-title">Remove {inUse?.name}?</DialogTitle>
        <DialogContent>
          <Typography variant="body2">
            {inUse?.devices} firewalls or devices and {inUse?.policies} policies carry it. Removing it ends those assignments. The
            history is kept and it can be brought back.
            {inUse?.networks ? ` Networks carrying it: ${inUse.networks}.` : ""}
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setInUse(null)}>Keep it</Button>
          <Button color="error" disabled={busy}
            onClick={() => { const confirm = inUse?.confirm; setInUse(null); if (confirm) void run(confirm); }}>Remove</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}

function NameDialog({ edit, busy, close, run }: { readonly edit: NameEdit; readonly busy: boolean; readonly close: () => void; readonly run: Run }) {
  const [name, setName] = useState(edit.name);
  const [parts, setParts] = useState(edit.parts ?? "");
  const [failed, setFailed] = useState("");
  const save = async () => {
    setFailed("");
    const saved = await run(async () => {
      try {
        await edit.save(name, parts);
      } catch (err) {
        setFailed(failureText(err));
        throw err;
      }
    });
    if (saved) close();
  };
  return (
    <Dialog open onClose={close} fullWidth maxWidth="xs" aria-labelledby="label-name-title">
      <DialogTitle id="label-name-title">{edit.title}</DialogTitle>
      <DialogContent sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
        <TextField autoFocus margin="dense" size="small" label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        {edit.parts !== undefined && (
          <TextField size="small" label="Name parts" value={parts} onChange={(e) => setParts(e.target.value)}
            helperText="Letters only, separated by commas. A firewall or policy name containing one as its own part is suggested this label." />
        )}
        {failed && <Alert severity="error">{failed}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button onClick={close}>Cancel</Button>
        <Button variant="contained" disabled={busy || !name.trim()} onClick={() => void save()}>Save</Button>
      </DialogActions>
    </Dialog>
  );
}
