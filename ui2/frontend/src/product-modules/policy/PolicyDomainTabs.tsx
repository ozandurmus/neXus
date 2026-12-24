import { inventoryDeviceHref } from "../../contracts/links";
import { useCallback, useEffect, useState } from "react";
import { Box, Button, Chip, Drawer, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography } from "@mui/material";
import { downloadPolicyObjects, getPolicyObjects, getPolicyUsage, getPolicyInstallations, type PolicyInventoryObject, type PolicyMetadata, type PolicyObjectPage, type PolicyInstallationPage, type PolicyUsage } from "../../auth/adminApi";
import { scheduleLabel, reportPolicyLoadError, policyFailureText } from "./PolicyRuleViewer";
import { statusWord } from "../../ui-kit/presenters";
import { PolicyDuplicateSetButton, ObjectEvidenceAge, PanScopeInventoryNote } from "./PolicyDuplicateSets";
import { SortHeaderCell, useServerTableSort } from "../../ui-kit/tableSort";
import { ScheduleStateLine } from "./ScheduleStateLine";
import { scheduleStateFilters, scheduleStateCountSentence } from "./scheduleStateWords";
import { DEFAULT_EXPIRING_HORIZON_DAYS, expiringHorizonDays } from "../../auth/policyScheduleSettingsApi";

/**
 * The Object type words the server accepts (PolicyQueryService.OBJECT_TYPE_WORDS): the one list the dropdown is built from.
 * A type the server reports that is not in it is not offered, since choosing it would be refused with 400.
 */
export const objectTypes = ["host", "network", "range", "group", "service", "service-group", "time", "access-role", "dynamic", "dns-domain", "zone",
  "address", "schedule", "address-group", "address-range", "any", "unresolved", "sdwan-zone", "asa-interfaces", "fgt-interfaces"];
/** The container label by vendor: Check Point and Palo Alto keep "Domain"; an ASA names its context and a FortiGate its VDOM. */
export function containerCaption(vendor: string | null | undefined) {
  return vendor === "ASA" ? "Context" : vendor === "FGT" ? "VDOM" : "Domain";
}
/** Local ASA and FortiGate policies come from the gateway's own stored configuration: no management package, no Check Point layer. */
export function usageColumns(vendor: string | null | undefined) {
  return vendor === "ASA" ? [["Policy", "policy"], ["Access-group", "layer"], ["Rule number", "number"]] as const
    : vendor === "FGT" ? [["Policy", "policy"], ["Section", "layer"], ["Rule number", "number"]] as const
    : [["Package", "policy"], ["Layer", "layer"], ["Rule number", "number"]] as const;
}
const hygieneFilters = { "": "All objects", unused: "Unused", duplicates: "Duplicates", empty: "Empty groups", single: "Single-member groups" };
/** A stored ASA or FortiGate configuration has no management unused-object report, so "unused" is never evaluated for it. */
export const isGatewayVendor = (vendor: string | null | undefined) => vendor === "ASA" || vendor === "FGT";
const gatewayUsageNote = "Counted from the stored access lists and policies only; not proof of non-use.";
const gatewayObjectsCaption = "A stored gateway configuration has no unused-object report, so unused objects are not evaluated here. Where used counts references in the stored access lists and policies only; it is never proof that an object is unused.";
const truth = (value: boolean | null) => value == null ? "UNKNOWN" : value ? "Yes" : "No";
/** Why a reported-installed cell is UNKNOWN: Check Point makes no installation claim the product can prove; elsewhere the server reported none. */
export function installedUnknownReason(vendor: string | null | undefined) {
  return vendor === "CP" ? "Installation state not reported by Check Point; this is not a fault of the target. Targets are package intent."
    : "The management server did not report whether this package is installed on the target.";
}
type UsageEvidence = Pick<PolicyInventoryObject, "ruleCount" | "groupCount" | "usageComplete" | "usageReasons"> & { managementInUse?: boolean };
/** A count is only exact when the server proved it; a missing flag fails closed to UNKNOWN / lower bound. */
export function whereUsedLabel(usage: UsageEvidence) {
  const counts = `${usage.ruleCount} rules · ${usage.groupCount} groups`;
  if (usage.usageComplete === true) return counts;
  if (usage.ruleCount + usage.groupCount > 0) return `at least ${counts}`;
  // No collected rule or group shows it, but the management's own report lists it as in use (another package, NAT, VPN, threat prevention).
  // None found in what was collected; other uses (other rulebases, device groups, templates) are not checked, so never "unused".
  return usage.managementInUse === true ? "In use elsewhere" : "Not in collected rules";
}
const reasonText = (reasons: string[] | undefined, fallback: string) => reasons?.length ? reasons.join(" ") : fallback;

function Paging({ page, total, size = 200, change }: { page: number; total: number; size?: number; change: (page: number) => void }) {
  return <Stack direction="row" alignItems="center" gap={1} sx={{ mt: 1 }}>
    <Button disabled={page === 0} onClick={() => change(page - 1)}>Previous</Button>
    <Typography variant="caption">Page {page + 1} of {Math.max(1, Math.ceil(total / size))} · {total} items</Typography>
    <Button disabled={(page + 1) * size >= total} onClick={() => change(page + 1)}>Next</Button>
  </Stack>;
}
export function PolicyDomainTab({ tab, metadata, policies }: { tab: "Objects" | "Installation"; metadata: PolicyMetadata; policies: PolicyMetadata[] }) {
  const [page, setPage] = useState(0), [search, setSearch] = useState(""), [query, setQuery] = useState("");
  const [type, setType] = useState(""), [hygieneState, setHygiene] = useState(""), [policy, setPolicy] = useState(""), [scheduleState, setScheduleState] = useState("");
  const gateway = isGatewayVendor(metadata.vendor);
  // A gateway container never offers "Unused"; a stale value falls back to no filter.
  const hygiene = gateway && hygieneState === "unused" ? "" : hygieneState;
  const visibleHygieneFilters = gateway ? Object.fromEntries(Object.entries(hygieneFilters).filter(([value]) => value !== "unused")) : hygieneFilters;
  const [data, setData] = useState<PolicyObjectPage | PolicyInstallationPage | null>(null);
  // The horizon the server answered with; kept while the next page loads so the filter menu does not flicker back to 14.
  const [horizonDays, setHorizonDays] = useState(DEFAULT_EXPIRING_HORIZON_DAYS);
  const [error, setError] = useState(""), [retry, setRetry] = useState(0);
  const [uid, setUid] = useState(""), [usagePage, setUsagePage] = useState(0), [usage, setUsage] = useState<PolicyUsage | null>(null), [usageError, setUsageError] = useState("");
  const [objectExport, setObjectExport] = useState<{ busy: boolean; note: string }>({ busy: false, note: "" });
  const resetPage = useCallback(() => setPage(0), []);
  const resetUsagePage = useCallback(() => setUsagePage(0), []);
  const sort = useServerTableSort({ onChange: resetPage });
  const usageSort = useServerTableSort({ onChange: resetUsagePage });
  const sortKey = sort.sort?.key ?? "";
  const sortOrder = sort.sort?.direction ?? "";
  const usageSortKey = usageSort.sort?.key ?? "";
  const usageSortOrder = usageSort.sort?.direction ?? "";
  useEffect(() => {
    const timer = window.setTimeout(() => { setQuery(search); setPage(0); }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);
  useEffect(() => {
    let active = true; setData(null); setError("");
    const request = tab === "Objects"
      ? (sortKey || scheduleState
          ? getPolicyObjects(metadata.sourceId, metadata.containerId, page, query, type, hygiene, sortKey, sortOrder, scheduleState)
          : getPolicyObjects(metadata.sourceId, metadata.containerId, page, query, type, hygiene))
      : (sortKey
          ? getPolicyInstallations(metadata.sourceId, metadata.containerId, page, query, policy, sortKey, sortOrder)
          : getPolicyInstallations(metadata.sourceId, metadata.containerId, page, query, policy));
    request.then(result => {
      if (!result || !("objects" in result ? Array.isArray(result.objects) : Array.isArray(result.installations)) || !Array.isArray(result.types)) throw new Error("Invalid object response");
      if (active) setData(result);
    }).catch(failure => { if (active) { reportPolicyLoadError("inventory", failure); setError(policyFailureText(failure, `${tab} could not be loaded.`)); } });
    return () => { active = false; };
  }, [tab, metadata.sourceId, metadata.containerId, page, query, type, hygiene, policy, scheduleState, retry, sortKey, sortOrder]);
  useEffect(() => { setObjectExport({ busy: false, note: "" }); }, [tab, metadata.sourceId, metadata.containerId, query, type, hygiene, scheduleState, sortKey, sortOrder]);
  /** The list the filters now applied show, as the server's CSV file (every page, at most 20000 objects). */
  const exportObjects = async () => {
    if (objectExport.busy) return;
    setObjectExport({ busy: true, note: "" });
    try {
      const { blob, capped } = await downloadPolicyObjects(metadata.sourceId, metadata.containerId, query, type, hygiene, sortKey, sortOrder, scheduleState);
      const url = URL.createObjectURL(blob), anchor = document.createElement("a");
      anchor.href = url; anchor.download = "policy-objects.csv"; anchor.click(); URL.revokeObjectURL(url);
      setObjectExport({ busy: false, note: capped ? "The file holds the first 20 000 objects: capped at 20 000, narrow the filters." : "" });
    } catch (failure) { setObjectExport({ busy: false, note: policyFailureText(failure, "Objects CSV could not be exported.") }); }
  };
  useEffect(() => {
    if (!uid) return;
    let active = true; setUsage(null); setUsageError("");
    const request = usageSortKey
      ? getPolicyUsage(metadata.sourceId, metadata.containerId, uid, usagePage, usageSortKey, usageSortOrder)
      : getPolicyUsage(metadata.sourceId, metadata.containerId, uid, usagePage);
    request.then(result => {
      if (!Array.isArray(result.rules) || !Array.isArray(result.groups)) throw new Error("Invalid object response");
      if (active) setUsage(result);
    }).catch(failure => { if (active) { reportPolicyLoadError("usage", failure); setUsageError(policyFailureText(failure, "Object usage could not be loaded.")); } });
    return () => { active = false; };
  }, [metadata.sourceId, metadata.containerId, uid, usagePage, usageSortKey, usageSortOrder]);
  useEffect(() => {
    if (!data || !("objects" in data)) return;
    setHorizonDays(expiringHorizonDays(data));
  }, [data]);
  // Only words the server accepts are offered; a type it reports outside the list is omitted rather than sent and refused.
  const typeOptions = objectTypes;
  // Objects is the panel of its own Policy tab; Installation is a section inside the Rules panel, so it is no second panel.
  return <Box {...(tab === "Objects" ? { role: "tabpanel", "aria-label": tab } : {})} sx={{ minWidth: 0 }}>
    <Typography variant="subtitle2">{containerCaption(metadata.vendor)}: {metadata.containerName}</Typography>
    <Stack direction="row" flexWrap="wrap" gap={1} sx={{ my: 2 }}>
      <TextField size="small" label={`Search ${tab.toLowerCase()}`} value={search} inputProps={{ maxLength: 1000 }} onChange={e => setSearch(e.target.value)} />
      {tab === "Objects" ? <>
        <TextField select size="small" label="Object type" value={type} sx={{ minWidth: 160 }} onChange={e => { setType(e.target.value); setPage(0); }}>
          <MenuItem value="">All types</MenuItem>{typeOptions.map(t => <MenuItem key={t} value={t}>{t}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Hygiene" value={hygiene} sx={{ minWidth: 180 }} onChange={e => { setHygiene(e.target.value); setPage(0); }}>
          {Object.entries(visibleHygieneFilters).map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Schedule state" value={scheduleState} sx={{ minWidth: 200 }} onChange={e => { setScheduleState(e.target.value); setPage(0); }}>
          {Object.entries(scheduleStateFilters(horizonDays)).map(([value, label]) => <MenuItem key={value} value={value}>{label}</MenuItem>)}
        </TextField>
        <Button size="small" disabled={!data || !("objects" in data) || data.total <= 0 || objectExport.busy} onClick={() => void exportObjects()}
          title="Downloads every object that matches the current search and filters (at most 20 000) as a CSV file, with each object's usage and each time object's evaluated schedule state; read from the stored inventory">
          Export CSV{data && "objects" in data ? ` (${data.total} objects)` : ""}</Button>
        {objectExport.note && <Typography role="status" variant="caption" aria-label="Objects export note">{objectExport.note}</Typography>}
      </> : <TextField select size="small" label="Package" value={policy} sx={{ minWidth: 180 }} onChange={e => { setPolicy(e.target.value); setPage(0); }}>
        <MenuItem value="">All packages</MenuItem>{policies.filter(p => p.sourceId === metadata.sourceId && p.containerId === metadata.containerId)
          .map(p => <MenuItem key={p.id} value={p.id}>{p.name}</MenuItem>)}
      </TextField>}
    </Stack>
    {error ? <Typography role="alert">{error} <Button onClick={() => setRetry(r => r + 1)}>Retry</Button></Typography>
      : !data ? <Typography role="status">Loading {tab.toLowerCase()}…</Typography> : <>
        {!data.types.length && <Typography role="status">Object inventory not collected for this domain. Objects are listed from the stored policy.</Typography>}
        <ObjectEvidenceAge types={data.types} />
        {"objects" in data && data.inventory && <PanScopeInventoryNote inventory={data.inventory} />}
        {data.types.filter(t => t.status !== "RESOLVED").map(t => <Chip key={t.type} size="small" color="warning" label={`${t.type}: ${statusWord(t.status)}`} sx={{ mr: 1, mb: 1 }} />)}
        {tab === "Objects" && <Typography variant="caption" display="block">{gateway ? gatewayObjectsCaption
          : "Unused comes only from the management unused-object report. Where used counts references in collected rules and groups; when that evidence is incomplete it shows UNKNOWN or a lower bound (hover for reasons)."}</Typography>}
        {tab === "Objects" && scheduleState && <Typography role="status" aria-label="Schedule state count" variant="body2" sx={{ fontWeight: 600 }}>{scheduleStateCountSentence(scheduleState, data.total, horizonDays)}</Typography>}
        {"objects" in data && !!data.usageGaps?.length && <Box role="note" aria-label="Where-used evidence gaps" sx={{ mt: 1 }}>
          <Typography variant="caption" display="block">Where-used evidence is incomplete for this domain:</Typography>
          {data.usageGaps.map(gap => <Typography key={gap} variant="caption" display="block">• {gap}</Typography>)}
        </Box>}
        {tab === "Installation" && <Typography variant="caption" display="block">Targets are package intent; reported installation is management-plane evidence, not direct runtime enforcement.</Typography>}
        <Box sx={{ overflowX: "auto", mt: 1 }}><Table size="small" aria-label={`Policy ${tab.toLowerCase()}`}>
          <TableHead><TableRow>{(tab === "Objects"
            ? [["Name", "name"], ["Type", "type"], ["Value / schedule", "value"], ["Members", "members"], ["Hygiene", "hygiene"], ["Where used", "where_used"]] as const
            : [["Package", "policy"], ["Gateway / cluster", "name"], ["Installation target", "targeted"], ["Reported installed", "installed"]] as const
          ).map(([label, key]) => <SortHeaderCell key={label} label={label} state={sort.header(key)} />)}</TableRow></TableHead>
          <TableBody>{"objects" in data ? data.objects.map(object => <TableRow key={object.id}>
            <TableCell>{object.name}</TableCell><TableCell>{object.type}</TableCell>
            <TableCell sx={{ overflowWrap: "anywhere", maxWidth: 320 }}>{object.schedule ? scheduleLabel(object.schedule) : object.values?.join("; ") || "—"}<ScheduleStateLine object={object} /></TableCell>
            <TableCell>{object.members?.length ?? 0}</TableCell><TableCell>
              {object.unused == null ? <Tooltip describeChild title={reasonText(object.unusedReasons, "Unused evidence is not available.")}>
                <Chip size="small" label="Unused: not proven" /></Tooltip> : object.unused && <Chip size="small" label="Unused" />}
              {object.emptyGroup && <Chip size="small" label="Empty group" />}{object.singleMember && <Chip size="small" label="Single member" />}
              {object.duplicateId && <PolicyDuplicateSetButton source={metadata.sourceId} domain={metadata.containerId} duplicateId={object.duplicateId} objectName={object.name} />}
            </TableCell><TableCell><Tooltip describeChild title={gateway ? gatewayUsageNote : object.usageComplete === true ? "Proven by the management unused-object report."
              : reasonText(object.usageReasons, "Where-used evidence is incomplete.")}>
              <Button size="small" aria-label={`Where used: ${object.name}`} onClick={() => { setUid(object.uid); setUsagePage(0); }}>
              {whereUsedLabel(object)}</Button></Tooltip></TableCell>
          </TableRow>) : data.installations.map(row => <TableRow key={`${row.policyId}:${row.id}`}>
            <TableCell>{row.policyName}</TableCell><TableCell>{row.deviceId ? <Button size="small" href={inventoryDeviceHref(row.deviceId, { rootRelative: true })}>{row.name}</Button>
              : row.allTargets && !row.name ? "ALL" : row.name || "No observed target"}</TableCell>
            <TableCell>{row.allTargets ? "ALL" : truth(row.targeted)}</TableCell>
            {/* A bare UNKNOWN reads as a fault; the hover says whose silence it is, as the header's sync dot does. */}
            <TableCell>{row.installed == null ? <Tooltip describeChild title={installedUnknownReason(metadata.vendor)}><span>UNKNOWN</span></Tooltip> : truth(row.installed)}</TableCell>
          </TableRow>)}</TableBody>
        </Table></Box>
        {data.total === 0 && <Typography role="status" sx={{ py: 2 }}>No matching {tab.toLowerCase()}.</Typography>}
        <Paging page={page} total={data.total} size={data.pageSize} change={setPage} />
      </>}
    <Drawer anchor="right" open={!!uid} onClose={() => setUid("")}>
      <Box role="dialog" aria-label="Object usage" sx={{ width: { xs: "90vw", sm: 640 }, p: 3 }}>
        <Button onClick={() => setUid("")}>Close</Button>
        {usageError ? <Typography role="alert">{usageError}</Typography> : !usage ? <Typography role="status">Loading usage…</Typography> : <>
          <Typography variant="h6">{usage.object.name}</Typography>
          <ScheduleStateLine object={usage.object} />
          <Typography variant="caption">Includes rule references through groups. Group references are direct memberships.</Typography>
          <Typography role="status" sx={{ mt: 1 }}>Where used: {whereUsedLabel(usage)}</Typography>
          {usage.usageComplete !== true && <Box aria-label="Usage evidence gaps">
            {(usage.usageReasons?.length ? usage.usageReasons : ["Where-used evidence is incomplete."]).map(r => <Typography key={r} variant="caption" display="block">• {r}</Typography>)}
          </Box>}
          <Table size="small" aria-label="Rules using object"><TableHead><TableRow>{usageColumns(metadata.vendor).map(([label, key]) => <SortHeaderCell key={label} label={label} state={usageSort.header(key)} />)}</TableRow></TableHead>
            <TableBody>{usage.rules.map(r => <TableRow key={`${r.policyId}:${r.layerRef}:${r.ruleId}`}><TableCell>{r.policyName}</TableCell><TableCell>{r.layerName}</TableCell><TableCell>{r.number}</TableCell></TableRow>)}</TableBody></Table>
          <Typography variant="subtitle2" sx={{ mt: 2 }}>Groups referencing object</Typography>
          {usage.groups.map(g => <Typography key={g.id}>{g.name}</Typography>)}
          {!usage.ruleCount && !usage.groupCount && <Typography>{gateway ? `No references. ${gatewayUsageNote}` : usage.usageComplete === true ? "No references; confirmed by the management unused-object report."
            : "No references in collected rules and groups; other uses are not checked."}</Typography>}
          <Paging page={usagePage} total={Math.max(usage.ruleCount, usage.groupCount)} size={usage.pageSize} change={setUsagePage} />
        </>}
      </Box>
    </Drawer>
  </Box>;
}
