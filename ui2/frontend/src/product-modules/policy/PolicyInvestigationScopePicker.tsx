import { useMemo, useState } from "react";
import { Box, Checkbox, Chip, FormControlLabel, MenuItem, Stack, TextField, Typography } from "@mui/material";
import type { PolicyMetadata, PolicyTarget } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import {
  CANDIDATE_CAP, NO_SCOPE_FILTER, POLICY_BUDGET, containerOptions, deviceOptions, filterCandidates, sourceOptions, type ScopeFilter,
} from "./policyChangeInvestigationModel";

/**
 * The scope picker of the investigation (contract section 3.2): policies are chosen by identity, never by label. A management
 * source narrows to its containers (domain or device group) and then to its policies; a target device narrows to the policies that
 * list it; the text narrows the candidate list by label only. Every candidate shows its source and container beside its label, and
 * two candidates with the same label stay two candidates. A target that is not an enrolled device is labelled "not enrolled".
 * Choosing more than 20 policies is warned about here; the server refuses the run (PO 2026-11-18: warn, do not refuse, on policy grounds).
 */
export function PolicyInvestigationScopePicker({ policies, devices, selected, onChange }: {
  policies: readonly PolicyMetadata[]; devices: readonly PolicyTarget[]; selected: readonly string[]; onChange: (policyIds: string[]) => void;
}) {
  const [filter, setFilter] = useState<ScopeFilter>(NO_SCOPE_FILTER);
  const sources = useMemo(() => sourceOptions(policies), [policies]);
  const containers = useMemo(() => containerOptions(policies, filter.sourceId), [policies, filter.sourceId]);
  const targets = useMemo(() => deviceOptions(policies, devices), [policies, devices]);
  const enrolledOf = useMemo(() => new Map(targets.map(t => [t.id, t.enrolled] as const)), [targets]);
  const matching = useMemo(() => filterCandidates(policies, filter), [policies, filter]);
  const byId = useMemo(() => new Map(policies.map(p => [p.id, p] as const)), [policies]);
  const set = (patch: Partial<ScopeFilter>) => setFilter(previous => ({ ...previous, ...patch }));
  const toggle = (id: string) => onChange(selected.includes(id) ? selected.filter(x => x !== id) : [...selected, id]);
  const targetWords = (policy: PolicyMetadata) => (policy.targets ?? []).slice(0, 3).map(t => {
    const enrolled = enrolledOf.get(t.deviceId);
    return `${t.name || t.deviceId}${enrolled === false ? " (not enrolled)" : enrolled === null ? " (enrollment UNKNOWN)" : ""}`;
  }).join(", ") + ((policy.targets ?? []).length > 3 ? ` +${(policy.targets ?? []).length - 3} more` : "");
  return <Box component="fieldset" aria-label="Policy scope" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, p: 1.5, m: 0, minWidth: 0 }}>
    <Typography component="legend" variant="subtitle2">Policies in scope (1 to {POLICY_BUDGET})</Typography>
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mb: 1 }}>
      <TextField select size="small" label="Management source" value={filter.sourceId} sx={{ minWidth: 190 }}
        onChange={e => set({ sourceId: e.target.value, containerId: "" })}>
        <MenuItem value="">All sources</MenuItem>{sources.map(o => <MenuItem key={o.id} value={o.id}>{o.label}</MenuItem>)}
      </TextField>
      <TextField select size="small" label="Container" value={filter.containerId} sx={{ minWidth: 190 }} onChange={e => set({ containerId: e.target.value })}>
        <MenuItem value="">All containers</MenuItem>{containers.map(o => <MenuItem key={o.id} value={o.id}>{o.label}</MenuItem>)}
      </TextField>
      <TextField select size="small" label="Target device" value={filter.deviceId} sx={{ minWidth: 190 }} onChange={e => set({ deviceId: e.target.value })}>
        <MenuItem value="">All targets</MenuItem>
        {targets.map(o => <MenuItem key={o.id} value={o.id}>{o.label}{o.enrolled === false ? " (not enrolled)" : o.enrolled === null ? " (enrollment UNKNOWN)" : ""}</MenuItem>)}
      </TextField>
      <TextField size="small" label="Search policies" value={filter.query} inputProps={{ maxLength: 256 }} onChange={e => set({ query: e.target.value })} />
    </Stack>
    {selected.length > 0 && <Stack direction="row" gap={0.5} flexWrap="wrap" aria-label="Chosen policies" sx={{ mb: 1 }}>
      {selected.map(id => {
        const policy = byId.get(id);
        return <Chip key={id} size="small" label={policy ? `${policy.name} · ${policy.sourceName} · ${policy.containerName}` : `Policy ${id}`} onDelete={() => toggle(id)}
          deleteIcon={<span aria-label={`Remove ${policy?.name ?? id}`} role="button">×</span>} />;
      })}
    </Stack>}
    {selected.length === 0 && <Typography variant="caption" display="block" role="note">Choose at least one policy: a run reads only the policies named here.</Typography>}
    {selected.length > POLICY_BUDGET && <Typography variant="caption" display="block" role="note" sx={{ color: m3.warningInk, fontWeight: 500 }}>
      {selected.length} policies are chosen; one run accepts at most {POLICY_BUDGET}, so the server will refuse this run until some are removed.</Typography>}
    {policies.length === 0 && <Typography variant="body2" role="status">No stored policy is available to choose from.</Typography>}
    <Box component="ul" aria-label="Candidate policies" sx={{ listStyle: "none", m: 0, p: 0, maxHeight: 260, overflowY: "auto" }}>
      {matching.slice(0, CANDIDATE_CAP).map(policy => <li key={policy.id}>
        <FormControlLabel sx={{ alignItems: "flex-start", m: 0 }}
          control={<Checkbox size="small" checked={selected.includes(policy.id)} onChange={() => toggle(policy.id)}
            inputProps={{ "aria-label": `${policy.name} — ${policy.sourceName} / ${policy.containerName}` }} />}
          label={<Box>
            <Typography variant="body2" component="span">{policy.name}</Typography>
            <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
              Source {policy.sourceName || "UNKNOWN"} · container {policy.containerName || "UNKNOWN"} · {policy.vendor || "UNKNOWN vendor"}
              {(policy.targets ?? []).length > 0 ? ` · targets ${targetWords(policy)}` : " · no target recorded"}</Typography>
          </Box>} />
      </li>)}
    </Box>
    {matching.length > CANDIDATE_CAP && <Typography variant="caption" display="block">+{matching.length - CANDIDATE_CAP} more candidates; narrow the filters to see them.</Typography>}
    {policies.length > 0 && matching.length === 0 && <Typography variant="caption" display="block" role="status">No stored policy matches these filters.</Typography>}
  </Box>;
}
