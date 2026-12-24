import { useEffect, useState } from "react";
import { Autocomplete, Stack, TextField, Typography } from "@mui/material";

import { getRuleQueryRun, startRuleQuery, type RuleQueryDevice, type RuleQueryRun } from "../../../modules/reporting/ruleQueryApi";
import { listDevices, type DeviceSummary } from "../../../modules/devices/api";
import { LabelFilter, useApprovedLabels } from "../../../shared-domain/LabelFilter";
import { matchesLabelFilter } from "../../../shared-domain/labelModel";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { formatStamp } from "../../../ui-kit/time";
import { NEW_FORM, entries, queryError, requestOf } from "./ruleQueryModel";

/**
 * The firewalls of a query: names typed or pasted, chosen from the device list Tufin last gave, or added by device label
 * from the Overwatch inventory.
 */
export function FirewallPicker({ value, onChange, canRun, listRun, onListRead, pollMs }: {
  readonly value: string; readonly onChange: (next: string) => void; readonly canRun: boolean;
  /** The newest device list run, if any. */
  readonly listRun: RuleQueryRun | undefined; readonly onListRead: () => void; readonly pollMs?: number;
}) {
  const [devices, setDevices] = useState<readonly RuleQueryDevice[]>([]);
  const [readAt, setReadAt] = useState<string | null>(null);
  const [runId, setRunId] = useState<string | null>(null);
  const [reading, setReading] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [inventory, setInventory] = useState<readonly DeviceSummary[]>([]);
  const [chosen, setChosen] = useState<readonly string[]>([]);
  const labels = useApprovedLabels();
  const wanted = runId ?? listRun?.runId ?? null;

  useEffect(() => {
    let live = true;
    // Without the inventory there is only no choice by label.
    Promise.resolve().then(listDevices).then(answer => { if (live) setInventory(answer.devices ?? []); }).catch(() => {});
    return () => { live = false; };
  }, []);

  useEffect(() => {
    if (!wanted) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const load = async () => {
      try {
        const next = await getRuleQueryRun(wanted);
        if (!live) return;
        if (next.run.state === "QUEUED" || next.run.state === "RUNNING") {
          setReading(true);
          timer = setTimeout(load, pollMs ?? 3000);
          return;
        }
        setReading(false);
        if (next.run.state === "DONE") {
          setDevices(next.devices ?? []);
          setReadAt(next.run.finishedAt);
          setFailure(null);
        } else {
          setFailure(`The device list was not read${next.run.failureCode ? `: ${next.run.failureCode}` : ""}.`);
        }
      } catch (e) {
        if (live) { setReading(false); setFailure(queryError(e)); }
      }
    };
    void load();
    return () => { live = false; if (timer) clearTimeout(timer); };
  }, [wanted, pollMs]);

  const read = async () => {
    setFailure(null); setReading(true);
    try {
      const started = await startRuleQuery({ ...requestOf("ANY_ANY", NEW_FORM), type: "DEVICES", targets: [], ports: [] });
      setRunId(started.run.runId);
      onListRead();
    } catch (e) { setReading(false); setFailure(queryError(e)); }
  };

  const names = entries(value);
  const options = [...new Set(devices.map(d => d.name))].sort();
  const picked = names.filter(n => options.includes(n));
  const groups = labels.labels?.groups ?? [];
  const labelled = !labels.labels || chosen.length === 0 ? []
    : inventory.filter(d => d.hostname && matchesLabelFilter(labels.labels!.devices[d.device_id], chosen, groups)).map(d => d.hostname!);
  const adding = [...new Set(labelled)].filter(n => !names.includes(n));

  return (
    <Stack spacing={1} sx={{ minWidth: 0 }}>
      <TextField label="Firewalls or policies" value={value} onChange={e => onChange(e.target.value)} multiline minRows={3} maxRows={10}
        fullWidth helperText={`One name per line, or separated by commas. Chosen: ${names.length}.`} />
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        {options.length > 0 && <Autocomplete multiple disableCloseOnSelect size="small" options={options} value={picked}
          sx={{ minWidth: 280, maxWidth: "100%" }} renderTags={chosenNames => <Typography variant="body2" sx={{ px: 1 }}>{chosenNames.length} chosen</Typography>}
          onChange={(_, next) => onChange([...names.filter(n => !options.includes(n)), ...next].join("\n"))}
          renderInput={params => <TextField {...params} label="Choose from Tufin's list" />} />}
        {canRun && <M3Button emphasis="outlined" onClick={read} disabled={reading}>
          {reading ? "Reading the list…" : options.length > 0 ? "Read the list again" : "Read the list from Tufin"}</M3Button>}
        {readAt && <Typography variant="caption">{options.length} names, read {formatStamp(readAt)}</Typography>}
      </Stack>
      {failure && <Typography variant="body2" role="alert">{failure}</Typography>}
      {inventory.length > 0 && <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <LabelFilter read={labels} kind="DEVICE" ids={inventory.map(d => d.device_id)} value={chosen} onChange={setChosen} />
        {adding.length > 0 && <M3Button emphasis="tonal" onClick={() => onChange([...names, ...adding].join("\n"))}>
          {`Add ${adding.length} labelled firewalls`}</M3Button>}
      </Stack>}
    </Stack>
  );
}
