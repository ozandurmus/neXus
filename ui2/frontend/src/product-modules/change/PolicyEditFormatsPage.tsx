/** Formats of object names, rule names and comments, and the two label lists. Settings only: nothing goes to a manager. */
import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import type { ApiError } from "../../auth/apiClient";
import {
  checkPolicyEditFormats, getPolicyEditFormats, savePolicyEditFormats, type PolicyEditChecked, type PolicyEditFormats,
  type PolicyEditProblem, type PolicyEditValues, type PolicyLabelEntry, type PolicyLabelKind,
} from "../../modules/platform-shared/api";
import { m3, MONO } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { cardSx } from "./RuleJobParts";
import { RULE_JOBS_PATH, errorText, isRefused } from "./ruleChangeModel";
import { useSecurityAdmin } from "./runWords";

const FIELDS: readonly { readonly key: string; readonly label: string; readonly placeholders: string }[] = [
  { key: "host", label: "Host object", placeholders: "{address}" },
  { key: "network", label: "Network object", placeholders: "{network} {mask}" },
  { key: "service", label: "Service object (one port)", placeholders: "{protocol} {port} {portEnd}" },
  { key: "port_range", label: "Service object (port range)", placeholders: "{protocol} {port} {portEnd}" },
  { key: "address_range", label: "Address range object", placeholders: "{address} {addressEnd}" },
  { key: "rule_name", label: "Rule name", placeholders: "{ruleUidStart} {n}" },
];
const KINDS: readonly { readonly kind: PolicyLabelKind; readonly label: string }[] = [
  { kind: "WORD", label: "Word in the comment (whole word, exact case)" },
  { kind: "RULE_NAME", label: "Pattern of the rule name (* stands for any text)" },
  { kind: "TAG", label: "Tag on the rule (Palo Alto only, read only)" },
];
const row = { display: "flex", gap: 1.5, alignItems: "center", flexWrap: "wrap" } as const;
const muted = { ...TYPE.label, color: m3.onSurfaceVar } as const;

function Problems({ field, checked }: { readonly field: string; readonly checked: PolicyEditChecked }) {
  const of = (list: readonly PolicyEditProblem[]) => list.filter((p) => p.field === field);
  return (
    <>
      {of(checked.errors).map((p) => <Typography key={p.code + p.message} role="alert" sx={{ ...TYPE.body, color: m3.error }}>Not accepted: {p.message}</Typography>)}
      {of(checked.warnings).map((p) => <Typography key={p.code + p.message} sx={{ ...TYPE.body }}>Warning: {p.message}</Typography>)}
    </>
  );
}

function LabelList({ title, field, entries, admin, checked, onChange }: {
  readonly title: string; readonly field: string; readonly entries: readonly PolicyLabelEntry[]; readonly admin: boolean;
  readonly checked: PolicyEditChecked; readonly onChange: (entries: readonly PolicyLabelEntry[]) => void;
}) {
  const set = (index: number, entry: PolicyLabelEntry) => onChange(entries.map((e, i) => (i === index ? entry : e)));
  return (
    <Card sx={cardSx} data-testid={`list-${field}`}>
      <Typography component="h3" sx={{ ...TYPE.section }}>{title}</Typography>
      <Typography sx={muted}>Used when requests are written; that part is not built yet.</Typography>
      {entries.length === 0 ? <Typography sx={{ ...TYPE.body }}>No entry.</Typography> : null}
      {entries.map((entry, index) => (
        <Box key={index} sx={row}>
          <TextField select size="small" label={`Kind of entry ${index + 1}`} value={entry.kind} disabled={!admin} SelectProps={{ native: true }}
            onChange={(e) => set(index, { ...entry, kind: e.target.value as PolicyLabelKind })} sx={{ minWidth: 320 }}>
            {KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
          </TextField>
          <TextField size="small" label={`Text of entry ${index + 1}`} value={entry.text} disabled={!admin} inputProps={{ maxLength: 127 }}
            onChange={(e) => set(index, { ...entry, text: e.target.value })} />
          {admin ? <M3Button emphasis="text" onClick={() => onChange(entries.filter((_, i) => i !== index))}>Remove</M3Button> : null}
        </Box>
      ))}
      <Typography sx={muted}>For Check Point a tag cannot be used because its meaning there is not proven.</Typography>
      <Problems field={field} checked={checked} />
      {admin ? <Box><M3Button emphasis="outlined" disabled={entries.length >= 50} onClick={() => onChange([...entries, { kind: "WORD", text: "" }])}>Add an entry</M3Button></Box> : null}
    </Card>
  );
}

function saveError(error: unknown): string {
  const body = (error as Partial<ApiError> | null)?.body as { error?: string; errors?: PolicyEditProblem[] } | undefined;
  if (body?.error === "CHANGED_MEANWHILE") return "Someone else saved these settings. Reload the page.";
  if (body?.error === "FORMAT_REFUSED") return `Nothing was saved. ${(body.errors ?? []).map((p) => p.message).join(" ")}`;
  return errorText(error);
}

function Formats({ loaded, admin, onSaved }: {
  readonly loaded: PolicyEditFormats; readonly admin: boolean; readonly onSaved: (saved: PolicyEditFormats) => void;
}) {
  const [values, setValues] = useState<PolicyEditValues>(loaded.settings);
  const [checked, setChecked] = useState<PolicyEditChecked>(loaded);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [checkFailed, setCheckFailed] = useState(false);

  // The examples follow what is typed; an answer to older values is dropped.
  useEffect(() => {
    if (values === loaded.settings) { setChecked(loaded); setCheckFailed(false); return; }
    let current = true;
    const timer = setTimeout(() => {
      checkPolicyEditFormats(values).then(
        (answer) => { if (current) { setChecked(answer); setCheckFailed(false); } },
        () => { if (current) setCheckFailed(true); },
      );
    }, 300);
    return () => { current = false; clearTimeout(timer); };
  }, [values, loaded]);

  const save = () => {
    setBusy(true);
    setFailure(null);
    savePolicyEditFormats(values, loaded.revision, reason.trim()).then(
      onSaved,
      (error) => setFailure(saveError(error)),
    ).finally(() => setBusy(false));
  };
  const example = (field: string, vendor: string) => {
    const e = checked.examples[field]?.[vendor];
    return e?.text ?? "no name";
  };

  return (
    <>
      <Typography sx={muted}>
        {loaded.changed_at ? `Last change: ${loaded.changed_by ?? "UNKNOWN"}, ${formatStamp(loaded.changed_at)} (${loaded.reason ?? ""})`
          : "Nothing has been saved yet: the defaults apply."}
      </Typography>
      {failure ? <StatePanel variant="error" title="The change was not saved" body={failure} /> : null}
      <Card sx={cardSx}>
        <Typography component="h3" sx={{ ...TYPE.section }}>Names</Typography>
        {checkFailed ? <Typography sx={{ ...TYPE.body }}>The examples could not be refreshed; they may belong to earlier values.</Typography> : null}
        {FIELDS.map((f) => (
          <Box key={f.key} data-testid={`format-${f.key}`}>
            <Box sx={row}>
              <TextField size="small" label={f.label} value={values.formats[f.key] ?? ""} disabled={!admin} sx={{ minWidth: 320 }}
                inputProps={{ maxLength: 200, style: { fontFamily: MONO } }}
                onChange={(e) => setValues({ ...values, formats: { ...values.formats, [f.key]: e.target.value } })} />
              <Typography sx={muted}>Placeholders: {f.placeholders}</Typography>
            </Box>
            <Typography sx={{ ...TYPE.label, fontFamily: MONO, overflowWrap: "anywhere" }}>
              Palo Alto: {example(f.key, "palo_alto")} · Check Point: {example(f.key, "check_point")}
            </Typography>
            <Problems field={f.key} checked={checked} />
          </Box>
        ))}
      </Card>
      <Card sx={cardSx}>
        <Typography component="h3" sx={{ ...TYPE.section }}>Comments</Typography>
        <Typography sx={{ ...TYPE.body }}>
          A new rule carries the request number. On an existing rule the old text is kept, then one space, then the number.
          A narrowed rule gets the label below at the end of its comment.
        </Typography>
        <Box sx={row}>
          <TextField size="small" label="Label on a narrowed rule" value={values.label_text} disabled={!admin} inputProps={{ maxLength: 40 }}
            onChange={(e) => setValues({ ...values, label_text: e.target.value })} />
        </Box>
        <Problems field="label_text" checked={checked} />
      </Card>
      <LabelList title="The engine passes over this rule and writes a new one" field="passed_over" entries={values.passed_over}
        admin={admin} checked={checked} onChange={(passed_over) => setValues({ ...values, passed_over })} />
      <LabelList title="This rule does not count as existing access" field="not_existing_access" entries={values.not_existing_access}
        admin={admin} checked={checked} onChange={(not_existing_access) => setValues({ ...values, not_existing_access })} />
      {admin ? (
        <Box sx={row}>
          <TextField size="small" label="Reason for the change" value={reason} inputProps={{ maxLength: 500 }} sx={{ minWidth: 320 }}
            onChange={(e) => setReason(e.target.value)} />
          <M3Button emphasis="outlined" disabled={busy || !reason.trim()} onClick={save}>Save</M3Button>
          <M3Button emphasis="text" disabled={busy} onClick={() => setValues(loaded.defaults)}>Back to the defaults</M3Button>
        </Box>
      ) : null}
    </>
  );
}

export function PolicyEditFormatsPage({ canPrepare }: { readonly canPrepare: boolean }) {
  const admin = useSecurityAdmin();
  const [loaded, setLoaded] = useState<PolicyEditFormats | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const load = useCallback(() => {
    setFailure(null);
    getPolicyEditFormats().then(setLoaded, setFailure);
  }, []);
  useEffect(() => { if (canPrepare) load(); }, [canPrepare, load]);

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title="Policy editing formats" subtitle="How new objects and rules are named, and which labels mark a rule."
        actions={<M3Button emphasis="text" onClick={() => navigateTo(`${RULE_JOBS_PATH}/settings`)}>Back to rule change settings</M3Button>} />
      {!canPrepare || isRefused(failure) ? <StatePanel variant="restricted" title="These settings are not open to this account" />
        : failure ? <StatePanel variant="error" title="The settings could not be read" body={errorText(failure)} action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />
        : !loaded?.settings ? <CircularProgress aria-label="Loading the settings" />
        : <>
          {!admin ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Only a security administrator changes these.</Typography> : null}
          <Formats key={loaded.revision} loaded={loaded} admin={admin} onSaved={setLoaded} />
        </>}
    </ScreenRoot>
  );
}
