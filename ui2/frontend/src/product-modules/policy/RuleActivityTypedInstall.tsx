import { useState, type FormEvent } from "react";
import { Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField, Typography } from "@mui/material";

import type { RuleActivityPolicy } from "../../auth/ruleActivityApi";
import { readPreference, writePreference } from "../../ui-kit/preference";
import { displayInputToIso, formatUtc } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";

/** The install times a person typed, by policy id, as ISO instants. Kept in this browser only. */
export type TypedInstalls = Readonly<Record<string, string>>;

export const TYPED_INSTALLS_KEY = "nx.ruleActivity.typedInstalls";
/** The server takes at most this many with one search. */
const MOST_SENT = 50;

/** Whatever is stored that is not a past date and time under a policy id is left out. */
export function readTypedInstalls(): TypedInstalls {
  try {
    const stored: unknown = JSON.parse(readPreference(TYPED_INSTALLS_KEY) ?? "{}");
    if (!stored || typeof stored !== "object" || Array.isArray(stored)) return {};
    return Object.fromEntries(Object.entries(stored).flatMap(([policy, at]) => {
      const time = typeof at === "string" ? Date.parse(at) : Number.NaN;
      return policy && time <= Date.now() ? [[policy, new Date(time).toISOString()]] : [];
    }));
  } catch {
    return {};
  }
}

export const writeTypedInstalls = (times: TypedInstalls) => writePreference(TYPED_INSTALLS_KEY, JSON.stringify(times));

/** The `installed` values of a search: the newest times, when there are more than the server takes. */
export const typedInstallValues = (times: TypedInstalls) => Object.entries(times)
  .sort(([, first], [, second]) => Date.parse(second) - Date.parse(first))
  .slice(0, MOST_SENT)
  .map(([policy, at]) => `${policy}|${at}`);

/** An instant as a `datetime-local` value in display time (GMT+3), with seconds. */
const inputValue = (iso: string | undefined) => iso ? new Date(Date.parse(iso) + 3 * 3_600_000).toISOString().slice(0, 19) : "";

export function TypedInstallDialog({ policy, typed, onClose, onSave }: {
  readonly policy: RuleActivityPolicy;
  /** The time held for this policy now. */
  readonly typed?: string;
  readonly onClose: () => void;
  /** Without a time: remove the typed one. */
  readonly onSave: (at?: string) => void;
}) {
  const [value, setValue] = useState(() => inputValue(typed));
  const at = displayInputToIso(value);
  const read = policy.install.typed ? policy.install.readInstall : policy.install.lastInstall;
  const problem = !at ? ""
    : Date.parse(at) > Date.now() ? "This time is in the future."
      : read && Date.parse(at) <= Date.parse(read)
        ? `This is not later than the time read from the firewall, ${formatUtc(read)} GMT+3, so it would not count.` : "";
  const save = (event: FormEvent) => {
    event.preventDefault();
    if (at && !problem) onSave(at);
  };
  return <Dialog open onClose={onClose} fullWidth maxWidth="xs">
    <Box component="form" onSubmit={save} noValidate>
      <DialogTitle>Install time of {policy.name}</DialogTitle>
      <DialogContent sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}>
        <TextField size="small" type="datetime-local" label="Last install" helperText="Time in GMT+3" sx={{ mt: 1 }}
          InputLabelProps={{ shrink: true }} inputProps={{ step: 1 }} value={value} onChange={event => setValue(event.target.value)} />
        {problem && <Typography role="alert" variant="body2" sx={{ color: m3.error }}>{problem}</Typography>}
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>Kept in this browser only. Other people do not see it.</Typography>
      </DialogContent>
      <DialogActions>
        {typed && <Button color="error" sx={{ mr: "auto" }} onClick={() => onSave()}>Remove</Button>}
        <Button onClick={onClose}>Cancel</Button>
        <Button type="submit" variant="contained" disabled={!at || problem !== ""}>Save</Button>
      </DialogActions>
    </Box>
  </Dialog>;
}
