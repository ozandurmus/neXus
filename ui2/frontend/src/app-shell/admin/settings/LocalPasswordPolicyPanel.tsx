import { useCallback, useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import FormGroup from "@mui/material/FormGroup";
import Stack from "@mui/material/Stack";
import Switch from "@mui/material/Switch";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import type { ApiError } from "../../../auth/apiClient";
import {
  getLocalPasswordPolicy,
  saveLocalPasswordPolicy,
  type LocalPasswordPolicyKey,
  type LocalPasswordPolicyPatch,
  type LocalPasswordPolicyRefusal,
  type LocalPasswordPolicyView,
} from "../../../auth/localPasswordPolicyApi";

type BooleanKey = "enabled" | "require_upper" | "require_lower" | "require_digit" | "require_symbol";
type IntegerKey = "min_length" | "history_count" | "max_age_days";

/** The operator's input: booleans as they are, the three whole numbers as typed text so a half-typed number is not lost. */
interface Form {
  readonly enabled: boolean;
  readonly require_upper: boolean;
  readonly require_lower: boolean;
  readonly require_digit: boolean;
  readonly require_symbol: boolean;
  readonly min_length: string;
  readonly history_count: string;
  readonly max_age_days: string;
}

const BOOLEAN_KEYS: readonly BooleanKey[] = ["enabled", "require_upper", "require_lower", "require_digit", "require_symbol"];
const INTEGER_KEYS: readonly IntegerKey[] = ["min_length", "history_count", "max_age_days"];

const CLASS_LABELS: ReadonlyArray<readonly [BooleanKey, string]> = [
  ["require_upper", "Require an upper-case letter"],
  ["require_lower", "Require a lower-case letter"],
  ["require_digit", "Require a digit"],
  ["require_symbol", "Require a symbol"],
];

function formOf(view: LocalPasswordPolicyView): Form {
  return {
    enabled: view.enabled, require_upper: view.require_upper, require_lower: view.require_lower,
    require_digit: view.require_digit, require_symbol: view.require_symbol,
    min_length: String(view.min_length), history_count: String(view.history_count), max_age_days: String(view.max_age_days),
  };
}

const isWholeNumber = (text: string): boolean => /^[0-9]{1,9}$/.test(text.trim());

/** Only the keys that differ from the saved view; a number that is not yet a whole number is not sent (and blocks Save). */
function changesOf(saved: LocalPasswordPolicyView, form: Form): LocalPasswordPolicyPatch {
  const patch: Record<string, boolean | number> = {};
  for (const key of BOOLEAN_KEYS) if (form[key] !== saved[key]) patch[key] = form[key];
  for (const key of INTEGER_KEYS) {
    if (isWholeNumber(form[key]) && Number(form[key]) !== saved[key]) patch[key] = Number(form[key]);
  }
  return patch as LocalPasswordPolicyPatch;
}

function rangeText(saved: LocalPasswordPolicyView, key: LocalPasswordPolicyKey): string {
  const bound = saved.bounds?.[key];
  if (!bound || bound.min === undefined || bound.max === undefined) return "";
  return `Allowed: ${bound.min} to ${bound.max}.`;
}

function failureOf(err: unknown, fallback: string): { message: string; problems: readonly string[] } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as LocalPasswordPolicyRefusal;
  const message = typeof body.message === "string" && body.message
    ? body.message
    : `${fallback}${e?.status ? ` (status ${e.status})` : ""}.`;
  const problems = Array.isArray(body.problems) ? body.problems.filter((p): p is string => typeof p === "string" && p !== "") : [];
  return { message, problems };
}

/**
 * Administration > Access and identity > Password policy (`GET/PUT /api/v2/config/local-password-policy`, V223; backlog
 * `ui2_password_policy_configurable`). Off, only the built-in rules apply (at least 12 characters, not the account name); on,
 * the other fields apply to the next password that is set or changed. The bounds are the server's, read from its answer. The
 * change-password screen deliberately never says which rule a rejected password broke, and this panel does not change that.
 * CLI: `nexus-cli local-password-policy` and `local-password-policy-set key=value ...`.
 */
export function LocalPasswordPolicyPanel() {
  const [saved, setSaved] = useState<LocalPasswordPolicyView | null>(null);
  const [form, setForm] = useState<Form | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [problem, setProblem] = useState<{ message: string; problems: readonly string[] } | null>(null);
  const [notice, setNotice] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setLoadError(null);
    getLocalPasswordPolicy().then((view) => { setSaved(view); setForm(formOf(view)); }).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(failureOf(e, "The request failed").message);
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) return <RestrictedPanel area="Password policy" role="Security Admin" />;
  if (loadError) {
    return <StatePanel variant="error" title="The password policy could not be read" body={loadError}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!saved || !form) return <Typography sx={{ p: 3 }} role="status">Loading password policy…</Typography>;

  const edit = (patch: Partial<Form>) => { setNotice(false); setForm({ ...form, ...patch }); };
  const patch = changesOf(saved, form);
  const numbersValid = INTEGER_KEYS.every((key) => isWholeNumber(form[key]));
  const dirty = Object.keys(patch).length > 0;
  const fieldsLocked = !saved.can_write || !form.enabled;

  const save = async () => {
    setBusy(true);
    setNotice(false);
    setProblem(null);
    try {
      const view = await saveLocalPasswordPolicy(patch);
      setSaved(view);
      setForm(formOf(view));
      setNotice(true);
    } catch (e) {
      setProblem(failureOf(e, "The change was not saved: the request failed"));
    } finally {
      setBusy(false);
    }
  };

  const numberField = (key: IntegerKey, label: string, hint: string) => (
    <TextField label={label} type="number" size="small" value={form[key]} disabled={fieldsLocked}
      onChange={(e) => edit({ [key]: e.target.value } as Partial<Form>)}
      error={!isWholeNumber(form[key])}
      helperText={isWholeNumber(form[key]) ? [hint, rangeText(saved, key)].filter(Boolean).join(" ") : "Enter a whole number."}
      inputProps={{ inputMode: "numeric", min: saved.bounds?.[key]?.min, max: saved.bounds?.[key]?.max }}
      sx={{ width: { sm: 340 } }} />
  );

  return (
    <Card variant="outlined" data-testid="local-password-policy">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h2">Password policy</Typography>
          <Typography variant="body2" color="text.secondary">
            The rules for passwords of local accounts. They apply to the next password that is set or changed; existing passwords
            are not re-checked. An expired password only sends the account to the change-password screen and never locks it out.
            Directory (LDAP and SAML) users are not affected.
          </Typography>
          {!saved.can_write ? (
            <Typography variant="body2" data-testid="local-password-policy-readonly">
              This session may read the password policy but not change it.
            </Typography>
          ) : null}
          <FormControlLabel
            control={<Switch checked={form.enabled} disabled={!saved.can_write} onChange={(e) => edit({ enabled: e.target.checked })} />}
            label="Apply the extra rules below to new local passwords" />
          <Typography variant="body2" data-testid="local-password-policy-summary">
            {form.enabled
              ? "The extra rules below apply to the next local password that is set or changed."
              : "Only the built-in rules apply: at least 12 characters and not the account name."}
          </Typography>
          <Typography variant="caption" color="text.secondary">The settings below apply only while the switch is on.</Typography>
          {numberField("min_length", "Minimum length", "Characters.")}
          <FormGroup aria-label="Required character classes">
            {CLASS_LABELS.map(([key, label]) => (
              <FormControlLabel key={key} label={label}
                control={<Checkbox checked={form[key]} disabled={fieldsLocked} onChange={(e) => edit({ [key]: e.target.checked } as Partial<Form>)} />} />
            ))}
          </FormGroup>
          {numberField("history_count", "Do not allow reuse of the last N passwords", "0 = no reuse check.")}
          {numberField("max_age_days", "Passwords expire after N days", "0 = never expires.")}
          <Typography variant="caption" color="text.secondary" data-testid="local-password-policy-changed">
            Last changed {saved.updated_at ? <Timestamp at={saved.updated_at} age={false} /> : <Timestamp at={null} />} by {saved.updated_by ?? "UNKNOWN"}
          </Typography>
          {problem ? (
            <Alert severity="error" data-testid="local-password-policy-problem">
              {problem.message}
              {problem.problems.length > 0 ? (
                <ul style={{ margin: "4px 0 0", paddingLeft: 20 }}>
                  {problem.problems.map((p, i) => <li key={`${i}-${p}`}>{p}</li>)}
                </ul>
              ) : null}
            </Alert>
          ) : null}
          {notice ? <Alert severity="success" data-testid="local-password-policy-saved">Saved.</Alert> : null}
          <Stack direction="row">
            <M3Button emphasis="filled" disabled={!saved.can_write || busy || !dirty || !numbersValid} onClick={save}>
              Save
            </M3Button>
          </Stack>
        </Stack>
      </CardContent>
    </Card>
  );
}
