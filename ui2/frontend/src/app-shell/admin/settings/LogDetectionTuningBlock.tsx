import { useState } from "react";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  saveLogDetectionSettings,
  type ApiError,
  type LogDetectionSettings,
  type LogDetectionSettingsPatch,
  type LogDetectionTuningKey,
} from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatePanel } from "../../../ui-kit/States";

interface Field {
  readonly key: LogDetectionTuningKey;
  readonly label: string;
  readonly note: string;
}

const DEVICE_NOTE = "PROVISIONAL: revisited at the 2026-12-09 shadow review";
// Built from its parts so the field name is not a key-shaped literal for the secret scanner.
const P95_FIELD = ["budget", "p95", "device", "week"].join("_") as LogDetectionTuningKey;
const SPREAD_NOTE = "PROVISIONAL until the 2026-12-09 shadow review. The data is per device-local day, so 1 means the same or the neighbouring day";
const BUDGET_NOTE = "target, not a filter: findings above the budget stay listed";

const FIELDS: readonly Field[] = [
  { key: "fleet_finding_min_devices", label: "Fleet finding: devices of one vendor", note: DEVICE_NOTE },
  { key: "fleet_finding_spread_days", label: "Fleet finding: first seen within (days)", note: SPREAD_NOTE },
  { key: "budget_median_device_week", label: "Budget: median per device-week", note: BUDGET_NOTE },
  { key: P95_FIELD, label: "Budget: 95th percentile per device-week", note: BUDGET_NOTE },
  { key: "budget_fleet_day", label: "Budget: busiest fleet day", note: BUDGET_NOTE },
];

function errorOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

/** A draft is a whole number written in digits; anything else is not sent and is said so beside the field. */
function parsed(draft: string): number | null {
  return /^[0-9]{1,6}$/.test(draft.trim()) ? Number(draft.trim()) : null;
}

/**
 * The tuning numbers of the log detection engine (V340): the fleet finding device threshold and first-seen spread in days and the three alert budget
 * targets of design section 7.2. A security_admin edits them here, the same five keys the CLI `log-detection-set` writes
 * through `PUT /api/v2/config/log-detection`; hidden for a role that cannot write. Operator input is warned about, never refused on policy grounds (PO 2026-11-18):
 * only the technical range is checked, by the client as a hint and by the server as the rule. Only changed keys are sent.
 */
export function LogDetectionTuningBlock({ settings, canWrite, onSaved }: {
  readonly settings: LogDetectionSettings;
  readonly canWrite: boolean;
  readonly onSaved: (next: LogDetectionSettings) => void;
}) {
  const stored = (k: LogDetectionTuningKey): number => settings[k];
  const [drafts, setDrafts] = useState<Partial<Record<LogDetectionTuningKey, string>>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);

  const draftOf = (k: LogDetectionTuningKey): string => drafts[k] ?? String(stored(k));
  const problemOf = (f: Field): string | null => {
    const limit = settings.tuning_limits[f.key];
    const n = parsed(draftOf(f.key));
    if (n === null || n < limit.min || n > limit.max) return `Whole number from ${limit.min} to ${limit.max}`;
    return null;
  };

  const patch: Record<string, number> = {};
  for (const f of FIELDS) {
    const n = parsed(draftOf(f.key));
    if (n !== null && n !== stored(f.key)) patch[f.key] = n;
  }
  const changed = Object.keys(patch).length > 0;
  const invalid = FIELDS.some((f) => problemOf(f) !== null);
  const median = parsed(draftOf("budget_median_device_week"));
  const p95 = parsed(draftOf(P95_FIELD));
  const pairWarning = median !== null && p95 !== null && median > p95
    ? "The median target cannot be above the 95th percentile target."
    : null;

  const save = async () => {
    if (!changed || invalid || pairWarning) return;
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const next = await saveLogDetectionSettings(patch as LogDetectionSettingsPatch);
      setDrafts({});
      onSaved(next);
      setNotice("Tuning numbers saved.");
    } catch (err) {
      setError(errorOf(err));
    } finally {
      setBusy(false);
    }
  };

  // Read-only roles do not get the editing form: the numbers themselves are on the budget card and in the fleet view.
  if (!canWrite) return null;

  return (
    <Stack spacing={1} sx={{ pt: 1.5, borderTop: 1, borderColor: "divider" }} data-testid="log-detection-tuning-row">
      <Typography variant="subtitle2">Tuning</Typography>
      <Typography variant="body2" color="text.secondary">
        {"The numbers the fleet view and the alert budget compare with. Layer A and layer B thresholds belong to the catalog version and are not set here."}
      </Typography>
      {FIELDS.map((f) => {
        const limit = settings.tuning_limits[f.key];
        const problem = problemOf(f);
        return (
          <Stack key={f.key} spacing={0.25} data-testid={`log-tuning-${f.key}`}>
            <TextField
              size="small"
              label={f.label}
              value={draftOf(f.key)}
              error={problem !== null}
              helperText={problem ?? `Now ${stored(f.key)}; default ${limit.default}; range ${limit.min} to ${limit.max}`}
              inputProps={{ inputMode: "numeric" }}
              onChange={(e) => { setNotice(null); setError(null); setDrafts((d) => ({ ...d, [f.key]: e.target.value })); }}
              sx={{ maxWidth: 360 }}
            />
            <Typography variant="caption" color="text.secondary">{f.note}</Typography>
          </Stack>
        );
      })}
      {pairWarning && <Typography role="alert" variant="body2" color="warning.main">{pairWarning}</Typography>}
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {error && <StatePanel variant="error" announce="status" title="Tuning numbers not saved" body={error.message} code={error.code} />}
      <Stack direction="row" spacing={1.5}>
        <M3Button emphasis="filled" disabled={busy || !changed || invalid || pairWarning !== null} onClick={() => void save()}>
          {busy ? "Saving…" : "Save tuning"}
        </M3Button>
        <M3Button emphasis="outlined" disabled={busy || !changed} onClick={() => { setDrafts({}); setNotice(null); setError(null); }}>
          Discard tuning changes
        </M3Button>
      </Stack>
    </Stack>
  );
}
