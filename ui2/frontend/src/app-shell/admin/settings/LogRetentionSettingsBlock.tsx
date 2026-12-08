import { useState } from "react";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  saveLogDetectionSettings,
  type ApiError,
  type LogDetectionRetentionKey,
  type LogDetectionSettings,
  type LogDetectionSettingsPatch,
} from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatePanel } from "../../../ui-kit/States";

interface Field {
  readonly key: LogDetectionRetentionKey;
  readonly label: string;
  readonly note: string;
}

const FIELDS: readonly Field[] = [
  {
    key: "retention_event_count_days",
    label: "Roll up event counts after",
    note: "Event counts older than this are rolled up to one row per day.",
  },
  {
    key: "retention_keep_days",
    label: "Keep findings and roll-ups for",
    note: "Findings, daily roll-ups, coverage and finding actions older than this are removed; an open finding is kept.",
  },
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
 * The retention ages of the log detection engine (design section 8.5, V356): after how many days event counts are rolled up to
 * days, and for how many days findings, roll-ups, coverage and finding actions are kept. A security_admin edits them here, the
 * same two keys the CLI `log-detection-set` writes through `PUT /api/v2/config/log-detection`. Lowering an age is destructive at
 * the next daily pass (rows older than the new age are rolled up or removed and removal cannot be undone), so a lowering needs
 * a ticked confirmation before Save; raising never restores rows already removed. A role without write sees the numbers as text.
 * The two ranges (14 to 90 and 90 to 730) already keep the roll-up age at or below the keep age, so no pair check is needed here.
 */
export function LogRetentionSettingsBlock({ settings, canWrite, onSaved }: {
  readonly settings: LogDetectionSettings;
  readonly canWrite: boolean;
  readonly onSaved: (next: LogDetectionSettings) => void;
}) {
  const stored = (k: LogDetectionRetentionKey): number => settings[k];
  const [drafts, setDrafts] = useState<Partial<Record<LogDetectionRetentionKey, string>>>({});
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);

  const limits = settings.retention_limits;
  const draftOf = (k: LogDetectionRetentionKey): string => drafts[k] ?? String(stored(k));
  const problemOf = (f: Field): string | null => {
    const limit = limits[f.key];
    const n = parsed(draftOf(f.key));
    if (n === null || n < limit.min || n > limit.max) return `Whole number of days from ${limit.min} to ${limit.max}`;
    return null;
  };

  // Read-only roles get the numbers as text: what is kept is not a secret, only the right to change it is.
  if (!canWrite) {
    return (
      <Stack spacing={0.5} sx={{ pt: 1.5, borderTop: 1, borderColor: "divider" }} data-testid="log-detection-retention-row">
        <Typography variant="subtitle2">Retention</Typography>
        <Typography variant="body2" data-testid="log-retention-readonly">
          {`Event counts are rolled up to days after ${stored("retention_event_count_days")} days; findings, roll-ups and coverage are kept ${stored("retention_keep_days")} days (an open finding is kept).`}
        </Typography>
      </Stack>
    );
  }

  const patch: Record<string, number> = {};
  let lowers = false;
  for (const f of FIELDS) {
    const n = parsed(draftOf(f.key));
    if (n !== null && n !== stored(f.key)) {
      patch[f.key] = n;
      if (n < stored(f.key)) lowers = true;
    }
  }
  const changed = Object.keys(patch).length > 0;
  const invalid = FIELDS.some((f) => problemOf(f) !== null);
  const defaults = {
    retention_event_count_days: limits.retention_event_count_days.default,
    retention_keep_days: limits.retention_keep_days.default,
  };

  const edit = (next: Partial<Record<LogDetectionRetentionKey, string>>) => {
    setNotice(null);
    setError(null);
    setConfirmed(false);
    setDrafts(next);
  };

  const save = async () => {
    if (!changed || invalid || (lowers && !confirmed)) return;
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const next = await saveLogDetectionSettings(patch as LogDetectionSettingsPatch);
      setDrafts({});
      setConfirmed(false);
      onSaved(next);
      setNotice("Retention ages saved. The next daily pass uses them.");
    } catch (err) {
      setError(errorOf(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack spacing={1} sx={{ pt: 1.5, borderTop: 1, borderColor: "divider" }} data-testid="log-detection-retention-row">
      <Typography variant="subtitle2">Retention</Typography>
      <Typography variant="body2" color="text.secondary">
        {"How long the log detection keeps what it stores. A list that asks for more days than are kept simply returns less."}
      </Typography>
      {FIELDS.map((f) => {
        const limit = limits[f.key];
        const problem = problemOf(f);
        return (
          <Stack key={f.key} spacing={0.25} data-testid={`log-retention-${f.key}`}>
            <TextField
              size="small"
              label={f.label}
              value={draftOf(f.key)}
              error={problem !== null}
              helperText={problem ?? `days; now ${stored(f.key)}; default ${limit.default}; range ${limit.min} to ${limit.max}`}
              inputProps={{ inputMode: "numeric" }}
              onChange={(e) => edit({ ...drafts, [f.key]: e.target.value })}
              sx={{ maxWidth: 360 }}
            />
            <Typography variant="caption" color="text.secondary">{f.note}</Typography>
          </Stack>
        );
      })}
      {lowers && !invalid && (
        <FormControlLabel
          data-testid="log-retention-confirm"
          control={<Checkbox checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />}
          label="The next daily pass will remove or roll up the rows that are older than the new age. This cannot be undone."
        />
      )}
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {error && <StatePanel variant="error" announce="status" title="Retention ages not saved" body={error.message} code={error.code} />}
      <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap>
        <M3Button emphasis="filled" disabled={busy || !changed || invalid || (lowers && !confirmed)} onClick={() => void save()}>
          {busy ? "Saving…" : "Save retention"}
        </M3Button>
        <M3Button
          emphasis="outlined"
          disabled={busy}
          onClick={() => edit({
            retention_event_count_days: String(defaults.retention_event_count_days),
            retention_keep_days: String(defaults.retention_keep_days),
          })}
        >
          {`Use the defaults (${defaults.retention_event_count_days} / ${defaults.retention_keep_days})`}
        </M3Button>
        <M3Button emphasis="outlined" disabled={busy || !changed} onClick={() => edit({})}>
          Discard retention changes
        </M3Button>
      </Stack>
    </Stack>
  );
}
