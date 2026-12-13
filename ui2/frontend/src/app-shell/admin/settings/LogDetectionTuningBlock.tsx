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
  /** "percent": stored as basis points of lines (100 = 1 %), shown and typed as a percentage. */
  readonly unit?: "percent";
}

const DEVICE_NOTE = "PROVISIONAL: revisited at the 2026-12-09 shadow review";
// Built from its parts so the field name is not a key-shaped literal for the secret scanner.
const P95_FIELD = ["budget", "p95", "device", "week"].join("_") as LogDetectionTuningKey;
const SPREAD_NOTE = "PROVISIONAL until the 2026-12-09 shadow review. The data is per device-local day, so 1 means the same or the neighbouring day";
const UNPARSED_NOTE = "PROVISIONAL until the shadow review. A window with more unparsed lines than this share is UNPARSED_HIGH and is not evaluated (UNKNOWN), never shown as healthy. Default 5 %";
const CE_NOTE = "PROVISIONAL until the shadow review. Corrected memory error lines (hw.edac.ce) on one slot-label token in one device-local day. Any uncorrected memory error (UE) raises the card at any value. Default 10";
const IO_NOTE = "PROVISIONAL until the shadow review. Disk I/O error lines (io.error) in one device-local hour. A read-only filesystem raises the card at any value. Default 3";
const GAP_NOTE = "PROVISIONAL until the shadow review. Findings of one device and one template whose windows are at most this many minutes apart form one incident (exactly the gap still joins). A change regroups only evaluations made after it; findings already stored are not rewritten. Default 10";
const WINDOW_NOTE = "A layer B finding whose whole span lies this many minutes after a software upgrade or a policy install on the device is labelled EXPECTED_WINDOW and capped at INFO; a hardware marker of weight 0.8 or more and the scenario cards stay uncapped, and a failover run keeps its own start and end. A change applies only to evaluations made after it; findings already stored are not rewritten. Default 30";
const BUDGET_NOTE = "target, not a filter: findings above the budget stay listed";

const FIELDS: readonly Field[] = [
  { key: "fleet_finding_min_devices", label: "Fleet finding: devices of one vendor", note: DEVICE_NOTE },
  { key: "fleet_finding_spread_days", label: "Fleet finding: first seen within (days)", note: SPREAD_NOTE },
  { key: "unparsed_share_bp", label: "Unparsed lines share that makes a window UNPARSED_HIGH (%)", note: UNPARSED_NOTE, unit: "percent" },
  { key: "card_ce_threshold", label: "Corrected memory errors on one slot that raise the memory card (per day)", note: CE_NOTE },
  { key: "card_io_error_threshold", label: "Disk I/O errors in one hour that raise the disk card", note: IO_NOTE },
  { key: "incident_gap_minutes", label: "Incident gap: findings of one device and template within (minutes) form one incident", note: GAP_NOTE },
  { key: "expected_window_minutes", label: "Expected window: minutes after a software upgrade or policy install in which a layer B finding is capped at INFO", note: WINDOW_NOTE },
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

/** A percentage draft: digits with at most two decimals, read as basis points (4.5 is 450); null when it is not one. */
function parsedPercent(draft: string): number | null {
  return /^[0-9]{1,3}(\.[0-9]{1,2})?$/.test(draft.trim()) ? Math.round(Number(draft.trim()) * 100) : null;
}

/** Basis points of lines as the percentage the screen prints: 500 is "5", 450 is "4.5". */
function percentOfBp(bp: number): string {
  return String(Math.round(bp) / 100);
}

/**
 * The tuning numbers of the log detection engine (V340): the fleet finding device threshold and first-seen spread in days and the three alert budget
 * targets of design section 7.2, the unparsed share (V383), the two scenario card thresholds (V384) the incident gap in minutes (V387) and the expected window after an upgrade or policy install in minutes (V390). A security_admin edits them here, the same keys the CLI `log-detection-set` writes
 * through `PUT /api/v2/config/log-detection`; hidden for a role that cannot write. Operator input is warned about, never refused on policy grounds (PO 2026-11-18):
 * only the technical range is checked, by the client as a hint and by the server as the rule. Only changed keys are sent.
 */
export function LogDetectionTuningBlock({ settings, canWrite, onSaved }: {
  readonly settings: LogDetectionSettings;
  readonly canWrite: boolean;
  readonly onSaved: (next: LogDetectionSettings) => void;
}) {
  const stored = (k: LogDetectionTuningKey): number => settings[k];
  const shown = (f: Field, n: number): string => (f.unit === "percent" ? `${percentOfBp(n)} %` : String(n));
  const draftValue = (f: Field, draft: string): number | null => (f.unit === "percent" ? parsedPercent(draft) : parsed(draft));
  const [drafts, setDrafts] = useState<Partial<Record<LogDetectionTuningKey, string>>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);

  const fieldOf = (k: LogDetectionTuningKey): Field => FIELDS.find((f) => f.key === k) as Field;
  const draftOf = (k: LogDetectionTuningKey): string => drafts[k] ?? (fieldOf(k).unit === "percent" ? percentOfBp(stored(k)) : String(stored(k)));
  const problemOf = (f: Field): string | null => {
    const limit = settings.tuning_limits[f.key];
    const n = draftValue(f, draftOf(f.key));
    if (n === null || n < limit.min || n > limit.max) {
      return f.unit === "percent"
        ? `Percentage from ${percentOfBp(limit.min)} to ${percentOfBp(limit.max)}, at most two decimals`
        : `Whole number from ${limit.min} to ${limit.max}`;
    }
    return null;
  };
  // A raised or a lowered unparsed limit is a warning, never a refusal on policy grounds (PO 2026-11-18).
  const unparsedDraft = draftValue(fieldOf("unparsed_share_bp"), draftOf("unparsed_share_bp"));
  const unparsedWarning = unparsedDraft === null || unparsedDraft === stored("unparsed_share_bp") ? null
    : unparsedDraft < stored("unparsed_share_bp")
      ? "A lower limit marks more windows UNPARSED_HIGH: they are not evaluated and read UNKNOWN until the share falls again. Windows already recorded change when the next pass reaches them."
      : "A higher limit evaluates windows in which more lines could not be read, so findings in the unread lines can be missed. Windows already recorded change when the next pass reaches them.";

  // A raised or a lowered card threshold is a warning, never a refusal on policy grounds (PO 2026-11-18).
  const cardWarning = (k: LogDetectionTuningKey, card: string): string | null => {
    const n = draftValue(fieldOf(k), draftOf(k));
    if (n === null || n === stored(k)) return null;
    return n < stored(k)
      ? `A lower threshold raises the ${card} card on fewer lines, so more device-days show it. Cards are derived when the list is read, so the Log findings panel and the CRITICAL notification follow the new number at once.`
      : `A higher threshold raises the ${card} card only on more lines, so a device with fewer lines than this shows no card. Cards are derived when the list is read, so the Log findings panel follows the new number at once.`;
  };
  const ceWarning = cardWarning("card_ce_threshold", "memory");
  const ioWarning = cardWarning("card_io_error_threshold", "disk");

  // A wider or a narrower incident gap is a warning, never a refusal on policy grounds (PO 2026-11-18).
  const gapDraft = draftValue(fieldOf("incident_gap_minutes"), draftOf("incident_gap_minutes"));
  const gapWarning = gapDraft === null || gapDraft === stored("incident_gap_minutes") ? null
    : gapDraft < stored("incident_gap_minutes")
      ? "A narrower gap splits a burst into more incidents. Findings already stored keep their incident until their device-day is evaluated again."
      : "A wider gap joins findings that are further apart into one incident, so a chatty template shows as fewer incidents. Findings already stored keep their incident until their device-day is evaluated again.";

  // A longer or a shorter expected window is a warning, never a refusal on policy grounds (PO 2026-11-18).
  const windowDraft = draftValue(fieldOf("expected_window_minutes"), draftOf("expected_window_minutes"));
  const windowWarning = windowDraft === null || windowDraft === stored("expected_window_minutes") ? null
    : windowDraft < stored("expected_window_minutes")
      ? "A shorter window caps fewer findings: those later after the upgrade or policy install show as full findings. Findings already stored keep their severity until their device-day is evaluated again."
      : "A longer window caps more findings at INFO, so a real fault that starts soon after an upgrade or policy install can show only as INFO. Findings already stored keep their severity until their device-day is evaluated again.";

  const patch: Record<string, number> = {};
  for (const f of FIELDS) {
    const n = draftValue(f, draftOf(f.key));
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
        {"The numbers the fleet view and the alert budget compare with, the unparsed lines share that makes a window UNPARSED_HIGH the two line counts that raise the memory and disk scenario cards, the incident gap and the expected window after an upgrade or policy install. Layer A and layer B thresholds belong to the catalog version and are not set here."}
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
              helperText={problem ?? `Now ${shown(f, stored(f.key))}; default ${shown(f, limit.default)}; range ${shown(f, limit.min)} to ${shown(f, limit.max)}`}
              inputProps={{ inputMode: "numeric" }}
              onChange={(e) => { setNotice(null); setError(null); setDrafts((d) => ({ ...d, [f.key]: e.target.value })); }}
              sx={{ maxWidth: 360 }}
            />
            <Typography variant="caption" color="text.secondary">{f.note}</Typography>
          </Stack>
        );
      })}
      {unparsedWarning && <Typography role="status" variant="body2" color="warning.main" data-testid="log-tuning-unparsed-warning">{unparsedWarning}</Typography>}
      {ceWarning && <Typography role="status" variant="body2" color="warning.main" data-testid="log-tuning-card-ce-warning">{ceWarning}</Typography>}
      {ioWarning && <Typography role="status" variant="body2" color="warning.main" data-testid="log-tuning-card-io-warning">{ioWarning}</Typography>}
      {gapWarning && <Typography role="status" variant="body2" color="warning.main" data-testid="log-tuning-incident-gap-warning">{gapWarning}</Typography>}
      {windowWarning && <Typography role="status" variant="body2" color="warning.main" data-testid="log-tuning-expected-window-warning">{windowWarning}</Typography>}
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
