import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  createLogSuppression,
  getLogSourceCohortPreview,
  listLogCatalogTemplates,
  reclassifyLogTemplate,
  type ApiError,
  type LogCatalogTemplate,
  type LogCohortPreview,
  type LogCatalogTemplatesAnswer,
  type LogTemplateClass,
  type LogTemplateReclassifyRequest,
} from "../../../auth/adminApi";
import { systemLogSourceLabel as sourceLabel } from "../../../ui-kit/presenters";
import { LogCatalogTemplateExample } from "../../../shared-domain/LogTemplateExamples";
import {
  SUPPRESSION_MAX_DAYS, SUPPRESSION_MAX_REASON, sourceCohortOffered, suppressionInputError, templateCohortConfirmText,
  templateCohortSuppressionRequest,
} from "../../../shared-domain/logSuppressionModel";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { StatePanel } from "../../../ui-kit/States";
import { MONO, m3 } from "../../../theme/m3Theme";

const CLASSES: readonly LogTemplateClass[] = ["MARKER", "VENDOR_SEVERITY", "UNCLASSED"];
const REASON_MIN = 8;
const REASON_MAX = 500;

/** Closed code words the server answers a refused reclassification with, in plain words (the code is always shown too). */
const CODE_HINTS: Readonly<Record<string, string>> = {
  CATALOG_NOT_DRAFT: "Only a DRAFT version can be reclassified; a frozen version is never edited.",
  CATALOG_NOT_FOUND: "No such catalog version.",
  TEMPLATE_NOT_FOUND: "No such template in this catalog version.",
  S_WEIGHT_INVALID: "S is a number from 0.05 to 1 with at most two decimals.",
  TEMPLATE_CLASS_INVALID: "The class is MARKER, VENDOR_SEVERITY or UNCLASSED.",
  REASON_INVALID: `The reason is ${REASON_MIN} to ${REASON_MAX} characters.`,
  NO_CHANGE: "The template already has this class and S weight.",
  LOG_DETECTION_SETTINGS_NOT_PERMITTED: "Reclassifying a template needs the Security Admin role.",
  SUPPRESSION_NOT_PERMITTED: "Suppressing a template needs the Security Admin role; the aiview persona never suppresses.",
  SUPPRESSION_COHORT_EMPTY: "No stored device of this vendor has coverage of this log source, so the cohort names no device.",
  SUPPRESSION_COHORT_INVALID: "A cohort is one vendor word and one log source key; this template's source or vendor is not a valid word.",
  MARKER_NOT_SUPPRESSIBLE: "A marker with severity weight 1.0 can be acknowledged but never suppressed by rule.",
  SUPPRESSION_DAYS_INVALID: `The expiry is a whole number of days from 1 to ${SUPPRESSION_MAX_DAYS}.`,
  SUPPRESSION_REASON_INVALID: `A reason of 1 to ${SUPPRESSION_MAX_REASON} characters is required.`,
  SUPPRESSION_RULE_KEY_INVALID: "The rule is a marker id, a template id or a scenario card id.",
  SUPPRESSION_INVALID: "The suppression request is not valid for the cohort scope.",
  SCOPE_NOT_SUPPORTED: "The scope is DEVICES or COHORT.",
};

function problemsOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  const hint = code ? CODE_HINTS[code] : undefined;
  if (hint) return { message: hint, code };
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

/** "n of N devices", never a bare ratio: what is counted is the devices of the training cohort that carried the template. */
export function prevalenceText(t: Pick<LogCatalogTemplate, "prevalence_devices" | "cohort_devices">): string {
  return `${t.prevalence_devices} of ${t.cohort_devices} devices`;
}

const NOT_MEASURED = "not measured";

/** Lines per day of the training window, or "not measured": a missing figure is never shown as 0 or as a dash. */
export function linesPerDayText(t: Pick<LogCatalogTemplate, "lines_per_day" | "lines_per_day_state">): string {
  return t.lines_per_day_state === "OK" && typeof t.lines_per_day === "number" ? String(t.lines_per_day) : NOT_MEASURED;
}

/** "3 of 40 devices, 8 %", "no baseline" (no device holds the template in its baselines) or "not measured" (the read failed). */
export function chronicText(t: Pick<LogCatalogTemplate, "chronic_devices" | "stat_devices" | "chronic_state">): string {
  if (t.chronic_state === "NO_BASELINE") return "no baseline";
  const { chronic_devices: c, stat_devices: n } = t;
  if (t.chronic_state !== "OK" || typeof c !== "number" || typeof n !== "number" || n <= 0) return NOT_MEASURED;
  return `${c} of ${n} devices, ${Math.round((100 * c) / n)} %`;
}

/** The count of active suppressions on the template (0 is a measured zero), or "not measured". */
export function suppressedText(t: Pick<LogCatalogTemplate, "active_suppressions" | "suppressions_state">): string {
  return t.suppressions_state === "OK" && typeof t.active_suppressions === "number" ? String(t.active_suppressions) : NOT_MEASURED;
}

/** The scenario cards derived from the template's marker: their names, "No scenario card", or "Not reported" for an older answer. */
export function linkedCardsText(t: Pick<LogCatalogTemplate, "linked_cards">): string {
  if (!Array.isArray(t.linked_cards)) return "Not reported";
  return t.linked_cards.length === 0 ? "No scenario card" : t.linked_cards.map((c) => c.name).join(", ");
}

function Figure({ label, id, value }: { readonly label: string; readonly id: string; readonly value: string }) {
  return (
    <Box data-testid={id} sx={{ minWidth: 120 }}>
      <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>{label}</Typography>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{value}</Typography>
    </Box>
  );
}

function ReclassifyForm({
  version,
  template,
  onDone,
  onCancel,
}: {
  readonly version: string;
  readonly template: LogCatalogTemplate;
  readonly onDone: (notice: string) => void;
  readonly onCancel: () => void;
}) {
  const [sText, setSText] = useState(String(template.s_weight));
  const [klass, setKlass] = useState<LogTemplateClass>(template.template_class);
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);

  const s = Number(sText);
  const sValid = sText.trim() !== "" && Number.isFinite(s) && s >= 0.05 && s <= 1 && Math.abs(s * 100 - Math.round(s * 100)) < 1e-9;
  const sChanged = sValid && Math.abs(s - template.s_weight) >= 0.005;
  const classChanged = klass !== template.template_class;
  const reasonLength = [...reason.trim()].length;
  const reasonValid = reasonLength >= REASON_MIN && reasonLength <= REASON_MAX;
  const canSubmit = sValid && (sChanged || classChanged) && reasonValid && confirmed && !busy;

  const submit = async () => {
    const body: LogTemplateReclassifyRequest = {
      ...(sChanged ? { s_weight: Math.round(s * 100) / 100 } : {}),
      ...(classChanged ? { template_class: klass } : {}),
      reason: reason.trim(),
    };
    setBusy(true);
    setError(null);
    try {
      const answer = await reclassifyLogTemplate(version, template.template_id, body);
      const warn = answer.warning === "LAYER_A_MARKER_RECLASSIFIED"
        ? " Warning: this is a Layer A marker template that was at S 1.0; it is lowered here and in the freeze diff (LAYER_A_MARKER_RECLASSIFIED)."
        : "";
      onDone(
        `${template.template_id} recorded: ${answer.from.template_class} (S ${answer.from.s_weight}) → ${answer.to.template_class} (S ${answer.to.s_weight}). It takes effect when ${version} is frozen.${warn}`,
      );
    } catch (err) {
      setError(problemsOf(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack spacing={1.25} sx={{ mt: 1, pt: 1, borderTop: 1, borderColor: "divider" }} data-testid={`reclassify-form-${template.template_id}`}>
      <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5}>
        <TextField
          label="S weight (0.05 to 1)"
          size="small"
          type="number"
          value={sText}
          onChange={(e) => setSText(e.target.value)}
          inputProps={{ min: 0.05, max: 1, step: 0.05 }}
          error={!sValid}
          helperText={sValid ? undefined : "A number from 0.05 to 1 with at most two decimals."}
          sx={{ width: { sm: 200 } }}
        />
        <TextField
          select
          label="Class"
          size="small"
          value={klass}
          onChange={(e) => setKlass(e.target.value as LogTemplateClass)}
          sx={{ minWidth: 200 }}
        >
          {CLASSES.map((c) => <MenuItem key={c} value={c}>{c}</MenuItem>)}
        </TextField>
      </Stack>
      <TextField
        label="Reason (recorded, 8 to 500 characters)"
        size="small"
        multiline
        minRows={2}
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        error={reason !== "" && !reasonValid}
        helperText={`${reasonLength} / ${REASON_MAX} characters, at least ${REASON_MIN}. Operator free text: keep device names and secrets out of it.`}
      />
      <FormControlLabel
        control={<Checkbox checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />}
        label="I confirm: this change is recorded with my name and reason, and takes effect only when this version is frozen."
      />
      {error && <StatePanel variant="error" announce="status" title="Reclassification refused" body={error.message} code={error.code} />}
      <Stack direction="row" spacing={1.5}>
        <M3Button emphasis="filled" disabled={!canSubmit} onClick={() => void submit()}>
          {busy ? "Recording…" : "Record reclassification"}
        </M3Button>
        <M3Button emphasis="outlined" disabled={busy} onClick={onCancel}>Cancel</M3Button>
      </Stack>
    </Stack>
  );
}

/**
 * Suppress one template for the cohort of its log source (design section 9 "Template catalog (admin)", sections 6.4 and 7.3). A
 * catalog template carries a source key and no vendor: the vendor is read from the stored coverage of that source
 * (`GET /api/v2/log-suppressions?cohort_source_key=`) and is never guessed from the spelling of the key. When none or several are
 * stored the control says so and offers no way to confirm. Two steps like the device finding card: the fields, then a confirmation.
 */
function CohortSuppressForm({
  template,
  onDone,
  onCancel,
}: {
  readonly template: LogCatalogTemplate;
  readonly onDone: (notice: string) => void;
  readonly onCancel: () => void;
}) {
  const [preview, setPreview] = useState<LogCohortPreview | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [step, setStep] = useState<"form" | "confirm">("form");
  const [days, setDays] = useState("14");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);

  useEffect(() => {
    let live = true;
    setPreview(null);
    setPreviewError(null);
    getLogSourceCohortPreview(template.source_key).then(
      (a) => {
        if (!live) return;
        if (a.cohort_preview) setPreview(a.cohort_preview);
        else setPreviewError("The cohort of this log source was not reported.");
      },
      (err) => { if (live) setPreviewError(problemsOf(err).message); },
    );
    return () => { live = false; };
  }, [template.source_key]);

  const offered = sourceCohortOffered(preview);
  const inputError = suppressionInputError(days, reason);

  const confirm = async () => {
    if (!offered || inputError !== null) return;
    setBusy(true);
    setError(null);
    try {
      await createLogSuppression(templateCohortSuppressionRequest(template.template_id, preview, Number(days), reason.trim()));
      onDone(`${template.template_id}: suppressed for the cohort ${preview.vendor_words ?? preview.vendor}, source ${preview.source_words ?? preview.source_key}, for ${Number(days)} day${Number(days) === 1 ? "" : "s"}.`);
    } catch (err) {
      setError(problemsOf(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack spacing={1} sx={{ mt: 1, pt: 1, borderTop: 1, borderColor: "divider" }} data-testid={`cohort-suppress-form-${template.template_id}`}>
      {!preview && !previewError && <Typography variant="body2" color="text.secondary" role="status">Reading the cohort of this log source…</Typography>}
      {previewError && (
        <Typography variant="body2" role="alert" data-testid={`cohort-suppress-note-${template.template_id}`}>
          {`The cohort of this log source could not be read: ${previewError} A cohort suppression is not offered.`}
        </Typography>
      )}
      {preview && !offered && (
        <Typography variant="body2" data-testid={`cohort-suppress-note-${template.template_id}`}>
          {preview.note ?? "The cohort of this log source is unknown, so a suppression for the cohort is not offered."}
        </Typography>
      )}
      {offered && step === "form" && (
        <>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            {`Suppress ${template.template_id} for the cohort ${preview.vendor_words ?? preview.vendor}, source ${preview.source_words ?? preview.source_key} (${preview.devices ?? 0} stored devices today)`}
          </Typography>
          <TextField
            label={`Days (1 to ${SUPPRESSION_MAX_DAYS})`}
            size="small"
            value={days}
            onChange={(e) => setDays(e.target.value)}
            sx={{ maxWidth: 200 }}
            inputProps={{ inputMode: "numeric", "aria-label": "Suppression days" }}
          />
          <TextField
            label="Reason"
            size="small"
            required
            multiline
            minRows={2}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            helperText={`${reason.trim().length}/${SUPPRESSION_MAX_REASON}. Operator free text: keep device names and secrets out of it.`}
            inputProps={{ "aria-label": "Suppression reason" }}
          />
          {inputError && reason.length + days.length > 0 && (
            <Typography variant="caption" color="text.secondary" data-testid={`cohort-suppress-input-error-${template.template_id}`}>{inputError}</Typography>
          )}
        </>
      )}
      {offered && step === "confirm" && (
        <>
          <Typography variant="body2" data-testid={`cohort-suppress-confirm-text-${template.template_id}`}>
            {templateCohortConfirmText(template, preview, Number(days), Date.now())}
          </Typography>
          <Typography variant="caption" color="text.secondary">{`Reason: ${reason.trim()}`}</Typography>
        </>
      )}
      {error && <StatePanel variant="error" announce="status" title="Suppression refused" body={error.message} code={error.code} />}
      <Stack direction="row" spacing={1.5}>
        {offered && step === "form" && (
          <M3Button emphasis="tonal" disabled={inputError !== null} onClick={() => setStep("confirm")}>Review</M3Button>
        )}
        {offered && step === "confirm" && (
          <>
            <M3Button emphasis="filled" disabled={busy} onClick={() => void confirm()}>{busy ? "Recording…" : "Confirm suppression"}</M3Button>
            <M3Button emphasis="text" disabled={busy} onClick={() => setStep("form")}>Back</M3Button>
          </>
        )}
        <M3Button emphasis="outlined" disabled={busy} onClick={onCancel}>Cancel</M3Button>
      </Stack>
    </Stack>
  );
}

/**
 * The templates of one catalog version (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3 "Reclassify"; `GET
 * /api/v2/config/log-detection/catalogs/{version}/templates`, `POST .../catalogs/{version}/reclassify` with the template id in the body; CLI `log-templates-draft`,
 * `log-template-reclassify`). A DRAFT version lets a Security Admin change one template's S weight or class with a reason; a FROZEN
 * version is read-only and shows the reason of the last reclassification. Vocabulary form only, never a log line. A change
 * takes effect only through the freeze, whose diff and digest then carry it.
 */
export function LogCatalogTemplatesSection({
  version,
  state,
  canReclassify,
  onReclassified,
}: {
  readonly version: string;
  readonly state: string;
  /** A Security Admin session (never the aiview persona): offers Reclassify (DRAFT only) and Suppress for the cohort (every version). */
  readonly canReclassify: boolean;
  readonly onReclassified?: () => void;
}) {
  const [text, setText] = useState("");
  const [applied, setApplied] = useState("");
  const [view, setView] = useState<LogCatalogTemplatesAnswer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [suppressing, setSuppressing] = useState<string | null>(null);
  const [suppressNotice, setSuppressNotice] = useState<string | null>(null);
  const seqRef = useRef(0);

  const load = useCallback((filterText: string) => {
    const seq = ++seqRef.current;
    setBusy(true);
    setError(null);
    listLogCatalogTemplates(version, filterText.trim() ? { q: filterText.trim() } : {})
      .then((answer) => { if (seqRef.current === seq) setView(answer); })
      .catch((err) => { if (seqRef.current === seq) { setView(null); setError(problemsOf(err)); } })
      .finally(() => { if (seqRef.current === seq) setBusy(false); });
  }, [version]);

  useEffect(() => {
    setText("");
    setApplied("");
    setEditing(null);
    setNotice(null);
    setSuppressing(null);
    setSuppressNotice(null);
    load("");
    return () => { seqRef.current += 1; };
  }, [version, load]);

  const draft = state === "DRAFT";

  return (
    <Box data-testid="catalog-templates-section" sx={{ pt: 1.5, borderTop: 1, borderColor: "divider" }}>
      <Stack spacing={1.25}>
        <Typography variant="subtitle2" sx={{ fontWeight: 650 }}>Templates</Typography>
        <Typography variant="caption" color="text.secondary">
          {draft && canReclassify
            ? "Vocabulary form only. Reclassify lowers or raises one template's S weight or class in this DRAFT; the change is recorded with your reason and takes effect when the version is frozen."
            : "Vocabulary form only. A frozen version is read-only; the reason of the last reclassification is shown on the template."}
          {canReclassify ? " Suppress for the cohort holds the template's findings for every device of one vendor and log source; it does not edit the catalog." : ""}
        </Typography>
        <Typography variant="caption" color="text.secondary" data-testid="templates-figures-note">
          Lines / day = lines divided by usable days, both summed over the devices that have the template (device-days of the
          catalog's training window). Chronic = present on at least 80 % of at least 7 usable days, counted over those devices.
          Suppressed = active suppressions on the template or its marker. "not measured" means it could not be read, never zero.
        </Typography>
        <Stack
          component="form"
          direction="row"
          spacing={1}
          alignItems="center"
          onSubmit={(e: React.FormEvent) => { e.preventDefault(); setApplied(text); load(text); }}
        >
          <TextField
            label="Filter templates"
            size="small"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="part of the template text or id"
            sx={{ width: { sm: 320 } }}
          />
          <M3Button emphasis="outlined" onClick={() => { setApplied(text); load(text); }}>Search</M3Button>
        </Stack>
        {notice && <Typography role="status" variant="body2" data-testid="reclassify-notice">{notice}</Typography>}
        {suppressNotice && <Typography role="status" variant="body2" data-testid="suppress-notice">{suppressNotice}</Typography>}
        {busy && <Typography variant="body2" color="text.secondary" role="status">Reading templates…</Typography>}
        {error && <StatePanel variant="error" announce="status" title="Templates could not be read" body={error.message} code={error.code} />}
        {!busy && !error && view && (
          <>
            <Typography variant="caption" color="text.secondary" data-testid="templates-count">
              {`${view.shown} templates shown of ${view.matching} matching${applied.trim() ? ` "${applied.trim()}"` : ""}${view.more > 0 ? ` · +${view.more} more (narrow the filter)` : ""}`}
            </Typography>
            {view.templates.length === 0 && (
              <Typography variant="body2" color="text.secondary" data-testid="templates-empty">
                No template matches this filter in {version}.
              </Typography>
            )}
            {view.templates.map((t) => (
              <Box
                key={t.template_id}
                data-testid={`template-row-${t.template_id}`}
                sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1, bgcolor: m3.scLowest }}
              >
                <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                  <Typography sx={{ fontFamily: MONO, fontSize: 12, fontWeight: 700 }}>{t.template_id}</Typography>
                  <StatusChip tone="neutral" dense label={sourceLabel(t.source_key)} />
                  <StatusChip tone={t.template_class === "MARKER" ? "warn" : "neutral"} dense label={t.template_class} />
                  <Typography variant="caption">{`S ${t.s_weight}`}</Typography>
                  <Typography variant="caption" color="text.secondary">{`${prevalenceText(t)} · ${t.line_count} lines · ${t.provenance}`}</Typography>
                  {t.marker_id && <Typography variant="caption" sx={{ fontFamily: MONO }}>{`marker ${t.marker_id}`}</Typography>}
                  {t.reclassified && <StatusChip tone="warn" dense label="reclassified" />}
                  {draft && canReclassify && (
                    <M3Button emphasis="outlined" onClick={() => { setNotice(null); setEditing(editing === t.template_id ? null : t.template_id); }}>
                      {editing === t.template_id ? "Close" : "Reclassify"}
                    </M3Button>
                  )}
                  {canReclassify && (
                    <M3Button emphasis="outlined" onClick={() => { setSuppressNotice(null); setSuppressing(suppressing === t.template_id ? null : t.template_id); }}>
                      {suppressing === t.template_id ? "Close suppression" : "Suppress for the cohort"}
                    </M3Button>
                  )}
                </Stack>
                <Typography variant="caption" sx={{ display: "block", fontFamily: MONO, color: m3.onSurfaceVar, mt: 0.5, overflowWrap: "anywhere" }}>
                  {t.template_text}
                </Typography>
                <Stack direction="row" spacing={2} alignItems="flex-start" flexWrap="wrap" useFlexGap sx={{ mt: 0.5 }}>
                  <Figure label="Lines / day" id={`template-lines-per-day-${t.template_id}`} value={linesPerDayText(t)} />
                  <Figure label="Chronic" id={`template-chronic-${t.template_id}`} value={chronicText(t)} />
                  <Box data-testid={`template-suppressed-${t.template_id}`}>
                    <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>Suppressed</Typography>
                    <StatusChip
                      tone={t.suppressions_state === "OK" && (t.active_suppressions ?? 0) > 0 ? "warn" : "neutral"}
                      dense
                      label={t.suppressions_state === "OK" ? `${suppressedText(t)} active` : NOT_MEASURED}
                    />
                  </Box>
                  <Box data-testid={`template-linked-cards-${t.template_id}`} sx={{ minWidth: 160 }}>
                    <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                      Feeds cards (scenario cards derived from this template's marker)
                    </Typography>
                    <Typography
                      variant="body2"
                      color={Array.isArray(t.linked_cards) && t.linked_cards.length > 0 ? undefined : "text.secondary"}
                      sx={{ fontWeight: Array.isArray(t.linked_cards) && t.linked_cards.length > 0 ? 600 : 400 }}
                    >
                      {linkedCardsText(t)}
                    </Typography>
                  </Box>
                </Stack>
                <Box data-testid={`template-example-${t.template_id}`} sx={{ mt: 0.5 }}>
                  <LogCatalogTemplateExample templateId={t.template_id} />
                </Box>
                {t.reclassified && t.reclassified_reason && (
                  <Typography variant="caption" sx={{ display: "block", mt: 0.25 }} data-testid={`template-reason-${t.template_id}`}>
                    {`Last reclassification: ${t.reclassified_reason}`}
                  </Typography>
                )}
                {canReclassify && suppressing === t.template_id && (
                  <CohortSuppressForm
                    template={t}
                    onCancel={() => setSuppressing(null)}
                    onDone={(done) => {
                      setSuppressing(null);
                      setSuppressNotice(done);
                      load(applied);
                    }}
                  />
                )}
                {draft && canReclassify && editing === t.template_id && (
                  <ReclassifyForm
                    version={version}
                    template={t}
                    onCancel={() => setEditing(null)}
                    onDone={(done) => {
                      setEditing(null);
                      setNotice(done);
                      load(applied);
                      onReclassified?.();
                    }}
                  />
                )}
              </Box>
            ))}
          </>
        )}
      </Stack>
    </Box>
  );
}
