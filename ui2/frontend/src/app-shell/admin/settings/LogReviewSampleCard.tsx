import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Skeleton from "@mui/material/Skeleton";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/adminApi";
import { LogFindingCards } from "../../../shared-domain/LogFindingCards";
import { logFindingSeverityTone as severityTone } from "../../../ui-kit/presenters";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { MONO, m3 } from "../../../theme/m3Theme";
import {
  LABEL_WORDS, drawReviewSample, getReviewFinding, getReviewSample, getReviewSampleResult, labelReviewItem, listReviewSamples,
  type ReviewFindingDetail, type ReviewGroupResult, type ReviewLabel, type ReviewSampleAnswer, type ReviewSampleItem,
  type ReviewSampleListAnswer, type ReviewSampleResultAnswer, type ReviewSampleSummary,
} from "./logReviewSampleApi";
import {
  LABEL_HELP, LABEL_TONE, STRATUM_WORDS, TARGET_TONE, labellerWord, nextUnlabelled, periodWord, shareWord, targetReasonWord,
} from "./logReviewSampleModel";

const ROLES_LINE = "Security Admin draws a sample; Security Admin and Operation Admin label it; the aiview persona only reads it. "
  + "Each labeller is the signed-in account, and labels are words only.";
const INDEPENDENCE_LINE = "Label independently: the other labeller's label shows only after you have labelled that item.";

function errorOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

function ResultGroup({ group, title }: { readonly group: ReviewGroupResult; readonly title: string }) {
  return (
    <Box data-testid={`review-result-${group.ref}`} sx={{ overflowX: "auto" }}>
      <Typography sx={{ fontWeight: 650, fontSize: 14, mb: 0.5 }}>{title}</Typography>
      <Table size="small" aria-label={`${title} figures`}>
        <TableHead>
          <TableRow>
            <TableCell>Counted on</TableCell>
            <TableCell align="right">Labelled</TableCell>
            <TableCell align="right">ACTIONABLE</TableCell>
            <TableCell align="right">INFORMATIVE</TableCell>
            <TableCell align="right">NOISE</TableCell>
            <TableCell align="right">CANNOT_TELL</TableCell>
            <TableCell>Precision proxy</TableCell>
            <TableCell>Actionable share</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          <TableRow data-testid={`review-result-${group.ref}-all`}>
            <TableCell title={group.precision_proxy.counts}>all severities</TableCell>
            <TableCell align="right">{group.labelled}</TableCell>
            <TableCell align="right">{group.per_label.ACTIONABLE}</TableCell>
            <TableCell align="right">{group.per_label.INFORMATIVE}</TableCell>
            <TableCell align="right">{group.per_label.NOISE}</TableCell>
            <TableCell align="right">{group.per_label.CANNOT_TELL}</TableCell>
            <TableCell data-testid="review-precision" title={group.precision_proxy.counts}>{shareWord(group.precision_proxy)}</TableCell>
            <TableCell>-</TableCell>
          </TableRow>
          {group.by_severity.map((s) => (
            <TableRow key={s.severity} data-testid={`review-result-${group.ref}-${s.severity}`}>
              <TableCell><StatusChip tone={severityTone(s.severity as never)} label={s.severity} dense /> <Box component="span" sx={{ color: m3.onSurfaceVar }}>{`${s.items} items`}</Box></TableCell>
              <TableCell align="right">{s.labelled}</TableCell>
              <TableCell align="right">{s.per_label.ACTIONABLE}</TableCell>
              <TableCell align="right">{s.per_label.INFORMATIVE}</TableCell>
              <TableCell align="right">{s.per_label.NOISE}</TableCell>
              <TableCell align="right">{s.per_label.CANNOT_TELL}</TableCell>
              <TableCell data-testid="review-useful-share" title={s.useful_share.counts}>{`useful ${shareWord(s.useful_share)}`}</TableCell>
              <TableCell data-testid="review-actionable-share" title={s.actionable_share.counts}>{shareWord(s.actionable_share)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Box>
  );
}

function ResultView({ result }: { readonly result: ReviewSampleResultAnswer }) {
  return (
    <Stack spacing={1.5} data-testid="review-result">
      <Typography variant="body2" data-testid="review-result-counts" sx={{ color: m3.onSurfaceVar }}>{result.counts}</Typography>
      {result.labelling_state !== "COMPLETE" && (
        <Typography variant="body2" data-testid="review-result-incomplete" sx={{ fontWeight: 600 }}>
          {result.labelling_state === "NOT_STARTED"
            ? "Nobody has labelled yet: every figure below is UNKNOWN or NOT_EVALUABLE."
            : "Labelling is not finished: the figures below count only the labels given so far."}
        </Typography>
      )}
      <ResultGroup group={result.together} title="Both labellers together" />
      {result.per_labeller.map((g) => (
        <ResultGroup key={g.ref} group={g} title={labellerWord(g.ref, g.ref === result.your_ref)} />
      ))}
      <Box data-testid="review-agreement">
        <Typography sx={{ fontWeight: 650, fontSize: 14 }}>Labeller agreement</Typography>
        <Typography variant="body2" title={result.agreement.counts}>
          {`${shareWord(result.agreement)} · items both labelled: ${result.agreement.items_both_labelled}`}
          {result.agreement.reason ? ` · ${targetReasonWord(result.agreement.reason)}` : ""}
        </Typography>
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{result.agreement.counts}</Typography>
      </Box>
      <Box data-testid="review-targets">
        <Typography sx={{ fontWeight: 650, fontSize: 14 }}>Targets (PROVISIONAL, design 6.2 item 6)</Typography>
        <Stack spacing={0.75} sx={{ mt: 0.5 }}>
          {result.targets.map((t) => (
            <Stack key={t.id} direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid={`review-target-${t.id}`}>
              <StatusChip tone={TARGET_TONE[t.status]} label={t.status} dense />
              <Typography variant="body2">{t.target}</Typography>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} title={t.observed.counts}>
                {`observed ${shareWord(t.observed)}`}{t.reason ? ` · ${targetReasonWord(t.reason)}` : ""}
              </Typography>
            </Stack>
          ))}
        </Stack>
      </Box>
    </Stack>
  );
}

function ItemPanel({ sampleId, item, mayLabel, busy, onLabel, onNext }: {
  readonly sampleId: string;
  readonly item: ReviewSampleItem;
  readonly mayLabel: boolean;
  readonly busy: boolean;
  readonly onLabel: (label: ReviewLabel) => void;
  readonly onNext: () => void;
}) {
  const [detail, setDetail] = useState<ReviewFindingDetail | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    setDetail(null);
    setFailure(null);
    if (item.finding_state !== "STORED") return undefined;
    getReviewFinding(item.finding_id)
      .then((d) => { if (live) setDetail(d); })
      .catch((err) => { if (live) setFailure(errorOf(err).message); });
    return () => { live = false; };
  }, [sampleId, item.finding_id, item.finding_state]);

  const f = item.finding;
  return (
    <Box data-testid="review-item-panel" data-finding={item.finding_id} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.5 }}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ fontWeight: 650, fontSize: 14 }}>{`${STRATUM_WORDS[item.stratum]} · rank ${item.rank_in_stratum}`}</Typography>
          {f && <StatusChip tone={severityTone(f.severity)} label={f.severity} dense />}
          <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurfaceVar }}>{item.finding_id}</Typography>
        </Stack>
        {!f && <Typography data-testid="review-item-not-stored" variant="body2">This finding is no longer stored (the retention pass removed it), so it cannot be read or labelled again.</Typography>}
        {f && (
          <Typography variant="body2" data-testid="review-item-summary">
            {`layer ${f.layer} · ${f.rule_id} · ${f.kind} · ${f.marker_id} · ${f.source_key} · device ${f.device_id} · day ${f.window_day} · ${f.provenance}`}
          </Typography>
        )}
        {failure && <Typography variant="body2" data-testid="review-item-failure">{`The finding detail could not be read: ${failure}`}</Typography>}
        {f && !detail && !failure && <Skeleton variant="rounded" height={48} />}
        {detail && <LogFindingCards cards={detail.cards ?? []} complete={detail.cards_complete} />}
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="review-item-state">
          <Typography variant="body2">Your label:</Typography>
          {item.my_label ? <StatusChip tone={LABEL_TONE[item.my_label]} label={item.my_label} dense /> : <Typography variant="body2">not labelled</Typography>}
          {item.i_labelled && (
            <>
              <Typography variant="body2">Other labeller:</Typography>
              {item.other_label ? <StatusChip tone={LABEL_TONE[item.other_label]} label={item.other_label} dense /> : <Typography variant="body2">has not labelled this item</Typography>}
            </>
          )}
          {!item.i_labelled && (
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`labellers who labelled it: ${item.labelled_by_count}`}</Typography>
          )}
        </Stack>
        {mayLabel && f && (
          <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap data-testid="review-label-buttons">
            {LABEL_WORDS.map((w) => (
              <Box key={w} title={LABEL_HELP[w]}>
                <M3Button emphasis={item.my_label === w ? "filled" : "outlined"} disabled={busy} onClick={() => onLabel(w)}>{w}</M3Button>
              </Box>
            ))}
            <M3Button emphasis="text" onClick={onNext}>Next unlabelled</M3Button>
          </Stack>
        )}
        {!mayLabel && <Typography variant="caption" data-testid="review-cannot-label" sx={{ color: m3.onSurfaceVar }}>This session reads the sample and cannot label it.</Typography>}
      </Stack>
    </Box>
  );
}

function SampleView({ sampleId, onClose }: { readonly sampleId: string; readonly onClose: () => void }) {
  const [answer, setAnswer] = useState<ReviewSampleAnswer | null>(null);
  const [result, setResult] = useState<ReviewSampleResultAnswer | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const seqRef = useRef(0);

  const load = useCallback((keepSelection: boolean) => {
    const seq = ++seqRef.current;
    getReviewSample(sampleId)
      .then((res) => {
        if (seqRef.current !== seq) return;
        setAnswer(res);
        setError(null);
        if (!keepSelection) setSelected(null);
      })
      .catch((err) => { if (seqRef.current === seq) setError(errorOf(err)); });
  }, [sampleId]);

  useEffect(() => {
    setResult(null);
    load(false);
    return () => { seqRef.current += 1; };
  }, [load]);

  const label = (item: ReviewSampleItem, word: ReviewLabel) => {
    setBusy(true);
    labelReviewItem(sampleId, item.finding_id, word)
      .then(() => { setError(null); load(true); if (result) showResult(); })
      .catch((err) => setError(errorOf(err)))
      .finally(() => setBusy(false));
  };

  const showResult = () => {
    getReviewSampleResult(sampleId)
      .then((r) => { setResult(r); setError(null); })
      .catch((err) => setError(errorOf(err)));
  };

  if (!answer) {
    return error
      ? <StatePanel variant="error" title="Review sample" body={error.message} code={error.code ?? undefined} />
      : <Skeleton variant="rounded" height={96} />;
  }
  const sample = answer.sample;
  const you = answer.labellers.find((l) => l.is_you);
  const chosen = answer.items.find((i) => i.finding_id === selected) ?? null;
  const unfinished = Boolean(you && you.labelled < you.of);
  return (
    <Stack spacing={1.5} data-testid="review-sample-view">
      <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between" flexWrap="wrap" useFlexGap>
        <Typography sx={{ fontWeight: 650 }}>{`Sample ${sample.sample_id.slice(0, 8)} · ${periodWord(sample.period_from, sample.period_to)}`}</Typography>
        <M3Button emphasis="text" onClick={onClose}>Close sample</M3Button>
      </Stack>
      <Typography variant="body2" data-testid="review-sample-facts">
        {`Seed ${sample.seed} · ${sample.item_count} items from a pool of ${sample.pool_size} findings (${sample.pool_counts}) · drawn `}
        <Timestamp at={sample.created_at} age={false} />
      </Typography>
      <Typography variant="caption" data-testid="review-ordering-key" sx={{ color: m3.onSurfaceVar }}>{`Ordering key: ${sample.ordering_rule_note}`}</Typography>
      {sample.drawn && (
        <Typography variant="caption" data-testid="review-strata" sx={{ color: m3.onSurfaceVar }}>
          {(Object.keys(STRATUM_WORDS) as (keyof typeof STRATUM_WORDS)[]).map((s) => `${STRATUM_WORDS[s]}: ${sample.drawn?.[s] ?? 0} of ${sample.asked[s]}`).join(" · ")}
        </Typography>
      )}
      {sample.shortfall_note && <Typography variant="body2" data-testid="review-shortfall" sx={{ fontWeight: 600 }}>{sample.shortfall_note}</Typography>}
      <Stack spacing={0.25} data-testid="review-progress">
        {answer.labellers.length === 0 && <Typography variant="body2">{`0 of ${sample.item_count} labelled by anyone yet`}</Typography>}
        {answer.labellers.map((l) => (
          <Typography key={l.ref} variant="body2" data-testid={`review-progress-${l.ref}`}>{`${labellerWord(l.ref, l.is_you)}: ${l.progress}`}</Typography>
        ))}
        {answer.may_label && !you && <Typography variant="body2">{`You: 0 of ${sample.item_count} labelled`}</Typography>}
      </Stack>
      {answer.may_label && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{INDEPENDENCE_LINE}</Typography>}
      {error && <Typography variant="body2" role="alert" data-testid="review-error">{error.code ? `${error.code}: ${error.message}` : error.message}</Typography>}

      <Box sx={{ maxHeight: 360, overflow: "auto" }}>
        <Table size="small" stickyHeader aria-label="Review sample items">
          <TableHead>
            <TableRow>
              <TableCell>Stratum</TableCell>
              <TableCell align="right">Rank</TableCell>
              <TableCell>Severity</TableCell>
              <TableCell>Layer</TableCell>
              <TableCell>Rule</TableCell>
              <TableCell>Day</TableCell>
              <TableCell>Your label</TableCell>
              <TableCell align="right">Labelled by</TableCell>
              <TableCell />
            </TableRow>
          </TableHead>
          <TableBody>
            {answer.items.map((i) => (
              <TableRow key={i.finding_id} hover selected={i.finding_id === selected} data-testid="review-item-row" data-finding={i.finding_id}>
                <TableCell>{STRATUM_WORDS[i.stratum]}</TableCell>
                <TableCell align="right">{i.rank_in_stratum}</TableCell>
                <TableCell>{i.finding ? <StatusChip tone={severityTone(i.finding.severity)} label={i.finding.severity} dense /> : "-"}</TableCell>
                <TableCell>{i.finding?.layer ?? "-"}</TableCell>
                <TableCell sx={{ fontFamily: MONO, fontSize: 12 }}>{i.finding ? i.finding.marker_id : "no longer stored"}</TableCell>
                <TableCell>{i.finding?.window_day ?? "-"}</TableCell>
                <TableCell>{i.my_label ?? "-"}</TableCell>
                <TableCell align="right">{`${i.labelled_by_count} of 2`}</TableCell>
                <TableCell><M3Button emphasis="text" onClick={() => setSelected(i.finding_id)}>{answer.may_label ? "Open" : "View"}</M3Button></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>

      {chosen && (
        <ItemPanel sampleId={sampleId} item={chosen} mayLabel={answer.may_label} busy={busy}
          onLabel={(w) => label(chosen, w)} onNext={() => setSelected(nextUnlabelled(answer.items, chosen.finding_id))} />
      )}

      <Stack spacing={1}>
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <M3Button emphasis="tonal" onClick={showResult}>{result ? "Refresh result" : "Show result"}</M3Button>
          {unfinished && (
            <Typography variant="caption" data-testid="review-independence-warning" sx={{ color: m3.onSurfaceVar }}>
              {`You have labelled ${you?.labelled} of ${you?.of}. The result shows the other labeller's counts: finish labelling first to keep your labels independent.`}
            </Typography>
          )}
        </Stack>
        {result && <ResultView result={result} />}
      </Stack>
    </Stack>
  );
}

/**
 * The review sample on the "Log detection phases" screen (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 6.2 items 5 and 6):
 * draw the stratified sample of one closed period, label it as one of two independent labellers (four words, the signed-in
 * account is the labeller), and read the precision proxy, the actionable share per severity, the labeller agreement and the
 * PROVISIONAL targets as MET, NOT_MET or NOT_EVALUABLE. The findings are shown through the same masked cards as everywhere
 * else; no log line is stored or shown here. Every figure is the server's and says what it counts; UNKNOWN stays UNKNOWN.
 * There is no polling: the lists are read on mount and after an action.
 */
export function LogReviewSampleCard() {
  const [list, setList] = useState<ReviewSampleListAnswer | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(true);
  const [open, setOpen] = useState<string | null>(null);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [seed, setSeed] = useState("");
  const [drawing, setDrawing] = useState(false);
  const seqRef = useRef(0);

  const load = useCallback(() => {
    const seq = ++seqRef.current;
    setBusy(true);
    listReviewSamples()
      .then((res) => { if (seqRef.current === seq) { setRestricted(false); setList(res); setError(null); } })
      .catch((err) => {
        if (seqRef.current !== seq) return;
        if (isRestricted(err)) { setRestricted(true); return; }
        setRestricted(false);
        setError(errorOf(err));
      })
      .finally(() => { if (seqRef.current === seq) setBusy(false); });
  }, []);

  useEffect(() => {
    load();
    return () => { seqRef.current += 1; };
  }, [load]);

  const seedNumber = seed.trim() === "" ? undefined : Number(seed);
  const seedInvalid = seedNumber !== undefined && (!Number.isSafeInteger(seedNumber) || seedNumber < 0);
  const periodInvalid = (from === "") !== (to === "");

  const draw = () => {
    setDrawing(true);
    drawReviewSample({
      ...(from && to ? { period_from: from, period_to: to } : {}),
      ...(seedNumber !== undefined ? { seed: seedNumber } : {}),
    })
      .then((res) => { setError(null); setOpen(res.sample.sample_id); load(); })
      .catch((err) => setError(errorOf(err)))
      .finally(() => setDrawing(false));
  };

  if (restricted) return <RestrictedPanel area="Review sample" role="Operator" />;

  return (
    <Card variant="outlined" data-testid="log-review-sample-card">
      <CardContent>
        <Stack spacing={2}>
          <Stack direction="row" spacing={1} alignItems="center" justifyContent="space-between" flexWrap="wrap" useFlexGap>
            <Box>
              <Typography variant="h6" component="h3">Review sample</Typography>
              <Typography variant="body2" color="text.secondary">
                A stratified sample of 100 findings of one closed period (40 from the top score decile, 40 uniformly at random, 20 from the
                bottom half; suppressed findings are not drawn), labelled independently by two labellers. The precision proxy and the targets
                are PROVISIONAL (design 6.2 items 5 and 6).
              </Typography>
            </Box>
            <M3Button emphasis="text" onClick={load} disabled={busy}>Refresh</M3Button>
          </Stack>
          <Typography variant="caption" data-testid="review-roles" sx={{ color: m3.onSurfaceVar }}>{ROLES_LINE}</Typography>
          {busy && !list && <Skeleton variant="rounded" height={64} />}
          {error && <Typography variant="body2" role="alert" data-testid="review-card-error">{error.code ? `${error.code}: ${error.message}` : error.message}</Typography>}

          {list && (
            <Stack spacing={1} data-testid="review-draw">
              {list.may_draw ? (
                <>
                  <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <TextField size="small" type="date" label="Period from" value={from} onChange={(e) => setFrom(e.target.value)}
                      InputLabelProps={{ shrink: true }} />
                    <TextField size="small" type="date" label="Period to" value={to} onChange={(e) => setTo(e.target.value)}
                      InputLabelProps={{ shrink: true }} />
                    <TextField size="small" label="Seed (optional)" value={seed} onChange={(e) => setSeed(e.target.value)} error={seedInvalid}
                      sx={{ width: 160 }} />
                    <M3Button emphasis="filled" disabled={drawing || seedInvalid || periodInvalid} onClick={draw}>Draw sample</M3Button>
                  </Stack>
                  <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                    {periodInvalid
                      ? "Give both dates, or neither."
                      : "Leave the dates empty for the 28 days that end yesterday. The same findings and seed give the same sample; the period must be closed (it ends yesterday or earlier)."}
                    {seedInvalid ? " The seed is a whole number, 0 or more." : ""}
                  </Typography>
                </>
              ) : (
                <Typography variant="body2" data-testid="review-cannot-draw">Drawing a sample needs the Security Admin role; this session can read and, with the Operation Admin role, label.</Typography>
              )}
            </Stack>
          )}

          {list && list.samples.length === 0 && (
            <Typography variant="body2" data-testid="review-empty">No review sample has been drawn yet.</Typography>
          )}
          {list && list.samples.length > 0 && (
            <Box sx={{ overflowX: "auto" }}>
              <Table size="small" aria-label="Review samples">
                <TableHead>
                  <TableRow>
                    <TableCell>Drawn</TableCell>
                    <TableCell>Period</TableCell>
                    <TableCell align="right">Items</TableCell>
                    <TableCell align="right">Pool</TableCell>
                    <TableCell>Shortfall</TableCell>
                    <TableCell />
                  </TableRow>
                </TableHead>
                <TableBody>
                  {list.samples.map((s: ReviewSampleSummary) => (
                    <TableRow key={s.sample_id} hover selected={s.sample_id === open} data-testid="review-sample-row" data-sample={s.sample_id}>
                      <TableCell><Timestamp at={s.created_at} age={false} /></TableCell>
                      <TableCell>{periodWord(s.period_from, s.period_to)}</TableCell>
                      <TableCell align="right">{s.item_count}</TableCell>
                      <TableCell align="right">{s.pool_size}</TableCell>
                      <TableCell>{s.shortfall_note ? "yes, see sample" : "none"}</TableCell>
                      <TableCell><M3Button emphasis="text" onClick={() => setOpen(s.sample_id)}>Open</M3Button></TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Box>
          )}

          {open && <SampleView sampleId={open} onClose={() => setOpen(null)} />}
        </Stack>
      </CardContent>
    </Card>
  );
}
