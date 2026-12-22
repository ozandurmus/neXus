import { useState } from "react";
import {
  Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip, Link, Stack, Table, TableBody, TableCell,
  TableHead, TableRow, Typography,
} from "@mui/material";
import { downloadPolicyRuleOrdering, fetchPolicyRuleOrdering, type PolicyRuleOrderingResult } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { policyFailureText, SnapshotFreshnessChip } from "./PolicyRuleViewer";
import {
  BLOCKER_LABEL, CATEGORY_LABEL, RULE_ORDERING_HEADING, RULE_ORDERING_INTRO, RESULT_LABEL,
  blockedHeadline, exclusionSummary, formatDelta, formatHits, recHeadline, resultTone, ruleOrderingFileName,
} from "./policyRuleOrderingModel";

/**
 * Policy Insights cleanup step 6 (Flow 12, Q33): read-only rule-ordering recommendations combining collected hit counts,
 * cited official vendor guidance, and I7 crossed-rule equivalence checks. Zero mutation stages; no automatic reorder.
 */
export function RuleOrderingResultView({ result, onDownload, busy }: {
  result: PolicyRuleOrderingResult;
  onDownload: () => void;
  busy: boolean;
}) {
  if (!result.supported) {
    return (
      <Alert severity="info" role="status">
        Rule-ordering recommendations are not supported for vendor {result.vendor || "UNKNOWN"}; no check was run.
      </Alert>
    );
  }
  if (!result.snapshotComplete) {
    return (
      <Alert severity="warning" role="status">
        The stored snapshot is incomplete; rule-ordering recommendations are withheld rather than guessed.
      </Alert>
    );
  }
  const c = result.counts;
  return (
    <Stack gap={1.5} data-rule-ordering-result>
      <Alert severity="info" role="status">{result.disclaimer}</Alert>
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
          {c.recommended} recommended ({c.safe} SAFE, {c.safeInspectionChanges} inspection changes) · {c.blocked} blocked ·
          evidence collected {formatStamp(result.collectedAt)}.
        </Typography>
        <SnapshotFreshnessChip at={result.collectedAt} now={new Date()} />
      </Stack>

      <Box>
        <Typography variant="subtitle2" component="h4" sx={{ mb: 0.5 }}>
          Recommended moves ({c.recommended})
        </Typography>
        {result.recommendations.length === 0 ? (
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            No verdict-safe upward moves were found in the current stored order.
          </Typography>
        ) : (
          <Box sx={{ overflowX: "auto" }}>
            <Table size="small" aria-label="Recommended rule moves">
              <TableHead>
                <TableRow>
                  <TableCell>Move</TableCell>
                  <TableCell>Category</TableCell>
                  <TableCell>Proof</TableCell>
                  <TableCell align="right">Rule hits</TableCell>
                  <TableCell align="right">Target hits</TableCell>
                  <TableCell align="right">Delta</TableCell>
                  <TableCell>Citations</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {result.recommendations.map(rec => (
                  <TableRow key={`${rec.category}-${rec.ruleId}-${rec.targetRuleId}`}>
                    <TableCell>{recHeadline(rec)}</TableCell>
                    <TableCell>{CATEGORY_LABEL[rec.category] ?? rec.category}</TableCell>
                    <TableCell>
                      <Chip
                        size="small"
                        color={resultTone(rec.result)}
                        variant={resultTone(rec.result) === "default" ? "outlined" : "filled"}
                        label={RESULT_LABEL[rec.result] ?? rec.result}
                      />
                    </TableCell>
                    <TableCell align="right">{formatHits(rec.ruleHits)}</TableCell>
                    <TableCell align="right">{formatHits(rec.targetHits)}</TableCell>
                    <TableCell align="right">{formatDelta(rec.hitDelta)}</TableCell>
                    <TableCell>{rec.citationIds.join(", ")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {result.moreRecommendations > 0 && (
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                +{result.moreRecommendations} more recommended moves not listed.
              </Typography>
            )}
          </Box>
        )}
      </Box>

      {result.blocked.length > 0 && (
        <Box>
          <Typography variant="subtitle2" component="h4" sx={{ mb: 0.5 }}>
            Blocked candidates ({c.blocked})
          </Typography>
          <Box component="ul" aria-label="Blocked rule-ordering candidates" sx={{ m: 0, pl: 2.5, fontSize: 13 }}>
            {result.blocked.map(item => (
              <li key={`${item.category}-${item.ruleId}-${item.targetRuleId}`}>
                {blockedHeadline(item)} — {BLOCKER_LABEL[item.blocker] ?? item.blocker} ({item.citationIds.join(", ")})
              </li>
            ))}
            {result.moreBlocked > 0 && <li>+{result.moreBlocked} more</li>}
          </Box>
        </Box>
      )}

      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        {exclusionSummary(c)}
      </Typography>

      {result.caveats.length > 0 && (
        <Box>
          <Typography variant="caption" sx={{ fontWeight: 700 }}>Vendor caveats and UNKNOWNs</Typography>
          <Box component="ul" aria-label="Vendor caveats" sx={{ m: 0, pl: 2.5, fontSize: 12, color: m3.onSurfaceVar }}>
            {result.caveats.map(text => <li key={text}>{text}</li>)}
          </Box>
        </Box>
      )}

      {result.vendorCitations.length > 0 && (
        <Box>
          <Typography variant="caption" sx={{ fontWeight: 700 }}>Vendor documentation cited</Typography>
          <Box component="ul" aria-label="Vendor documentation" sx={{ m: 0, pl: 2.5, fontSize: 12 }}>
            {result.vendorCitations.map(citation => (
              <li key={citation.id}>
                {citation.id}: <Link href={citation.url} target="_blank" rel="noreferrer">{citation.title}</Link>
              </li>
            ))}
          </Box>
        </Box>
      )}

      <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
        <Button size="small" variant="outlined" disabled={busy} onClick={onDownload} sx={{ textTransform: "none" }}>
          Download POL-01 rule-ordering report (CSV)
        </Button>
        {result.digest && (
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>
            SHA-256: {result.digest}
          </Typography>
        )}
      </Stack>
    </Stack>
  );
}

export function PolicyRuleOrderingPanel({ policy }: { policy: string }) {
  const [result, setResult] = useState<PolicyRuleOrderingResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const load = async () => {
    setBusy(true);
    setFailure(null);
    try {
      setResult((await fetchPolicyRuleOrdering(policy)).ruleOrdering);
    } catch (error) {
      setResult(null);
      setFailure(policyFailureText(error, "Rule-ordering recommendations could not be loaded"));
    } finally {
      setBusy(false);
    }
  };

  const download = async () => {
    setBusy(true);
    setFailure(null);
    try {
      const url = URL.createObjectURL(await downloadPolicyRuleOrdering(policy));
      const a = document.createElement("a");
      a.href = url;
      a.download = ruleOrderingFileName();
      a.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      setFailure(policyFailureText(error, "Rule-ordering report could not be downloaded"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Accordion sx={{ mt: 2, border: `1px solid ${m3.outlineVar}` }} disableGutters data-rule-ordering-panel>
      <AccordionSummary>
        <Typography variant="subtitle2">{RULE_ORDERING_HEADING}</Typography>
      </AccordionSummary>
      <AccordionDetails>
        <Stack gap={1.5}>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{RULE_ORDERING_INTRO}</Typography>
          <Box>
            <Button size="small" variant="contained" disabled={busy} onClick={load} sx={{ textTransform: "none" }}>
              {busy ? "Evaluating…" : result ? "Refresh ordering recommendations" : "Evaluate rule ordering"}
            </Button>
          </Box>
          {failure && <Alert severity="error">{failure}</Alert>}
          {result && <RuleOrderingResultView result={result} onDownload={download} busy={busy} />}
        </Stack>
      </AccordionDetails>
    </Accordion>
  );
}
