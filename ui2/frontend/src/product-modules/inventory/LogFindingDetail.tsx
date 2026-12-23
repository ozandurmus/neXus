import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { LogFinding } from "../../auth/adminApi";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { PLANE_OPERATIONS } from "../../app-shell/actionAccess";
import { MONO, m3 } from "../../theme/m3Theme";
import { LogFindingAcknowledgeDialog } from "./LogFindingAcknowledgeDialog";
import { LogFindingEvidenceLines } from "./LogFindingEvidenceLines";
import { LogFindingPeerLine } from "./LogFindingPeerLine";
import { RevokeControl, SuppressControl } from "./LogSuppressionControls";
import { FINDING_TIMES_HINT, findingTimeLine } from "./logFindingTimes";
import {
  acknowledgementLine, acknowledgementNote, expectedWindowReason, findingCounts, findingHistoryLabel, findingTitle, labelWord, layerBKindWord,
  layerBKinds, layerBStatsLine, scoreLine, severityRuleWord, suppressionLine, suppressionNotOffered, versionsLine,
} from "./logFindingsModel";

/**
 * One occurrence of a finding, opened from its table row (PO 2026-12-23): what it counted, its review state, the masked
 * evidence lines, the peer member and the two actions. How it was scored, which versions produced it, where its evidence
 * sits and why its severity is capped are in one "Technical details" block, closed until asked for. Nothing is left out.
 */

const caption = { display: "block", color: m3.onSurfaceVar, mt: 0.5 } as const;

function TechnicalDetails({ finding, notOffered }: { readonly finding: LogFinding; readonly notOffered: string | null }) {
  const [open, setOpen] = useState(false);
  const stats = layerBStatsLine(finding);
  const pointer = finding.evidence_pointers[0];
  const count = finding.evidence_pointers.length;
  const times = findingTimeLine(finding);
  return (
    <Box data-testid="finding-technical">
      <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} sx={{ textTransform: "none", px: 0.5 }}>
        {`${open ? "▾" : "▸"} Technical details`}
      </Button>
      {open && (
        <Box sx={{ pl: 1 }}>
          <Typography variant="caption" sx={{ ...caption, fontFamily: MONO, overflowWrap: "anywhere" }}>{findingTitle(finding)}</Typography>
          <Typography variant="caption" sx={caption}>{severityRuleWord(finding.severity_rule)}</Typography>
          {finding.layer_b?.template_text && (
            <Box sx={{ mt: 0.75 }}>
              <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
                {`Template (vocabulary form${finding.versions.catalog ? ` · catalog ${finding.versions.catalog}` : ""}${finding.versions.normaliser ? ` · ${finding.versions.normaliser}` : ""})`}
              </Typography>
              <Typography data-testid="finding-template-text"
                sx={{ mt: 0.25, fontFamily: MONO, fontSize: 12.5, bgcolor: m3.scLow, px: 1, py: 0.5, borderRadius: 1, overflowWrap: "anywhere" }}>
                {finding.layer_b.template_text}
              </Typography>
            </Box>
          )}
          {finding.labels.length > 0 && (
            <Stack direction="row" spacing={0.75} sx={{ mt: 0.75 }} flexWrap="wrap" useFlexGap data-testid="finding-labels">
              {finding.labels.map((l) => <StatusChip key={l} tone="neutral" label={labelWord(l)} dense />)}
            </Stack>
          )}
          {stats && <Typography data-testid="finding-layer-b-stats" variant="caption" sx={caption}>{stats}</Typography>}
          <Typography data-testid="finding-score" variant="caption" sx={caption}>{scoreLine(finding)}</Typography>
          <Typography data-testid="finding-versions" variant="caption" sx={{ ...caption, fontFamily: MONO }}>{versionsLine(finding)}</Typography>
          <Typography data-testid="finding-pointer" variant="caption" sx={{ ...caption, fontFamily: MONO, overflowWrap: "anywhere" }}>
            {count === 0
              ? "evidence: none recorded"
              : `evidence: ${count} pointer${count === 1 ? "" : "s"} (chunk ${pointer.chunk_id}, offset ${pointer.offset})`}
          </Typography>
          {times && <Typography data-testid="finding-times" variant="caption" title={FINDING_TIMES_HINT} sx={caption}>{times}</Typography>}
          {notOffered && <Typography data-testid="suppress-not-offered" variant="caption" sx={caption}>{notOffered}</Typography>}
        </Box>
      )}
    </Box>
  );
}

export function LogFindingDetail({ finding, onChanged, clusterMember, mayWrite }: {
  readonly finding: LogFinding;
  /** The server recorded a change: the caller reads the findings again. */
  readonly onChanged: () => void;
  readonly clusterMember: boolean;
  readonly mayWrite: boolean;
}) {
  const [acknowledging, setAcknowledging] = useState(false);
  const history = findingHistoryLabel(finding);
  const kinds = layerBKinds(finding);
  const writable = mayWrite && finding.review_state !== "SUPPRESSED" && finding.review_state !== "CLOSED";
  const notOffered = suppressionNotOffered(finding);
  return (
    <Box id={`log-finding-${finding.finding_id}`} data-testid="log-finding-detail" data-finding={finding.finding_id}
      data-severity={finding.severity} data-layer={finding.layer} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.25, mt: 0.75 }}>
      <Typography variant="body2">{findingCounts(finding)}</Typography>
      {(history || kinds.length > 0) && (
        <Stack direction="row" spacing={0.75} sx={{ mt: 0.5 }} flexWrap="wrap" useFlexGap>
          {history && <StatusChip tone="neutral" label={history} dense />}
          {kinds.map((k) => <StatusChip key={k} tone="neutral" label={k} dense title={layerBKindWord(k)} />)}
        </Stack>
      )}
      {expectedWindowReason(finding) && (
        <Typography data-testid="finding-expected-window" variant="caption" sx={caption}>{expectedWindowReason(finding)}</Typography>
      )}
      {suppressionLine(finding) && (
        <Typography data-testid="finding-suppression" variant="body2" sx={{ mt: 0.75 }}>{suppressionLine(finding)}</Typography>
      )}
      {acknowledgementLine(finding) && (
        <Box data-testid="finding-acknowledgement" sx={{ mt: 0.75 }}>
          <Typography variant="body2">{acknowledgementLine(finding)}</Typography>
          {acknowledgementNote(finding) && (
            <Typography data-testid="finding-acknowledgement-note" variant="body2" sx={{ color: m3.onSurfaceVar, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {`Note: ${acknowledgementNote(finding)}`}
            </Typography>
          )}
        </Box>
      )}
      <LogFindingEvidenceLines pointers={finding.evidence_pointers} evidenceState={finding.evidence_state} source={finding.source_key} />
      {clusterMember && <LogFindingPeerLine findingId={finding.finding_id} />}
      {mayWrite && finding.suppression && <RevokeControl suppressionId={finding.suppression.suppression_id} onDone={onChanged} />}
      {writable && !notOffered && <SuppressControl finding={finding} onDone={onChanged} />}
      {finding.review_state === "OPEN" && finding.severity !== "INFO" && (
        <Box sx={{ mt: 1 }}>
          <M3Button emphasis="outlined" plane={PLANE_OPERATIONS} onClick={() => setAcknowledging(true)}>Acknowledge</M3Button>
          {acknowledging && (
            <LogFindingAcknowledgeDialog finding={finding} onClose={() => setAcknowledging(false)} onAcknowledged={onChanged} />
          )}
        </Box>
      )}
      <Box sx={{ mt: 0.5 }}>
        <TechnicalDetails finding={finding} notOffered={writable ? notOffered : null} />
      </Box>
    </Box>
  );
}
