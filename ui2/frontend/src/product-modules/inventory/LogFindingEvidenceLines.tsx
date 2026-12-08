import { useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { LogFinding } from "../../auth/adminApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { m3 } from "../../theme/m3Theme";
import { PointerLineBox, shortChunk, usePointerReads } from "./LogPointerLines";

export { MAX_LINE_CHARS, cliCommand, firstLine, pageLimit, shortChunk } from "./LogPointerLines";

/**
 * The masked evidence lines of one log finding (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, up to 40 lines;
 * 8.3 and 8.4: a pointer resolves to text only through the existing masked read path; 8.5: after retention a finding keeps
 * its numbers and says "evidence expired"). The per-pointer reader (masked reads only, first line, CLI command) is shared with
 * the template examples: see `LogPointerLines.tsx`.
 *
 *  - Nothing is fetched until the operator clicks.
 */

export const MAX_EVIDENCE_POINTERS = 40;
export const MAX_CONCURRENT_READS = 5;

type Pointer = LogFinding["evidence_pointers"][number];

const FINDING_EXPIRED_TEXT = "evidence expired (the chunk was removed by retention); the finding keeps its numbers";

/** The sentences of design section 8.5; EXPIRED is positive proof, UNKNOWN is never an expiry. */
export const EVIDENCE_EXPIRED_TEXT = "Evidence expired; the counts above are kept";
export const EVIDENCE_UNKNOWN_TEXT = "Evidence state UNKNOWN: it could not be determined; this is not an expiry";

export function LogFindingEvidenceLines({ pointers, evidenceState, source }: {
  readonly pointers: readonly Pointer[];
  /** The source key of the finding: it tells the viewer which source's chunk list holds the pointer's chunk. */
  readonly source?: string | null;
  readonly evidenceState?: LogFinding["evidence_state"];
}) {
  const [started, setStarted] = useState(false);
  const [shown, setShown] = useState(true);
  const { lines, start: startReads } = usePointerReads();

  const stateLine = evidenceState === "EXPIRED"
    ? <Typography data-testid="finding-evidence-expired" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{EVIDENCE_EXPIRED_TEXT}</Typography>
    : evidenceState === "UNKNOWN"
      ? <Typography data-testid="finding-evidence-unknown" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{EVIDENCE_UNKNOWN_TEXT}</Typography>
      : null;
  if (pointers.length === 0) return stateLine;
  const capped = pointers.slice(0, MAX_EVIDENCE_POINTERS);
  const more = pointers.length - capped.length;

  const start = () => {
    setStarted(true);
    setShown(true);
    startReads(capped, MAX_CONCURRENT_READS);
  };

  if (!started) {
    return (
      <Box sx={{ mt: 0.5 }}>
        {stateLine}
        <M3Button emphasis="text" onClick={start}>Show evidence lines</M3Button>
      </Box>
    );
  }
  const read = lines.filter((s) => s.kind === "line").length;
  const pending = lines.some((s) => s.kind === "loading");
  return (
    <Box data-testid="finding-evidence-lines" sx={{ mt: 0.5 }}>
      {stateLine}
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography data-testid="finding-evidence-summary" variant="caption" sx={{ color: m3.onSurfaceVar }}>
          {`${read} line${read === 1 ? "" : "s"} shown of ${pointers.length} pointer${pointers.length === 1 ? "" : "s"}${pending ? " (reading…)" : ""}${more > 0 ? `; +${more} more pointer${more === 1 ? "" : "s"} not read` : ""}; masked view`}
        </Typography>
        <M3Button emphasis="text" onClick={() => setShown((s) => !s)}>{shown ? "Hide evidence lines" : "Show evidence lines"}</M3Button>
      </Stack>
      {shown && (
        <Stack spacing={0.5} sx={{ mt: 0.5 }}>
          {capped.map((p, i) => (
            <PointerLineBox
              key={`${p.chunk_id}:${p.offset}:${i}`}
              testId="finding-evidence-line"
              state={lines[i] ?? { kind: "loading" }}
              pointer={p}
              source={source}
              expiredText={FINDING_EXPIRED_TEXT}
              heading={<span title={p.chunk_id}>{`#${i + 1} · chunk ${shortChunk(p.chunk_id)} · offset ${p.offset}`}</span>}
            />
          ))}
        </Stack>
      )}
    </Box>
  );
}
