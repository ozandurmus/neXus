import { useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { getSystemLogText, type LogFinding } from "../auth/adminApi";
import { M3Button } from "../shell/M3Widgets";
import { describeApiError } from "../shell/apiErrorText";
import { MONO, m3 } from "../theme/m3Theme";

/**
 * The masked evidence lines of one log finding (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, up to 40 lines;
 * 8.3 and 8.4: a pointer resolves to text only through the existing masked read path; 8.5: after retention a finding keeps
 * its numbers and says "evidence expired").
 *
 *  - Nothing is fetched until the operator clicks.
 *  - Every read is `unmasked: false`; this component never asks for the unmasked view, whatever the role (the unmasked view
 *    stays in the log viewer). A page the server did not mask is refused here, never shown.
 *  - A pointer is the line start and the line length (without terminator) in the raw chunk bytes: `LogEvidenceExtractor` and
 *    `LogDetectionP2Service` take both from `SystemLogReadService.scanMasked`, which splits on LF, CRLF and CR. So the read
 *    starts at `offset` and only the FIRST line of the returned page is shown; `length` only sizes the requested page.
 *  - The log viewer has no deep link to a chunk and offset, so the equivalent CLI command is shown with a copy button.
 */

export const MAX_EVIDENCE_POINTERS = 40;
export const MAX_CONCURRENT_READS = 5;
export const MAX_LINE_CHARS = 500;
const PAGE_UNIT = 1024;
const PAGE_MAX = 256 * 1024;

type Pointer = LogFinding["evidence_pointers"][number];

type LineState =
  | { readonly kind: "loading" }
  | { readonly kind: "line"; readonly text: string }
  | { readonly kind: "expired" }
  | { readonly kind: "masking_unavailable" }
  | { readonly kind: "not_found" }
  | { readonly kind: "error"; readonly code: string };

/** The page size requested for one pointer: its line plus a terminator, at least the read path's minimum, in whole KiB. */
export function pageLimit(length: number): number {
  const wanted = Math.max(Number.isFinite(length) ? length + 2 : 0, PAGE_UNIT);
  return Math.min(PAGE_MAX, Math.ceil(wanted / PAGE_UNIT) * PAGE_UNIT);
}

/** The first line of a page, split on the terminators the extractor splits on (LF, CRLF, CR). */
export function firstLine(text: string): string {
  const cut = text.search(/\r\n|\n|\r/);
  return cut < 0 ? text : text.slice(0, cut);
}

export function shortChunk(chunkId: string): string {
  return chunkId.length > 14 ? `${chunkId.slice(0, 12)}…` : chunkId;
}

export function cliCommand(p: Pointer): string {
  return `syslog-view ${p.chunk_id} offset=${p.offset} limit=${pageLimit(p.length)}`;
}

function errorCode(err: unknown): { readonly status: number | undefined; readonly code: string } {
  const e = err as { status?: number };
  return { status: e.status, code: describeApiError(err) };
}

async function readPointer(p: Pointer): Promise<LineState> {
  try {
    const page = await getSystemLogText(p.chunk_id, { offset: p.offset, limit: pageLimit(p.length), unmasked: false });
    // Fail closed: a page the server did not mask is never shown.
    if (!page.masked) return { kind: "error", code: "MASKING_NOT_APPLIED" };
    const line = firstLine(page.text);
    return line === "" ? { kind: "not_found" } : { kind: "line", text: line };
  } catch (err) {
    const { status, code } = errorCode(err);
    if (code === "SYSTEM_LOG_CHUNK_PRUNED" || status === 410) return { kind: "expired" };
    if (code === "SYSTEM_LOG_MASKING_UNAVAILABLE") return { kind: "masking_unavailable" };
    return { kind: "error", code };
  }
}

function LineText({ state }: { readonly state: LineState }) {
  switch (state.kind) {
    case "loading":
      return <span>reading…</span>;
    case "expired":
      return <span>evidence expired (the chunk was removed by retention); the finding keeps its numbers</span>;
    case "masking_unavailable":
      return <span>masked view unavailable, nothing is shown</span>;
    case "not_found":
      return <span>line not found at this offset</span>;
    case "error":
      return <span>{`${state.code}: could not be read`}</span>;
    case "line": {
      const extra = state.text.length - MAX_LINE_CHARS;
      return <span>{extra > 0 ? `${state.text.slice(0, MAX_LINE_CHARS)} … +${extra} characters` : state.text}</span>;
    }
  }
}

/** The sentences of design section 8.5; EXPIRED is positive proof, UNKNOWN is never an expiry. */
export const EVIDENCE_EXPIRED_TEXT = "Evidence expired; the counts above are kept";
export const EVIDENCE_UNKNOWN_TEXT = "Evidence state UNKNOWN: it could not be determined; this is not an expiry";

export function LogFindingEvidenceLines({ pointers, evidenceState }: {
  readonly pointers: readonly Pointer[];
  readonly evidenceState?: LogFinding["evidence_state"];
}) {
  const [started, setStarted] = useState(false);
  const [shown, setShown] = useState(true);
  const [lines, setLines] = useState<readonly LineState[]>([]);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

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
    setLines(capped.map(() => ({ kind: "loading" }) as LineState));
    let next = 0;
    const worker = async () => {
      while (next < capped.length) {
        const i = next++;
        const state = await readPointer(capped[i]);
        if (!alive.current) return;
        setLines((prev) => prev.map((s, j) => (j === i ? state : s)));
      }
    };
    for (let w = 0; w < Math.min(MAX_CONCURRENT_READS, capped.length); w++) void worker();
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
            <Box
              key={`${p.chunk_id}:${p.offset}:${i}`}
              data-testid="finding-evidence-line"
              data-state={lines[i]?.kind ?? "loading"}
              sx={{ fontFamily: MONO, fontSize: 12, bgcolor: m3.scLow, borderRadius: 1, px: 1, py: 0.5 }}
            >
              <Typography component="div" sx={{ fontFamily: MONO, fontSize: 11.5, color: m3.onSurfaceVar }}>
                <span title={p.chunk_id}>{`#${i + 1} · chunk ${shortChunk(p.chunk_id)} · offset ${p.offset}`}</span>
              </Typography>
              <Typography component="div" sx={{ fontFamily: MONO, fontSize: 12, overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>
                <LineText state={lines[i] ?? { kind: "loading" }} />
              </Typography>
              <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                <Typography component="code" sx={{ fontFamily: MONO, fontSize: 11, color: m3.onSurfaceVar }}>{cliCommand(p)}</Typography>
                <M3Button emphasis="text" onClick={() => { void navigator.clipboard?.writeText(cliCommand(p)); }}>Copy command</M3Button>
              </Stack>
            </Box>
          ))}
        </Stack>
      )}
    </Box>
  );
}
