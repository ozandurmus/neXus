import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import type { ReactNode } from "react";

import { getSystemLogText } from "../../auth/adminApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { MONO, m3 } from "../../theme/m3Theme";
import { useOpenInLogViewer } from "../../ui-kit/LogViewerFocus";

/**
 * The shared per-pointer line reader of the log detection screens (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 8.3, 8.4
 * and 9): a finding's evidence lines and a template's "Show an example" lines. A pointer (chunk id, offset, length) resolves to
 * text only through the existing masked read path.
 *
 *  - Every read is `unmasked: false`; this module never asks for the unmasked view, whatever the role (the unmasked view stays in
 *    the log viewer). A page the server did not mask is refused here, never shown.
 *  - A pointer is the line start and the line length (without terminator) in the raw chunk bytes: `LogEvidenceExtractor` and
 *    `LogDetectionP2Service` take both from `SystemLogReadService.scanMasked`, which splits on LF, CRLF and CR. So the read
 *    starts at `offset` and only the FIRST line of the returned page is shown; `length` only sizes the requested page.
 *  - The equivalent CLI command stays with its copy button (CLI parity). Where a log viewer is mounted beside the pointer (the device
 *    Logs tab), "Open in log viewer" hands the chunk and offset to it (`LogViewerFocus.tsx`); the viewer does its own masked read.
 */

export const MAX_LINE_CHARS = 500;
const PAGE_UNIT = 1024;
const PAGE_MAX = 256 * 1024;

export interface PointerRef {
  readonly chunk_id: string;
  readonly offset: number;
  readonly length: number;
}

export type LineState =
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

export function cliCommand(p: PointerRef): string {
  return `syslog-view ${p.chunk_id} offset=${p.offset} limit=${pageLimit(p.length)}`;
}

function errorCode(err: unknown): { readonly status: number | undefined; readonly code: string } {
  const e = err as { status?: number };
  return { status: e.status, code: describeApiError(err) };
}

export async function readPointer(p: PointerRef): Promise<LineState> {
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

/** What a pointer's line state says; `expiredText` is the sentence of the screen that owns the pointer. */
export function LineText({ state, expiredText }: { readonly state: LineState; readonly expiredText: string }) {
  switch (state.kind) {
    case "loading":
      return <span>reading…</span>;
    case "expired":
      return <span>{expiredText}</span>;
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

/**
 * Reads the given pointers, at most `maxConcurrent` at a time, each one masked. `lines[i]` is the state of `pointers[i]` of the
 * last `start` call. Nothing is read before `start` is called.
 */
export function usePointerReads(): {
  readonly lines: readonly LineState[];
  readonly start: (pointers: readonly PointerRef[], maxConcurrent: number) => void;
} {
  const [lines, setLines] = useState<readonly LineState[]>([]);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  const start = useCallback((pointers: readonly PointerRef[], maxConcurrent: number) => {
    setLines(pointers.map(() => ({ kind: "loading" }) as LineState));
    let next = 0;
    const worker = async () => {
      while (next < pointers.length) {
        const i = next++;
        const state = await readPointer(pointers[i]);
        if (!alive.current) return;
        setLines((prev) => prev.map((s, j) => (j === i ? state : s)));
      }
    };
    for (let w = 0; w < Math.min(maxConcurrent, pointers.length); w++) void worker();
  }, []);
  return { lines, start };
}

/** One pointer with its masked first line, its CLI command and a copy button. `heading` is the pointer's own label line. */
export function PointerLineBox({ testId, state, pointer, source, heading, expiredText }: {
  readonly testId: string;
  readonly state: LineState;
  readonly pointer: PointerRef;
  /** The source key the pointer's chunk belongs to, when the owner of the pointer knows it. */
  readonly source?: string | null;
  readonly heading: ReactNode;
  readonly expiredText: string;
}) {
  const openInViewer = useOpenInLogViewer();
  return (
    <Box
      data-testid={testId}
      data-state={state.kind}
      sx={{ fontFamily: MONO, fontSize: 12, bgcolor: m3.scLow, borderRadius: 1, px: 1, py: 0.5 }}
    >
      <Typography component="div" sx={{ fontFamily: MONO, fontSize: 11.5, color: m3.onSurfaceVar }}>
        {heading}
      </Typography>
      <Typography component="div" sx={{ fontFamily: MONO, fontSize: 12, overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>
        <LineText state={state} expiredText={expiredText} />
      </Typography>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography component="code" sx={{ fontFamily: MONO, fontSize: 11, color: m3.onSurfaceVar }}>{cliCommand(pointer)}</Typography>
        <M3Button emphasis="text" onClick={() => { void navigator.clipboard?.writeText(cliCommand(pointer)); }}>Copy command</M3Button>
        {openInViewer && <M3Button emphasis="text" onClick={() => openInViewer(pointer, source)}>Open in log viewer</M3Button>}
      </Stack>
    </Box>
  );
}
