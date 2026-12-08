import { useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  getLogRareTemplate, getSystemLogText, type LogRareTemplateDetail, type LogTemplateExample, type LogTemplateExamplesState,
} from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { describeApiError } from "../../../ui-kit/apiErrorText";
import { m3 } from "../../../theme/m3Theme";
import { systemLogSourceLabel as sourceLabel } from "../../../ui-kit/presenters";
import { PointerLineBox, shortChunk, usePointerReadsWith } from "../../../ui-kit/PointerLineBox";

/**
 * "Show an example" of a log template (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9; 8.3: up to three pointers per device, template
 * and bucket, resolved to text only through the existing masked read path). The server answers with pointers only
 * (`examples`, `examples_state` of `GET /api/v2/log-templates/{id}`); the lines are read here, masked, first line only.
 *
 *  - Nothing is read until the operator clicks, and then at most three lines (one per device).
 *  - A state that has no example says why: NO_STORED_POINTER (counted, but no pointer is stored) and NOT_MEASURED (UNKNOWN: the
 *    read failed, which is not "no example").
 *  - Read-only; the unmasked view stays in the log viewer.
 */

export const MAX_EXAMPLES = 3;
const EXAMPLE_EXPIRED_TEXT = "evidence expired (the chunk was removed by retention); the template keeps its counts";

export const NO_STORED_POINTER_TEXT = "No example: the template is counted, but no pointer to a line is stored for it.";
export const NOT_MEASURED_TEXT = "Example UNKNOWN: the stored pointers could not be read; this is not \"no example\".";

/** The label of one example: the masked device name, the device-local day and the source. */
export function exampleLabel(e: LogTemplateExample): string {
  return `${e.device ?? "device name unknown"} · ${e.day} · ${sourceLabel(e.source)}`;
}

/** The reason there is no example to read, or null when there is at least one. */
export function noExampleReason(state: LogTemplateExamplesState, examples: readonly LogTemplateExample[]): string | null {
  if (state === "NOT_MEASURED") return NOT_MEASURED_TEXT;
  if (state === "NO_STORED_POINTER" || examples.length === 0) return NO_STORED_POINTER_TEXT;
  return null;
}

function ExampleLines({ examples }: { readonly examples: readonly LogTemplateExample[] }) {
  const capped = examples.slice(0, MAX_EXAMPLES);
  const { lines, start } = usePointerReadsWith(getSystemLogText);
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    start(capped, MAX_EXAMPLES);
  }, [capped, start]);
  const read = lines.filter((s) => s.kind === "line").length;
  const pending = lines.length === 0 || lines.some((s) => s.kind === "loading");
  return (
    <Box data-testid="template-example-lines">
      <Typography data-testid="template-example-summary" variant="caption" sx={{ color: m3.onSurfaceVar }}>
        {`${read} example line${read === 1 ? "" : "s"} shown of ${capped.length} pointer${capped.length === 1 ? "" : "s"}${pending ? " (reading…)" : ""}; masked view, first line only`}
      </Typography>
      <Stack spacing={0.5} sx={{ mt: 0.5 }}>
        {capped.map((e, i) => (
          <PointerLineBox
            key={`${e.chunk_id}:${e.offset}:${i}`}
            testId="template-example-line"
            state={lines[i] ?? { kind: "loading" }}
            pointer={e}
            source={e.source}
            expiredText={EXAMPLE_EXPIRED_TEXT}
            heading={<span title={e.chunk_id}>{`${exampleLabel(e)} · chunk ${shortChunk(e.chunk_id)} · offset ${e.offset}`}</span>}
          />
        ))}
      </Stack>
    </Box>
  );
}

/** The button and the lines for the examples of an already loaded template detail. */
export function LogTemplateExamples({ examples, state }: {
  readonly examples: readonly LogTemplateExample[];
  readonly state: LogTemplateExamplesState;
}) {
  const [started, setStarted] = useState(false);
  const reason = noExampleReason(state, examples);
  if (reason) {
    return <Typography data-testid="template-example-reason" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{reason}</Typography>;
  }
  if (!started) return <M3Button emphasis="text" onClick={() => setStarted(true)}>Show an example</M3Button>;
  return <ExampleLines examples={examples} />;
}

type Loaded =
  | { readonly kind: "loading" }
  | { readonly kind: "error"; readonly text: string }
  | { readonly kind: "none"; readonly text: string }
  | { readonly kind: "ok"; readonly detail: LogRareTemplateDetail };

/**
 * The same for a template that is only known by its id (a row of the catalog): the detail is fetched on the click, and the lines are
 * read as soon as it arrives. A template that is not in the frozen catalog or the provisional forms has no counted line to show.
 */
export function LogCatalogTemplateExample({ templateId, days = 28 }: { readonly templateId: string; readonly days?: number }) {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  const click = () => {
    setLoaded({ kind: "loading" });
    getLogRareTemplate(templateId, days)
      .then((answer) => {
        if (!alive.current) return;
        setLoaded(answer.template
          ? { kind: "ok", detail: answer.template }
          : { kind: "none", text: `No example: ${answer.summary}` });
      })
      .catch((err) => {
        if (!alive.current) return;
        const code = describeApiError(err);
        setLoaded({
          kind: "error",
          text: code === "TEMPLATE_NOT_FOUND"
            ? "No example: this template is not in the frozen catalog, so no line was counted for it."
            : `Example could not be read: ${code}`,
        });
      });
  };
  if (!loaded) return <M3Button emphasis="text" onClick={click}>Show an example</M3Button>;
  switch (loaded.kind) {
    case "loading":
      return <Typography role="status" variant="caption" sx={{ display: "block" }}>Looking for an example…</Typography>;
    case "error":
    case "none":
      return <Typography data-testid="template-example-reason" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{loaded.text}</Typography>;
    case "ok": {
      const reason = noExampleReason(loaded.detail.examples_state, loaded.detail.examples);
      return reason
        ? <Typography data-testid="template-example-reason" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{reason}</Typography>
        : <ExampleLines examples={loaded.detail.examples} />;
    }
  }
}
