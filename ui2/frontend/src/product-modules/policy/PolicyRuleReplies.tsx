import { useState } from "react";
import { Box, Button, Checkbox, Collapse, FormControlLabel, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import type { RuleTighteningResult } from "../../auth/adminApi";
import { downloadText } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";
import { wholeNumber } from "./PolicyRuleNarrowing";
import { csvText, normalized } from "./offlineCsv";

export type Replies = NonNullable<RuleTighteningResult["replies"]>;

/** Headers that hold the packets the server sent back. Only this analysis reads the column; the other uploads do not know it. */
const REPLY_HEADERS = ["packetsin", "pktsin", "packetsreceived", "pktsreceived", "replypackets", "answerpackets", "replies"];
/** The one header that is surely the reply packets column; two matching headers suggest nothing. */
export function replyHeader(headers: readonly string[]): string | undefined {
  const matches = headers.filter(header => REPLY_HEADERS.includes(normalized(header)));
  return matches.length === 1 ? matches[0] : undefined;
}

const NUMBERS = ["answered", "unanswered", "oneWay", "unknown", "unansweredEndpointsTotal"] as const;
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const goodEndpoint = (value: unknown) => record(value) && ["destination", "service", "firstSeen", "lastSeen"].every(key => typeof value[key] === "string")
  && typeof value.flowCount === "number" && typeof value.sources === "number";
/** The answer's counts of replies; null when absent or not in the expected form. */
export function readReplies(result: RuleTighteningResult): Replies | null {
  const value: unknown = result.replies;
  if (!record(value) || typeof value.leftOut !== "boolean" || !NUMBERS.every(key => typeof value[key] === "number")
    || !Array.isArray(value.unansweredEndpoints) || !value.unansweredEndpoints.every(goodEndpoint)) return null;
  return value as unknown as Replies;
}

export function repliesSentence({ answered, unanswered, oneWay, unknown }: Replies): string {
  const groups: readonly (readonly [number, string, string])[] = [
    [answered, "answered", "answered"], [unanswered, "never answered", "never answered"],
    [oneWay, "is one-way UDP and is kept", "are one-way UDP and are kept"],
    [unknown, "is UNKNOWN because rows have no reply count and is kept", "are UNKNOWN because rows have no reply count and are kept"],
  ];
  // The first group that is named also says what is counted.
  const parts = groups.filter(([count]) => count > 0).map(([count, one, many], i) =>
    `${wholeNumber(String(count))} ${i === 0 ? `destination and port ${count === 1 ? "pair" : "pairs"} ` : ""}${count === 1 ? one : many}`);
  return parts.length ? `${parts.join(", ")}.` : "No destination and port pair was counted.";
}

const HEADINGS = ["Destination", "Service", "Connections", "Sources", "Last seen"];
const listRows = (replies: Replies) => replies.unansweredEndpoints.map(e =>
  [e.destination, e.service, String(e.flowCount), String(e.sources), e.lastSeen || "UNKNOWN"]);

/** Which destinations sent something back, and the person's choice to leave the others out. */
export function RepliesBlock({ replies, busy, onLeaveOut }: {
  readonly replies: Replies; readonly busy: boolean; readonly onLeaveOut: (leaveOut: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const { unanswered, unansweredEndpoints: list, unansweredEndpointsTotal: total } = replies;
  const count = wholeNumber(String(unanswered));
  return <>
    <Typography variant="subtitle2" sx={{ mt: 1.5 }}>Which destinations answered</Typography>
    <Typography variant="body2">{repliesSentence(replies)}</Typography>
    {unanswered > 0 && <>
      <Button size="small" sx={{ mt: 0.5 }} aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"} the {count} that never answered</Button>
      <Collapse in={open} unmountOnExit>
        <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Destinations that never answered">
          <TableHead><TableRow>{HEADINGS.map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
          <TableBody>{listRows(replies).map((cells, i) => <TableRow key={i}>
            {cells.map((cell, j) => <TableCell key={j} sx={{ overflowWrap: "anywhere" }}>{cell}</TableCell>)}</TableRow>)}</TableBody>
        </Table></Box>
        {total > list.length && <Typography variant="body2" sx={{ mt: 0.5 }}>The first {wholeNumber(String(list.length))} of {wholeNumber(String(total))} are shown.</Typography>}
        <Button size="small" variant="outlined" sx={{ mt: 0.5 }} onClick={() => downloadText("never-answered.csv", csvText([HEADINGS, ...listRows(replies)]))}>Export (CSV)</Button>
      </Collapse>
      <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>Never answered often means a scan, but it can also be a server that was down. Ask the owner before you leave it out. A refused connection counts as an answer.</Typography>
    </>}
    {(unanswered > 0 || replies.leftOut) && <FormControlLabel label={`Leave out the ones that never answered (${count})`}
      control={<Checkbox size="small" checked={replies.leftOut} disabled={busy} onChange={e => onLeaveOut(e.target.checked)} />} />}
  </>;
}
