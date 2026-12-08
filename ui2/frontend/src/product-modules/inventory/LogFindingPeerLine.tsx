import { useState } from "react";
import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import { getLogFinding, type LogFindingPeer } from "../../auth/adminApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { MONO, m3 } from "../../theme/m3Theme";
import { sourceLabel } from "./DeviceLogsPanel";

/**
 * The peer member's own count beside a finding on a cluster member (design section 9, incident card). It is fetched on a
 * click, from the finding detail only, so the finding list stays one query. The line says what it counts (lines of the same
 * marker or template on the peer's device-local day) and that it is NOT corroboration: one member's lines are one member's
 * lines (AGENTS.md evidence laws). An UNKNOWN peer says why, and is never shown as 0. The name is the registry's, a
 * pseudonym for the replay viewer: the server projects it, nothing here decides what to hide.
 */
const REASON_WORDS: Record<string, string> = {
  PEER_NOT_RESOLVED: "the registry names no other member of this cluster",
  PEER_AMBIGUOUS: "the registry names more than one other member of this cluster",
  PEER_COVERAGE_NOT_EVALUATED: "the peer's logs of that day were not evaluated",
  PEER_NOT_INDEXED: "no indexed lines of the peer for that marker and day",
  PEER_READ_FAILED: "reading the peer failed; this is a collection failure, not a registry fact",
};

export function peerReasonWord(reason: string | undefined): string {
  return (reason && REASON_WORDS[reason]) || "the reason is not in the closed vocabulary";
}

/** The one sentence of a peer answer; the same text for COUNT and UNKNOWN, with its counting basis. */
export function peerLineText(peer: LogFindingPeer): string {
  const name = peer.label ? ` ${peer.label}` : "";
  const what = peer.template_id ? "the same template" : peer.marker_id ? `marker ${peer.marker_id}` : "the same marker";
  const basis = `${sourceLabel(peer.source)}, device-local day ${peer.day}`;
  if (peer.state === "COUNT" && typeof peer.lines === "number") {
    const unit = peer.lines === 1 ? "line" : "lines";
    return `peer member${name}: ${peer.lines} ${unit} of ${what} on the same day (${basis}); not corroboration`;
  }
  return `peer member${name}: UNKNOWN (${peerReasonWord(peer.reason)}; ${what}, ${basis}); not corroboration`;
}

export function LogFindingPeerLine({ findingId }: { readonly findingId: string }) {
  const [state, setState] = useState<
    | { readonly kind: "idle" }
    | { readonly kind: "loading" }
    | { readonly kind: "error"; readonly message: string }
    | { readonly kind: "done"; readonly peer: LogFindingPeer | null }
  >({ kind: "idle" });
  const load = () => {
    setState({ kind: "loading" });
    getLogFinding(findingId).then(
      (answer) => setState({ kind: "done", peer: answer.finding.peer ?? null }),
      (err) => setState({ kind: "error", message: describeApiError(err) }),
    );
  };
  return (
    <Box data-testid="finding-peer" sx={{ mt: 0.75 }}>
      {(state.kind === "idle" || state.kind === "error") && (
        <M3Button emphasis="text" onClick={load}>Peer member</M3Button>
      )}
      {state.kind === "loading" && (
        <Typography data-testid="finding-peer-loading" variant="caption" sx={{ color: m3.onSurfaceVar }}>Reading the peer member…</Typography>
      )}
      {state.kind === "error" && (
        <Typography data-testid="finding-peer-error" role="alert" variant="caption" sx={{ display: "block", color: m3.error }}>
          {`The peer member could not be read (${state.message}); this is UNKNOWN, not zero.`}
        </Typography>
      )}
      {state.kind === "done" && state.peer === null && (
        <Typography data-testid="finding-peer-line" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, fontFamily: MONO }}>
          peer member: none; the registry holds no cluster for this device
        </Typography>
      )}
      {state.kind === "done" && state.peer !== null && (
        <Typography data-testid="finding-peer-line" data-peer-state={state.peer.state} variant="caption"
          sx={{ display: "block", color: m3.onSurfaceVar, fontFamily: MONO, overflowWrap: "anywhere" }}>
          {peerLineText(state.peer)}
        </Typography>
      )}
    </Box>
  );
}
