import { useEffect, useRef, useState } from "react";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { rebuildTopology, responsesAreMasked } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { PLANE_ADMIN, useRoleAllows } from "../../../app-shell/actionAccess";
import { m3 } from "../../../theme/m3Theme";
import { REBUILD_DONE, REBUILD_LABEL, REBUILD_SENTENCE, rebuildFailureWord } from "./topologyRebuildWords";

type Phase = { readonly kind: "idle" } | { readonly kind: "pending" } | { readonly kind: "done" } | { readonly kind: "failed"; readonly word: string };

/**
 * The one explicit, audited action the trace and cutover screens offer when no topology is held. One click, one request,
 * never automatic. Rendered nothing in a masked (aiview) session, which can never rebuild (D-8), and nothing for a session
 * whose plane list shows the Admin plane is not granted; a session without a plane list is shown the button and the
 * server's 403 explains.
 */
export function TopologyRebuildAction({ onBuilt }: { readonly onBuilt: () => void }) {
  const allowed = useRoleAllows(PLANE_ADMIN);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const mounted = useRef(true);
  const inFlight = useRef(false);
  useEffect(() => () => { mounted.current = false; }, []);
  if (responsesAreMasked() || !allowed) return null;

  const rebuild = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPhase({ kind: "pending" });
    try {
      await rebuildTopology();
    } catch (error) {
      inFlight.current = false;
      if (mounted.current) setPhase({ kind: "failed", word: rebuildFailureWord(error) });
      return;
    }
    inFlight.current = false;
    if (!mounted.current) return;
    setPhase({ kind: "done" });
    onBuilt();
  };

  return (
    <Stack gap={0.5} alignItems="flex-start" data-fact="topology-rebuild" sx={{ maxWidth: 360 }}>
      <M3Button emphasis="outlined" disabled={phase.kind === "pending"} onClick={() => void rebuild()}>{REBUILD_LABEL}</M3Button>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{REBUILD_SENTENCE}</Typography>
      {phase.kind === "pending" ? <Typography variant="caption" role="status">Rebuilding…</Typography> : null}
      {phase.kind === "done" ? <Typography variant="caption" role="status" sx={{ color: m3.onSurface, fontWeight: 600 }}>{REBUILD_DONE}</Typography> : null}
      {phase.kind === "failed" ? <Typography variant="caption" role="alert" sx={{ color: m3.error }}>{phase.word}</Typography> : null}
    </Stack>
  );
}
