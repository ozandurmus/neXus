import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { PathHop } from "../../../auth/adminApi";
import { StatusPill } from "../../../ui-kit/StatusPill";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { MONO, m3 } from "../../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../../theme/tokens";
import { explain } from "./pathWords";
import {
  FABRIC_NOT_A_VERDICT,
  FABRIC_PAIRS_NAMED,
  fabricAnswerView,
  fabricNotReadWord,
} from "./fabricContractWords";

/**
 * The contract question of a fabric step (ACI-contracts amendment 2026-12-25 §1, §3.2 and §6): the answer, why in plain
 * words, the candidate group pairs (first ten, then "+N more") and the age of the fabric evidence. It is shown on its
 * own step only and changes no verdict. A step that did not ask its contracts prints nothing.
 */
export function FabricContracts({ hop }: { readonly hop: PathHop }) {
  const contracts = hop.fabric_contracts;
  if (!contracts) return null;
  const answer = fabricAnswerView(contracts.answer);
  const pairs = contracts.pairs.slice(0, FABRIC_PAIRS_NAMED);
  const total = Math.max(contracts.pair_count, contracts.pairs.length);
  const more = total - pairs.length;
  const id = `hop-${hop.hop_index}-fabric-contracts`;
  return (
    <Box data-testid={id} data-answer={answer.answer}
      sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, p: 1.5, display: "flex", flexDirection: "column", gap: 0.75 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography component="div" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Fabric contracts</Typography>
        <StatusPill tone={answer.tone} word={answer.word} dense fact="fabric-answer" />
      </Stack>
      <Typography variant="body1" sx={{ color: m3.onSurface }}>{answer.sentence}</Typography>
      {contracts.reason ? <Reason code={contracts.reason} testId={`${id}-reason`} />
        : answer.answer === "UNKNOWN" ? <Typography variant="body2" data-testid={`${id}-reason`}>No reason was sent with this answer.</Typography>
          : null}
      {contracts.not_read.length > 0 && (
        <Typography variant="body2" data-testid={`${id}-not-read`} sx={{ color: m3.onSurfaceVar }}>
          Not proven absent: {contracts.not_read.map(fabricNotReadWord).join("; ")}.
        </Typography>
      )}
      <Typography component="div" variant="body2" data-testid={`${id}-pair-count`} sx={{ color: m3.onSurfaceVar }}>
        {total > 0 ? `Candidate group pairs asked (source → destination): ${total}` : "No group pair is listed."}
      </Typography>
      {pairs.length > 0 && (
        <Stack component="ul" spacing={0.5} sx={{ m: 0, pl: 0, listStyle: "none" }} aria-label={`Group pairs of hop ${hop.hop_index}`}>
          {pairs.map((pair, index) => {
            const view = fabricAnswerView(pair.answer);
            return (
              <Box component="li" key={index} data-testid={`${id}-pair`} sx={{ display: "flex", alignItems: "center", columnGap: 1, rowGap: 0.25, flexWrap: "wrap" }}>
                <Box component="span" sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize, overflowWrap: "anywhere" }}>
                  {pair.source_group} → {pair.destination_group}
                </Box>
                <StatusPill tone={view.tone} word={view.word} dense fact="fabric-pair-answer" />
                {pair.reason ? <Typography component="span" variant="body2" sx={{ color: m3.onSurfaceVar }}>{explain(pair.reason)}</Typography> : null}
              </Box>
            );
          })}
        </Stack>
      )}
      {more > 0 && <Typography variant="body2" data-testid={`${id}-more`} sx={{ color: m3.onSurfaceVar }}>+{more} more</Typography>}
      <Typography component="div" variant="body2" data-testid={`${id}-age`} sx={{ color: m3.onSurfaceVar }}>
        Oldest fabric read behind this step: <Timestamp at={hop.evidence_collected_at} age />
      </Typography>
      <Typography variant="body2" data-testid={`${id}-note`} sx={{ color: m3.onSurface, fontWeight: 500 }}>{FABRIC_NOT_A_VERDICT}</Typography>
    </Box>
  );
}

/** The reason in plain words, with the code beside it so it can be quoted. */
function Reason({ code, testId }: { readonly code: string; readonly testId: string }) {
  return (
    <Typography variant="body2" data-testid={testId} data-code={code}>
      Why: {explain(code) !== code ? `${explain(code)} ` : "No explanation recorded for this code. "}
      <Box component="span" sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize, color: m3.onSurfaceVar }}>{code}</Box>
    </Typography>
  );
}
