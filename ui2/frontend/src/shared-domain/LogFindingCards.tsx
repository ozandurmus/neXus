import { SeverityPill } from "../ui-kit/severity";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { LogScenarioCard } from "../auth/adminApi";
import { StatusChip } from "../ui-kit/M3Widgets";
import { MONO, m3 } from "../theme/m3Theme";
import {
  PROVISIONAL_CAP_WORD, THRESHOLD_CHANGED_WORD, cardCountsLine, cardKey, cardStateWord, cardSuppressionLine, cardTone, incompleteNote, isCapped, isCardSuppressed, isThresholdChanged,
  notEvaluatedLine, provenanceLine, reviewLine, severityRuleLine, shortId, suppressionNotAppliedLine, thresholdLine,
} from "./logFindingCardsModel";

/**
 * The layer C scenario cards of one device (design section 5), shown above the findings table. Read-only: a card is
 * derived by the server from the stored layer A findings and names them; removing a card removes no finding. A card that
 * could not be proven says "not evaluated" with its reason and is never worded as healthy.
 */
/** Without an opener of the caller's own: scroll to the finding when it is on the page. */
function scrollToCardFinding(id: string) {
  document.getElementById(`log-finding-${id}`)?.scrollIntoView?.({ block: "nearest" });
}

function Card({ card, goToFinding }: { readonly card: LogScenarioCard; readonly goToFinding: (id: string) => void }) {
  const notEvaluated = notEvaluatedLine(card);
  const rule = severityRuleLine(card);
  const threshold = thresholdLine(card);
  const review = reviewLine(card);
  const suppressed = cardSuppressionLine(card);
  const notApplied = suppressionNotAppliedLine(card);
  return (
    <Box data-testid="log-finding-card" data-card={card.card_id} data-state={card.state} data-severity={card.severity ?? ""} data-review-state={card.review_state} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.5 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        {card.state === "RAISED" ? <SeverityPill severity={card.severity} label={cardStateWord(card)} dense /> : <StatusChip tone={cardTone(card)} label={cardStateWord(card)} dense />}
        {isCardSuppressed(card) && <StatusChip tone="neutral" label="SUPPRESSED" dense />}
        <Typography sx={{ fontWeight: 650, fontSize: 14 }}>{card.name}</Typography>
        <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurfaceVar }}>{card.card_id}</Typography>
      </Stack>
      <Typography data-testid="card-counts" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{cardCountsLine(card)}</Typography>
      {notEvaluated && <Typography data-testid="card-not-evaluated" variant="body2" sx={{ mt: 0.75 }}>{notEvaluated}</Typography>}
      {isCapped(card) && <Typography data-testid="card-capped" variant="body2" sx={{ mt: 0.75, fontWeight: 600 }}>{PROVISIONAL_CAP_WORD}</Typography>}
      {isThresholdChanged(card) && <Typography data-testid="card-threshold-changed" variant="body2" sx={{ mt: 0.75, fontWeight: 600 }}>{`Threshold changed: ${THRESHOLD_CHANGED_WORD}`}</Typography>}
      {threshold && <Typography data-testid="card-threshold" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{threshold}</Typography>}
      {rule && <Typography data-testid="card-rule" variant="body2" sx={{ mt: 0.5 }}>{rule}</Typography>}
      <Typography data-testid="card-provenance" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{provenanceLine(card)}</Typography>
      {suppressed && <Typography data-testid="card-suppression" variant="body2" sx={{ mt: 0.5, fontWeight: 600 }}>{suppressed}</Typography>}
      {notApplied && <Typography data-testid="card-suppression-not-applied" variant="body2" sx={{ mt: 0.5, fontWeight: 600 }}>{notApplied}</Typography>}
      {review && <Typography data-testid="card-review" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{review}</Typography>}
      {card.state === "RAISED" && card.evidence.length > 0 && (
        <Box component="dl" data-testid="card-evidence" sx={{ m: 0, mt: 0.75, display: "grid", gridTemplateColumns: "minmax(0, 2fr) minmax(0, 3fr)", columnGap: 1.5, rowGap: 0.25 }}>
          {card.evidence.map((l, i) => (
            <Box key={`${l.label}-${i}`} sx={{ display: "contents" }}>
              <Typography component="dt" variant="caption" sx={{ color: m3.onSurfaceVar }}>{l.label}</Typography>
              <Typography component="dd" variant="caption" sx={{ m: 0, fontFamily: MONO, overflowWrap: "anywhere" }}>{l.value}</Typography>
            </Box>
          ))}
        </Box>
      )}
      {card.action_text && <Typography data-testid="card-action" variant="body2" sx={{ mt: 0.75 }}>{card.action_text}</Typography>}
      {card.finding_ids.length > 0 && (
        <Stack direction="row" spacing={0.75} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mt: 0.75 }} data-testid="card-findings">
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`Findings read (${card.finding_ids.length}):`}</Typography>
          {card.finding_ids.map((id) => (
            <Typography key={id} component="a" role="link" tabIndex={0} variant="caption" data-finding-ref={id}
              onClick={() => goToFinding(id)} onKeyDown={(e: React.KeyboardEvent) => { if (e.key === "Enter") goToFinding(id); }}
              sx={{ fontFamily: MONO, cursor: "pointer", textDecoration: "underline" }}>
              {shortId(id)}
            </Typography>
          ))}
        </Stack>
      )}
    </Box>
  );
}

export function LogFindingCards({ cards, complete, onOpenFinding = scrollToCardFinding }: {
  readonly cards: readonly LogScenarioCard[]; readonly complete?: boolean; readonly onOpenFinding?: (id: string) => void;
}) {
  const note = incompleteNote({ cards_complete: complete });
  if (cards.length === 0 && !note) return null;
  return (
    <Stack spacing={1} data-testid="log-finding-cards">
      <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650 }}>{`Scenario cards (${cards.length})`}</Typography>
      {cards.map((c) => <Card key={cardKey(c)} card={c} goToFinding={onOpenFinding} />)}
      {note && <Typography data-testid="log-finding-cards-incomplete" variant="caption">{note}</Typography>}
    </Stack>
  );
}
