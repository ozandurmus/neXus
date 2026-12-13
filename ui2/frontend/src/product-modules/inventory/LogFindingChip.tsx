import type { LogFindingChipData } from "../../auth/adminApi";
import Typography from "@mui/material/Typography";
import { m3 } from "../../theme/m3Theme";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { chipCaption, chipCoverageText, chipLabel, chipTone } from "./logFindingsModel";

/**
 * The log chip of one device (design section 9): the worst open finding and its count, or the coverage state when there is
 * nothing to count. The coverage caption sits on the row under the chip (not only on hover: a touch screen, a screenshot or a
 * printed page has no hover); the hover text keeps the full sentence. A device with incomplete coverage is never green.
 */
export function LogFindingChip({ chip }: { readonly chip: LogFindingChipData }) {
  // A payload without coverage keeps the title honest: the server text alone, no invented coverage sentence.
  const title = chip.coverage ? `${chip.text}. ${chipCoverageText(chip.coverage)}.` : chip.text;
  const caption = chipCaption(chip);
  return (
    <span
      data-testid="log-finding-chip"
      data-state={chip.state}
      style={{ display: "inline-flex", flexDirection: "column", alignItems: "flex-start", minWidth: 0, maxWidth: "12rem" }}
    >
      <StatusChip tone={chipTone(chip)} label={chipLabel(chip)} dense title={title} />
      {caption && (
        <Typography
          component="span"
          variant="caption"
          data-testid="log-finding-chip-caption"
          title={title}
          sx={{ fontSize: 10, lineHeight: "13px", color: m3.onSurfaceVar, maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: caption.includes("(history ") ? "normal" : "nowrap" }}
        >
          {caption}
        </Typography>
      )}
    </span>
  );
}
