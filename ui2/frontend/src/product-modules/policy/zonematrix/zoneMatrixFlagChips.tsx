import type { ReactNode } from "react";
import Stack from "@mui/material/Stack";

import { StatusChip } from "../../../ui-kit/M3Widgets";
import {
  OUTSIDE_HEADLINE_LABEL, OUTSIDE_HEADLINE_SENTENCE, anyOutsideHeadline, flagMeaning,
} from "./zoneMatrixFlagMeanings";

/**
 * The flag chips of one finding: each flag keeps its words and carries what it means as the chip title;
 * one extra neutral chip says when the finding is listed but not counted in the headline.
 * `special` lets a tab render a flag of its own (the Violations tab does so for BECAME_UNDECIDED).
 */
export function FlagChips({ flags, special }: {
  readonly flags: readonly string[];
  readonly special?: (token: string) => ReactNode | null;
}) {
  return (
    <Stack direction="row" gap={0.5} flexWrap="wrap">
      {flags.map((x) => {
        const own = special?.(x) ?? null;
        if (own) return own;
        const m = flagMeaning(x);
        return <StatusChip key={x} tone="neutral" label={m.word} title={m.sentence} />;
      })}
      {anyOutsideHeadline(flags)
        ? <StatusChip key="outside-headline" tone="neutral" label={OUTSIDE_HEADLINE_LABEL} title={OUTSIDE_HEADLINE_SENTENCE} />
        : null}
    </Stack>
  );
}
