import { Box, Typography } from "@mui/material";

import type { RuleLedgerDetail } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { COVERAGE_WORD_ORDER, countLabel, coverageDayWord, dayText } from "./ledgerObjectWords";

/**
 * Day by day, why a day of the rule did or did not count (ledger amendment sections 6.4 and 13 "Rule detail"). It takes the rule
 * detail answer and makes no request. Only COVERED looks counted; the word is also the cell's text (title and aria-label), so colour
 * is never the only carrier. An answer without the keys (an older server) draws nothing; UNKNOWN or an unknown word is never drawn as covered.
 */

const plural = (n: number, one: string, many: string) => `${countLabel(n)} ${n === 1 ? one : many}`;

export function RuleCoverageDays({ detail }: { readonly detail: Pick<RuleLedgerDetail, "coverageDayList" | "coverageDayListNotShown" | "coverageWordCounts"> }) {
  const list = detail.coverageDayList;
  if (!Array.isArray(list)) return null;
  if (list.length === 0) return <Typography variant="body2" data-coverage-empty>No coverage day is recorded for this rule.</Typography>;
  const counts = detail.coverageWordCounts ?? {};
  const known = COVERAGE_WORD_ORDER.filter(word => (counts[word] ?? 0) > 0);
  const other = Object.keys(counts).filter(word => !COVERAGE_WORD_ORDER.includes(word) && counts[word] > 0);
  const notShown = typeof detail.coverageDayListNotShown === "number" && detail.coverageDayListNotShown > 0 ? detail.coverageDayListNotShown : 0;
  const oldestFirst = [...list].reverse();
  return <Box data-coverage-days sx={{ display: "grid", gap: 0.75 }}>
    {(known.length > 0 || other.length > 0) && <Typography variant="body2" data-coverage-counts>
      Days on record (days the ledger holds a coverage word for this rule): {[...known, ...other].map(word => {
        const words = coverageDayWord(word);
        return `${countLabel(counts[word])} ${words.short}${words.counted ? "" : ` (${words.explain})`}`;
      }).join(" · ")}
    </Typography>}
    <Box component="ul" aria-label="Coverage days of the rule, oldest first" sx={{ display: "flex", flexWrap: "wrap", gap: "2px", listStyle: "none", m: 0, p: 0, alignItems: "center" }}>
      {notShown > 0 && <Typography component="li" variant="caption" data-coverage-older sx={{ color: m3.onSurfaceVar, mr: 0.75 }}>+{countLabel(notShown)} older {notShown === 1 ? "day" : "days"}</Typography>}
      {oldestFirst.map((entry, index) => {
        const words = coverageDayWord(entry.word);
        const nearest = entry.basis === "SNAPSHOT_NEAREST";
        const missing = typeof entry.missingGateways === "number" && entry.missingGateways > 0 ? `, ${plural(entry.missingGateways, "gateway", "gateways")} missing` : "";
        const label = `${dayText(entry.day)}: ${words.short}${missing}${nearest ? ", attributed to the nearest earlier snapshot" : ""}`;
        return <Box component="li" key={`${entry.day}:${index}`} sx={{ display: "inline-flex" }}>
          <Box component="span" role="img" aria-label={label} title={label} data-day={entry.day} data-word={entry.word} data-counted={words.counted ? "true" : "false"} data-basis={entry.basis ?? undefined}
            sx={{
              width: 10, height: 14, boxSizing: "border-box", borderRadius: "2px", fontSize: "9px", lineHeight: "12px", textAlign: "center", color: m3.onSuccess,
              border: `1px solid ${words.counted ? m3.success : m3.outline}`, background: words.counted ? m3.success : "transparent",
              borderBottomStyle: nearest ? "dashed" : "solid", borderBottomWidth: nearest ? "3px" : "1px",
            }}>{nearest ? "·" : ""}</Box>
        </Box>;
      })}
    </Box>
    <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-coverage-legend>
      One cell per day, oldest left. Filled: counted as a covered day. Hollow: not counted; hover or read the cell for the reason. A dashed base: the day was attributed to the nearest earlier snapshot.
    </Typography>
  </Box>;
}
