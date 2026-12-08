import { useEffect, useMemo, useState } from "react";
import { getPolicyRuleLedger } from "../../auth/adminApi";
import { LEDGER_LOADING, LEDGER_UNAVAILABLE, parseRuleLedger, type RuleLedgerLoad } from "./ruleLedgerWords";
import type { RuleLedgerEntry } from "../../auth/adminApi";

/** The route takes at most this many rule ids per call. */
export const LEDGER_RULE_CHUNK = 200;
/** The ids travel in the query string; a request line over the server's header limit (8 KB) is refused, so a chunk also stays under this many encoded characters. */
export const LEDGER_QUERY_BUDGET = 3000;

/** Splits the ids into calls bounded by both the id count and the encoded query length. */
export function chunkRuleIds(ruleIds: readonly string[]): string[][] {
  const chunks: string[][] = [];
  let current: string[] = [];
  let size = 0;
  for (const id of ruleIds) {
    const cost = "&rule=".length + encodeURIComponent(id).length;
    if (current.length > 0 && (current.length >= LEDGER_RULE_CHUNK || size + cost > LEDGER_QUERY_BUDGET)) { chunks.push(current); current = []; size = 0; }
    current.push(id);
    size += cost;
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

/**
 * The ledger facts of the rules of the visible page, read after the page has rendered. A failed, malformed or empty answer is
 * `unavailable` ("Log evidence unavailable") and never blocks the table; a page whose policy changes starts again at `loading`,
 * so one policy's facts are never shown on another's rules.
 */
export function useRuleLedger(policyId: string | undefined, ruleIds: readonly string[]): RuleLedgerLoad {
  const key = useMemo(() => ruleIds.join("\u0000"), [ruleIds]);
  const [state, setState] = useState<{ key: string; policyId: string; load: RuleLedgerLoad } | null>(null);
  useEffect(() => {
    if (!policyId || ruleIds.length === 0) return;
    let active = true;
    const chunks = chunkRuleIds(ruleIds);
    void Promise.all(chunks.map(chunk => getPolicyRuleLedger(policyId, chunk))).then(answers => {
      const entries = new Map<string, RuleLedgerEntry>();
      for (const answer of answers) {
        const part = parseRuleLedger(answer);
        if (!part) return LEDGER_UNAVAILABLE;
        part.forEach((entry, id) => entries.set(id, entry));
      }
      return { status: "ready", entries } as RuleLedgerLoad;
    }, () => LEDGER_UNAVAILABLE).then(load => { if (active) setState({ key, policyId, load }); });
    return () => { active = false; };
    // The ids are the page's: a new key is a new page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policyId, key]);
  if (!policyId || ruleIds.length === 0) return LEDGER_UNAVAILABLE;
  return state && state.key === key && state.policyId === policyId ? state.load : LEDGER_LOADING;
}
