import { useEffect, useMemo, useState } from "react";
import { getPolicyRuleLedger } from "../auth/adminApi";
import { LEDGER_LOADING, LEDGER_UNAVAILABLE, parseRuleLedger, type RuleLedgerLoad } from "./ruleLedgerWords";
import type { RuleLedgerEntry } from "../auth/adminApi";

/** The route takes at most this many rule ids per call. */
export const LEDGER_RULE_CHUNK = 200;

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
    const chunks: string[][] = [];
    for (let i = 0; i < ruleIds.length; i += LEDGER_RULE_CHUNK) chunks.push(ruleIds.slice(i, i + LEDGER_RULE_CHUNK));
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
