import { useEffect, useState } from "react";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";

import { listPolicies, type PolicyMetadata } from "../../auth/adminApi";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { navigateTo, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { PolicyOfflineTab, type RuleUsageMode } from "./PolicyOfflineTab";
import { policyOptionLabel } from "./PolicyLookupTab";
import { policyFailureText } from "./PolicyRuleViewer";
import { RuleUsageLedgerPanel } from "./RuleUsageLedgerPanel";
import { RuleUsageLedgerCalendar } from "./RuleUsageLedgerCalendar";

/**
 * `?mode=rule|policy` names the analysis; anything else is `auto`: the uploaded file decides (a log with a rule column is
 * a whole-policy analysis, PO 2026-11-30; a log without one is a One rule analysis, the contract's default).
 */
export const ruleUsageModeFromUrl = (value: string | null): RuleUsageMode | "auto" => (value === "policy" || value === "rule" ? value : "auto");

/**
 * Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md; ledger amendment section 13, PO 2026-11-30), under Policy and changes.
 * One uploaded log export is checked against the stored policies: in each rule, which objects carried traffic in that
 * period and which never did. The upload names no policy and no device: a log with a rule column finds its own policies
 * (D17). A policy is chosen only to read the analyses stored for it, for a log without a rule column, or for a One rule
 * analysis. The mode and the policy are part of the address, so a view is a shareable link; the old Offline analysis
 * addresses land here in Whole policy mode (`legacyRoutes`).
 */
export function RuleUsageScreen() {
  const [catalog, setCatalog] = useState<PolicyMetadata[] | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [policy, setPolicy] = useState(() => urlParam("policy_id") ?? "");
  const [mode, setMode] = useState<RuleUsageMode | "auto">(() => ruleUsageModeFromUrl(urlParam("mode")));
  const [ruleParam, setRuleParam] = useState(() => urlParam("rule") ?? "");
  useUrlParamSync("policy_id", (v) => setPolicy(v ?? ""));
  useUrlParamSync("mode", (v) => setMode(ruleUsageModeFromUrl(v)));
  useUrlParamSync("rule", (v) => setRuleParam(v ?? ""));
  useEffect(() => {
    let active = true;
    listPolicies()
      .then((result) => { if (active) setCatalog(result.policies ?? []); })
      .catch((error) => { if (active) { setFailure(error); setCatalog([]); } });
    return () => { active = false; };
  }, []);
  const known = catalog !== null && catalog.some((p) => p.id === policy) ? policy : "";
  // A rule belongs to one stored snapshot: `rule=` counts only beside a known policy. A rule named in the address, with no explicit
  // mode, is a One rule analysis of that rule; an explicit `mode=policy` is honoured and the rule is kept for the switch back.
  const ruleId = known ? ruleParam : "";
  const shownMode: RuleUsageMode | "auto" = mode === "auto" && ruleId ? "rule" : mode;
  const label = (id: string) => { const found = (catalog ?? []).find((p) => p.id === id); return found ? policyOptionLabel(found, catalog ?? []) : id; };
  return (
    <ScreenRoot screenType="tool">
      <ScreenHeader title="Rule object usage"
        subtitle="Upload a log export for a period. Each row is matched to its rule in the stored policies, and every object of that rule is reported as used or not seen. A log with a rule column finds its own policy." />
      {catalog === null ? <StatePanel variant="empty" title="Reading the stored policies…" announce="status" />
        : failure ? (isRestricted(failure)
          ? <RestrictedPanel area="Rule object usage" />
          : <StatePanel variant="error" title="Stored policies could not be read" body={policyFailureText(failure, "The policy catalog could not be loaded.")} />)
        : catalog.length === 0 ? <StatePanel variant="empty" title="No stored policy to analyse against"
            body="Rule object usage reads the collected policy snapshots. None is stored yet; collect a management source from Policy first." />
        : <><PolicyOfflineTab policy={known} mode={shownMode} policyLabel={label} ruleId={ruleId || null}
            onRuleId={(id) => writeUrlParams({ rule: id, mode: shownMode === "auto" ? null : shownMode })}
            onMode={(value) => { setMode(value); writeUrlParams({ mode: value }); }}
            openRule={(ruleId, policyId) => navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`)}
            policyPicker={<TextField select fullWidth size="small" label="Policy snapshot" value={known}
              onChange={(e) => { setPolicy(e.target.value); writeUrlParams({ policy_id: e.target.value, rule: null, mode: shownMode === "auto" ? null : shownMode }); }}>
              <MenuItem value="">No policy chosen</MenuItem>
              {catalog.map((p) => <MenuItem key={p.id} value={p.id}>{policyOptionLabel(p, catalog)}</MenuItem>)}
            </TextField>} />
          {known && <RuleUsageLedgerPanel policy={known} targets={catalog.find((p) => p.id === known)?.targets ?? []} />}
          {known && <RuleUsageLedgerCalendar policy={known} />}</>}
    </ScreenRoot>
  );
}
