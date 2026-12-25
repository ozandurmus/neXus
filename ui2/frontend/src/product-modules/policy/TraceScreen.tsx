import { useEffect, useState } from "react";

import { listPolicies, type PolicyMetadata } from "../../auth/adminApi";
import { M3Tabs } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { navigateTo, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { NetworkMapPanel } from "./networkmap/NetworkMapPanel";
import { PathAnalysisPanel } from "./PathAnalysisScreen";
import { PolicyLookupTab } from "./PolicyLookupTab";
import { policyFailureText } from "./PolicyRuleViewer";
import { SourceReachPanel } from "./SourceReachPanel";

/**
 * Trace (UI review 2026-11-05, C3; Argon R-20, Fable on section 2.2): "can A reach B" has two honest answers and one
 * screen now asks both. **Topology path** is the existing Path analysis (hop by hop across the held topology);
 * **Policy rule lookup** is the existing Policy > Lookup (which rule of one stored policy decides the flow);
 * **Source reach** (PO 2026-12-24) asks the open question, everything a source reaches by the rules;
 * **Network map** (PO 2026-12-24) draws the held topology and lays a traced path over it. The mode is part of the address
 * (`?screen=trace&mode=path|lookup|reach|map`), so each is a shareable link, and the old
 * `?screen=path_analysis` and `?screen=policy&tab=lookup` addresses land here (see `legacyRoutes`). Advanced fields of
 * the flow forms are collapsed. Nothing is sent to a device in either mode.
 */
export const TRACE_MODES = ["path", "lookup", "reach", "map"] as const;
export type TraceMode = (typeof TRACE_MODES)[number];

export function traceModeFromUrl(value: string | null): TraceMode {
  return TRACE_MODES.find(mode => mode === value) ?? "path";
}

export function TraceScreen() {
  const [mode, setMode] = useState<TraceMode>(() => traceModeFromUrl(urlParam("mode")));
  useUrlParamSync("mode", (v) => setMode(traceModeFromUrl(v)));
  const select = (index: number) => {
    const next = TRACE_MODES[index] ?? "path";
    setMode(next);
    writeUrlParams({ mode: next });
  };
  return (
    <ScreenRoot screenType="tool">
      <ScreenHeader title="Trace"
        subtitle="Follow one flow: the topology path hop by hop, or the rule of one stored policy that decides it; see everything a source reaches by the rules, or the network map. Management intent from stored evidence, never observed traffic; nothing is sent to a device." />
      <M3Tabs ariaLabel="Trace modes" keepMounted value={TRACE_MODES.indexOf(mode)} onChange={select}
        tabs={[
          { label: "Topology path", panel: <PathAnalysisPanel /> },
          { label: "Policy rule lookup", panel: <PolicyLookupMode /> },
          { label: "Source reach", panel: <SourceReachPanel /> },
          { label: "Network map", panel: <NetworkMapPanel /> },
        ]} />
    </ScreenRoot>
  );
}

/** Policy > Lookup as a Trace mode: the stored snapshots are read here, the form is the unchanged lookup form. */
function PolicyLookupMode() {
  const [catalog, setCatalog] = useState<PolicyMetadata[] | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [policy, setPolicy] = useState(() => urlParam("policy_id") ?? "");
  useUrlParamSync("policy_id", (v) => setPolicy(v ?? ""));
  useEffect(() => {
    let active = true;
    listPolicies()
      .then((result) => { if (active) setCatalog(result.policies ?? []); })
      .catch((error) => { if (active) { setFailure(error); setCatalog([]); } });
    return () => { active = false; };
  }, []);
  if (catalog === null) return <StatePanel variant="empty" title="Reading the stored policies…" announce="status" />;
  if (failure) {
    return isRestricted(failure)
      ? <RestrictedPanel area="Policy rule lookup" />
      : <StatePanel variant="error" title="Stored policies could not be read" body={policyFailureText(failure, "The policy catalog could not be loaded.")} />;
  }
  if (catalog.length === 0) {
    return <StatePanel variant="empty" title="No stored policy to look up in"
      body="A lookup reads one collected policy snapshot. None is stored yet; collect a management source from Policy first." />;
  }
  return (
    <PolicyLookupTab policies={catalog} policy={policy}
      selectPolicy={(id) => { setPolicy(id); writeUrlParams({ policy_id: id }); }}
      openRule={(policyId, ruleId) => navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`)} />
  );
}
