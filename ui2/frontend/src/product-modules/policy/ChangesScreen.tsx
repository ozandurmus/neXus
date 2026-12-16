import { useEffect, useState } from "react";

import { listPolicies, listPolicySources, type PolicyMetadata, type PolicyTarget } from "../../auth/adminApi";
import { PRODUCT_NAME } from "../../brand/product";
import { M3Tabs } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { navigateTo, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import type { ChangesView } from "../../app-shell/legacyRoutes";
import { ChangeFeedPanel } from "./ChangeFeedPanel";
import { PolicyChangeInvestigationTab } from "./PolicyChangeInvestigationTab";
import { PolicyChangesTab } from "./PolicyChangesTab";
import { PolicyInstallMonitoringPanel } from "./PolicyInstallMonitoringPanel";
import { policyFailureText } from "./PolicyRuleViewer";
import { sourceOutcomesOf, UNREAD_SOURCE_OUTCOMES, type SourceOutcomes } from "./policyCollectionOutcome";

/**
 * Changes and install (module structure step 8b; UI review 2026-11-05, C3; Fable on section 2.2): "what changed, and what is
 * installed where" is answered in one place, three views of the same rail entry. **Timeline** is the estate-wide feed (user
 * changes, neXus jobs, device events). **Policy rule revisions** is the stored rule history with its before and after and its
 * CSV export; it is also where the Policy screen's old fifth Changes tab went (`?screen=policy&tab=changes` and
 * `/m/policy/rules?tab=changes` rewrite here, their `policy_id` kept as the starting scope). **Policy installation status** is
 * the P1 read-only monitoring of what each target reports as installed; it has no write control (installation writes belong to
 * the future Change module). The view is part of the address (`?view=feed|policy|install`); the old
 * `?screen=operations&tab=changes` address lands on the timeline and `?screen=operations&tab=policy-install` on the install
 * view. **Policy change investigation** (`?view=investigation`) answers "which rule revisions were recorded for these policies in
 * this range and zone, who is evidenced and what does the read cover" from one typed read; it is read-only, shown to
 * `security_admin` (raw) and `replay_viewer` (masked), and refused by the server for every other role. No view says what caused what.
 */
export const CHANGES_VIEWS = ["feed", "policy", "install", "investigation"] as const;

export function changesViewFromUrl(value: string | null): ChangesView {
  return value === "policy" || value === "install" || value === "investigation" ? value : "feed";
}

export function ChangesScreen() {
  const [view, setView] = useState<ChangesView>(() => changesViewFromUrl(urlParam("view")));
  useUrlParamSync("view", (v) => setView(changesViewFromUrl(v)));
  const select = (index: number) => {
    const next = CHANGES_VIEWS[index] ?? "feed";
    setView(next);
    writeUrlParams({ view: next });
  };
  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title="Changes"
        subtitle={`Who changed what, and when, and what each target reports as installed: user changes, ${PRODUCT_NAME} jobs and device events in one timeline, the stored policy rule revisions with their before and after, and the read-only policy installation status.`} />
      <M3Tabs ariaLabel="Changes views" value={CHANGES_VIEWS.indexOf(view)} onChange={select}
        tabs={[
          { label: "Timeline", panel: <ChangeFeedPanel initialDevice={urlParam("device_id") ?? ""} initialVendor={urlParam("vendor") ?? ""} initialActor={urlParam("actor") ?? ""} /> },
          { label: "Policy rule revisions", panel: <PolicyRevisions policyId={urlParam("policy_id") ?? ""} /> },
          { label: "Policy installation status", panel: <PolicyInstallMonitoringPanel /> },
          { label: "Policy change investigation", panel: <PolicyInvestigation /> },
        ]} />
    </ScreenRoot>
  );
}

/** The stored rule history needs the policy catalog and the gateways, which the Policy screen used to pass down. */
function PolicyRevisions({ policyId }: { policyId: string }) {
  const [catalog, setCatalog] = useState<{ policies: PolicyMetadata[]; devices: PolicyTarget[]; outcomes: SourceOutcomes } | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  useEffect(() => {
    let active = true;
    // One extra read: how the newest collection of each source ended. A failed or malformed read is not an answer: every outcome stays UNKNOWN.
    const outcomes = listPolicySources()
      .then((result) => Array.isArray(result?.sources) ? sourceOutcomesOf(result.sources) : UNREAD_SOURCE_OUTCOMES, () => UNREAD_SOURCE_OUTCOMES);
    Promise.all([listPolicies(), outcomes])
      .then(([result, sourceOutcomes]) => { if (active) setCatalog({ policies: result.policies ?? [], devices: result.devices ?? [], outcomes: sourceOutcomes }); })
      .catch((error) => { if (active) setFailure(error); });
    return () => { active = false; };
  }, []);
  if (failure) {
    return isRestricted(failure)
      ? <RestrictedPanel area="Policy rule revisions" />
      : <StatePanel variant="error" title="Stored policies could not be read" body={policyFailureText(failure, "The policy catalog could not be loaded.")} />;
  }
  if (!catalog) return <StatePanel variant="empty" title="Reading the stored policies…" announce="status" />;
  return (
    <PolicyChangesTab policyId={policyId} policies={catalog.policies} devices={catalog.devices} sourceOutcomes={catalog.outcomes}
      openRule={(policy, rule) => navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policy)}&rule=${encodeURIComponent(rule)}`)} />
  );
}

/** The investigation chooses policies from the same catalog the revisions view reads; it adds no route. */
function PolicyInvestigation() {
  const [catalog, setCatalog] = useState<{ policies: PolicyMetadata[]; devices: PolicyTarget[] } | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  useEffect(() => {
    let active = true;
    listPolicies()
      .then(result => { if (active) setCatalog({ policies: result.policies ?? [], devices: result.devices ?? [] }); })
      .catch(error => { if (active) setFailure(error); });
    return () => { active = false; };
  }, []);
  if (failure) {
    return isRestricted(failure)
      ? <RestrictedPanel area="Policy change investigation" />
      : <StatePanel variant="error" title="Stored policies could not be read" body={policyFailureText(failure, "The policy catalog could not be loaded.")} />;
  }
  if (!catalog) return <StatePanel variant="empty" title="Reading the stored policies…" announce="status" />;
  return (
    <PolicyChangeInvestigationTab policies={catalog.policies} devices={catalog.devices}
      openRule={(policy, rule) => navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policy)}&rule=${encodeURIComponent(rule)}`)}
      openPolicy={policy => navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policy)}`)} />
  );
}
