# Zone matrix Zones tab: zone definition gap rules

status: done · target: ZONE_MATRIX_CONTRACT 3.3 and 7.1

Contract 3.3 lists rules whose addresses touch unassigned private ranges as "zone definition gap" rules on the Zones tab, and 7.1 repeats it for the tab. The stored summary route already returns them (`zone_definition_gaps`, `zone_definition_gaps_complete`, `zone_definition_gaps_total`, `_returned`, `_more`, `_more_text`, `_capped`); only the Evaluate tab drew a list. The Zones tab reads the summary the screen already loads and shows the section "Zone definition gaps" in every state: loading, failed, no stored evidence (UNKNOWN, not zero), partial (at least N), empty and complete, and a capped list with "+N more". Rows carry the count of unassigned private ranges only; the route gives no addresses. Frontend only, no new request, no migration.
