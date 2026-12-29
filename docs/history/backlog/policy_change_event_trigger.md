# Policy change event trigger: collect a policy minutes after a policy-installed syslog event (DRAFT design, PO questions open)

status: planned · target: docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md

2026-11-27 state sync: still planned, design DRAFT. On main as pure Java or tooling only, with no listener, route, migration, manifest or pod: webhook envelope verifier 866b8ff1, kill-switch and aiview projection 6bbde983, internal submit bearer verifier 3163afa7, opt-in Panorama skip-hits seam b164c55d, mTLS pin and transport guard plus module fence test 66b552a1, fact-check gate tool 7b11a2c0, FC-6 counts-only harness 66b552a1 (not run), runtime contract role registration 201e1c48. PO decision record c3ac2b26. Nothing is deployed or real-environment validated; the remaining work is not recorded as shipped.

2026-11-29 queue truth: waits for the PO decisions on the DRAFT (DO NOT FREEZE) design and the 1-day SIEM/collector fact check run by the PO; source docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md

2026-11-29 epic split (PO 2026-11-29): 7 P1 children, 3 done, 4 open: policy_change_event_trigger__intake_security (done); policy_change_event_trigger__killswitch_panel (done); policy_change_event_trigger__collector_bounds (done); policy_change_event_trigger__fact_check (open); policy_change_event_trigger__scheduling_safeguards (open); policy_change_event_trigger__intake_pod (open); policy_change_event_trigger__cp_pilot (open). Each child's title carries its done criterion. The design stays DRAFT -- DO NOT FREEZE; the PO approved the Q1-Q9 package and the fact-check plan (PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md, FROZEN), which says migrations, manifests and gate rows follow only after the fact check. The fact-check gate tool (7b11a2c0) and the FC-6 harness (66b552a1) are inputs to the fact-check child. Epic status (planned) left as it was.

2026-12-24 backlog truth: waits for PO decision. Design is DRAFT; open children name their own waits.

2026-12-29 backlog truth audit: PARTLY. Missing: Fact check and pilot measurement; the design is still DRAFT and the switches are off. On main: EventTriggerPolicyRunner, EventTriggerPolicyRunnerPostgresTest, V291. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
