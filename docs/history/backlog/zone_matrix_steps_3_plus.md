# Zone matrix steps 3 and later (designed, not built)

status: automated_validated · target: After step 2 (batch 4)

Step 3 (evaluation engine, on-demand Evaluate tab, V228 witness audit kind) implemented and AUTOMATED_VALIDATED on synthetic fixtures 2026-11-15; steps 4+ remain planned; real-environment counts-only measurement on the largest stored policies still pending (docs/design/ZONE_MATRIX_STEP3_SCALE_MEASUREMENT.md).

2026-11-16 backlog refresh (origin/main db9b2ecd, live through batch 14, schema V242): step 3 is live on main (commit 'Zone matrix step 3: evaluation engine, on-demand Evaluate tab and witness audit kind', migration V228); steps 4 and later stay designed and not built, and the real-environment scale measurement is still pending.

2026-11-26 backlog truth (base de37c67a): this umbrella is superseded by the per-step items; its title (steps 4 and later designed, not built) is no longer true. On main: step 3 (evaluation engine, Evaluate tab, V228); step 4a (finding lifecycle and staleness, 24 h interim threshold); step 4b-1 (V267 durable runs and findings); step 4b-2 (lifecycle, triggers, routes and tabs, on-demand run route, audited witness read, coverage strip on every tab); step 5 (Overview attention row); step 6a (evidence report content builder); step 6b-1 (evidence report input assembler); step 7a and 7b (Palo Alto applications by name). Open: step 6b-2 (report catalogue, route, stored file with audit-row sha256, rights, ZM-38 appendix), the step 7 remainder, and the real-environment counts-only measurement on the largest stored policies (ZM-12) plus the heap ceiling and interactive p95 (ZM-39). Read zone_matrix_delivery, zone_matrix_step_4b2, zone_matrix_step_6b_evidence_report_wiring and zone_matrix_step_7_remaining instead. Status and priority unchanged on purpose; automated validation only.

2026-12-18 (target pointer cleanup for GOV.ORCH.9 budget; full earlier target string preserved verbatim): umbrella; superseded by the per-step items named in its note

2026-12-24 backlog truth: Closed as a superseded umbrella (its 2026-11-26 note). Steps are on main and the remaining work is tracked on zone_matrix_delivery, zone_matrix_step_4b2, zone_matrix_step_7_remaining and their children. Missing proof: the real-environment runs (ZM-12, ZM-39), held by those rows.
