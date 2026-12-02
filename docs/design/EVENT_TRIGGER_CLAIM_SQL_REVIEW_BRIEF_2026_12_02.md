# Review brief: event-trigger branch in the job claim statement (lanes G1457 -> G1477 -> G1529)

Status: review brief (read-only request), 2026-12-02.

You are an independent reviewer. Read only. Review the change on this checkout relative to origin/main (`git diff origin/main...HEAD`), focused on:
- ui2/job-engine/src/main/java/com/securityexpert/nexus/ui2/jobs/lease/ClaimStatementText.java (the single atomic claim statement used for every job)
- ui2/persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/jobrecords/JooqJobLeaseDao.java
- the V291 migration (event_trigger_settings, jobs.trigger_* columns) under ui2/service/src/main/resources/db/migration/
- tools/e2e/hosta_preview_e2e.py placeholder handling and the tests that pin the claim (ClaimIsAtomicNoReadThenWriteTest, JobWindowAdmissionTest, EventTriggerClaimBindingsTest)
- docs/history/backlog/policy_change_event_trigger__claim_column_and_settings.md (authority quotes)

Controlling documents: docs/design/PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md (FROZEN; Q6 six safeguards) and docs/design/POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md (DRAFT, investigation only). The PO waived the 1-day SIEM fact check (B12) for the Check Point pilot on 2026-11-30 23:45, with safeguards; the live switch stays OFF until the PO turns it on.

Answer, each with file:line evidence:
1. Ordinary jobs (trigger_window_exemption NULL): is the claim result (which rows, order, locking, window/capacity/ownership predicates) provably unchanged? Any risk of a changed plan, extra row locks, or a predicate now evaluated differently (NULL handling in the CASE)?
2. Exempt jobs: with no event_trigger_settings rows, or any of GLOBAL/VENDOR/EVENT_SOURCE disabled, is an exempt job never claimed? Is the 01:45-03:00 blackout computed in the right zone and on the right day around midnight and DST (Europe/Istanbul has no DST, confirm the code does not assume one)?
3. Concurrency: the claim stays one atomic statement (no read-then-write)? The settings sub-selects inside the claim: any lock/consistency concern under concurrent settings updates?
4. Migration V291: additive and safe on a live table of jobs (locks, defaults, NOT NULL on large tables, index builds)? Rollback story?
5. Authority: is every behaviour backed by a FROZEN clause, given the B12 waiver? Name any gap.
6. Verdict: SHIP / SHIP_WITH_EDITS (list exact edits) / DO_NOT_SHIP (why).
