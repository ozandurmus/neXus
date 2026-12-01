# PO Decision Record — 2026-11-30: event trigger, fact-check waiver for the Check Point pilot

## Status

**RATIFIED — PO APPROVED 2026-11-30 23:45.** Amends `PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md`
(FROZEN) §2 for the Check Point pilot only; every other clause of that record stands unchanged.

## 1. Source

- 2026-11-30 23:45: the Product Owner answered the orchestrator's multiple-choice question with
  "Kontrolsüz CP pilotu, korumalarla (Önerilen)" (the Check Point pilot without the fact check, with the safeguards).
- 2026-12-02 00:25: the Product Owner confirmed that the live switch stays OFF until the Product Owner turns it on
  together with the orchestrator.
- Recorded on 2026-12-02 because the Fable review `FABLE_EVENT_TRIGGER_CLAIM_SQL_REVIEW_2026_12_02.md` (finding 5,
  blocking) found the waiver nowhere in the repository.

## 2. Decision

1. **Waiver.** The 1-day read-only SIEM / collector fact check of the 2026-11-26 record §2 and §3 is waived for the
   Check Point pilot (`Q3`, `Q5` Phase 1, `cp_policy_collect`) only. It still gates `Q1` feed selection, `Q9` ingress
   selection and every other vendor; this record does not select a feed or an ingress path.
2. **Sequencing.** Migration `V291__event_trigger_claim_column_and_settings.sql` (the dedicated claim column and the
   `event_trigger_settings` table, `Q6` safeguards 1 and 4) may be committed and applied before the fact check.
3. **Supporting columns.** `jobs.trigger_vendor` and `jobs.trigger_event_source_id` are accepted as safeguard-4
   supporting columns: they carry the opaque keys the claim statement needs to read the per-vendor and
   per-`event_source` switch rows. They are not identities and are never joined on a hostname.
4. **Named literals.** The submitting actor of an event-triggered job is `system:event-trigger`. The Phase 1 scope
   literals are: exemption `EVENT_TRIGGERED_POLICY` (`EVENT_TRIGGERED_CONFIG` has no Phase 1 capability and cannot be
   set), capability and job type `cp_policy_collect`, vendor `CHECK_POINT`, and `window_bypass_role` NULL. V291's
   scope CHECK enforces these literals.
5. **Safeguards together.** All six `Q6` safeguards must still be enforced together before any producer sets
   `jobs.trigger_window_exemption`. Until then no code path sets the column, and the claim branch stays inert.
6. **Live switch.** The live switch stays OFF (V291 seeds GLOBAL and the `CHECK_POINT` vendor row OFF) until the
   Product Owner turns it on together with the orchestrator. No agent turns it on.

## 3. Non-scope

No gate row, device command, frequency, Kubernetes manifest or `nftables` edit is authorized here. Safeguard 2
(`gate_registry.max_frequency` caps) and the submit-path parts of safeguards 3, 5 and 6 remain open under the
`policy_change_event_trigger__*` backlog items.
