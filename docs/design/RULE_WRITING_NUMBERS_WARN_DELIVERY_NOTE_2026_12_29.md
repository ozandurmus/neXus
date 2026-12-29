# Rule writing: Panorama's own rehearsal checklist; numbers warn, never refuse

## Status

Delivery note, 2026-12-29. Not an authority. The rules are in `RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md` (FROZEN,
amended 2026-12-29) and `RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md` (FROZEN, amended 2026-12-29). It closes the points
`PAN_RULE_WRITING_DELIVERY_NOTE_2026_12_29.md` reported as open.

## What changed

- **Rehearsal facts.** Palo Alto has its own list (`PanRehearsalFacts`): one fact per request line still to be proven in a
  rehearsal (P1-P4, P6, P7, Q1-Q5, A1-A7), the validation (V2), the proven take back and the removed lock. An order asks
  only for the lines it would send. One rehearsal of the order closes them. The job page of a Palo Alto write job shows each
  line as "Proven" or "Open". The real run stays switched off (`PanRuleWriting.REAL_RUN_SWITCHED_ON=false`), so the page
  still gives that as the reason a real run is shut.
- A rehearsal made before this change does not hold the new facts; it has to be run again.
- **Numbers warn** on both vendors (table below).
- **Predefined services.** `service-http` and `service-https` count as the fixed list when no scope read holds the name; in
  the change program's live proof and in the planner's "already there" check.
- **Migration** `V496__rule_change_write_change_count_warns.sql` (number reserved for this lane): the table of V474 refused
  more than 100 changes by a constraint, so the warning could not be stored without it.
- No new request line, gate row change, commit in a rehearsal, push or install.

## Numbers in rule writing

Paths are below `ui2/`; line numbers are of this delivery.

### Turned into a warning

| Number | Where | Before | Now |
|---|---|---|---|
| 200 new rules a day (setting) | `persistence/.../rulechange/RuleChangeSettingsRepository.java:28`; checked in `service/.../change/RuleChangeWriteService.java:221`, `RuleChangeRunService.java:164`, `worker-change/.../cp/CpWriteRun.java:196`, `pan/PanWriteRun.java:218` | refused on Check Point (job, approval, run) | warns on both |
| 3 new rules per job (setting) | `RuleChangeSettingsRepository.java:31`, `db/migration/V475__rule_change_job_rule_limit.sql:4`; checked in `RuleChangeWriteService.java:224`, `RuleChangeRunService.java:167`, `CpWriteRun.java:188`, `PanWriteRun.java:210` | refused a real run (`STEP_LIMIT`) | warns |
| 100 changes per job | `RuleChangeWriteService.java:50`; `db/migration/V474__rule_change_write_jobs.sql:44` | refused (`TOO_MANY_CHANGES`, and the table) | warns; the table holds any count (V496) |
| 500 operations per order | `platform-core/.../policyedit/EditOrder.java:16`, `service/.../change/EditCompiler.java:99` | refused (`TOO_MANY_OPERATIONS`); not named in the brief | warns |
| 499 chosen positions of a tightening preview | `service/.../policy/RuleTighteningWritePreview.java:38` | the pattern refused a longer list | no count cap |

The manager's behaviour above 100 changes in one publish or commit is `UNKNOWN`. The contract called 100 a Check Point
recommendation, not a limit of the API, so it is a warning.

### Left: they bound a warning figure and refuse no job

| Number | Where |
|---|---|
| day figure 1 to 10,000 | `RuleChangeSettingsRepository.java:29`, `V474:70`, `service/.../rulechange/RuleChangeSettingsController.java:245`, `frontend/.../RuleChangeSettingsPage.tsx:79` |
| job figure 1 to 100 | `RuleChangeSettingsRepository.java:32`, `V475:5`, `RuleChangeSettingsController.java:246`, `RuleChangeSettingsPage.tsx:82` |

A job figure above 100 cannot be stored; raising that needs a migration. The settings page shows both figures for Check Point
managers only, so a Panorama manager uses 200 and 3.

### Left: technical limits, not policy numbers

| Number | Where | Why it stays |
|---|---|---|
| names 63 (Panorama rule, object), 100 (Check Point object), comment or description 1,024 | `platform-core/.../policyedit/NameLimit.java:40-45`, `worker-change/.../pan/PanRuleState.java:30` | limits of the manager's fields |
| group nesting 32 | `service/.../change/EditContainment.java:26`, `PanEditCompiler.java:48`, `worker-change/.../pan/PanLiveObjects.java:27`, `platform-core/.../policy/PanoramaPolicyMapper.java:425` | ends a walk over a cycle; deeper is unproven, not written |
| device group depth 16 | `worker-change/.../pan/PanAnswers.java:227` | an answer deeper than that is not understood |
| one answer of a manager 32 MiB (Check Point), 64 MiB (Panorama) | `worker-change/.../cp/CpRuleChangeClient.java:62`, `pan/PanRuleChangeClient.java:91` | the change program's memory |
| job name 120, reason 5 to 500 characters | `service/.../change/RuleChangeJobService.java:38`, `RuleChangeRunService.java:797` | input fields |
| checked list 50,000 lines | `service/.../change/RuleListResolver.java:35` | not rule writing (lists for disable and delete); memory |

The stored text of a gate row (`V474__rule_change_write_jobs.sql:1352`) still says "at most 100 changes in one publish and
200 new rules a day per manager". It is a note for people, nothing reads it, and this lane changes no gate row.

## Recorded, not built: another administrator's validation error

V2 is `validate partial` with `device-and-network` excluded. The request names no account and no device group, so it
validates more than what the job wrote. Whether a pending validation error of another administrator fails it is `UNKNOWN`
(request list, V2 and T10); the request form does not rule it out. If it does:

| What the job sees | Reason of the job | Words on the job page |
|---|---|---|
| the request is refused | `VALIDATE_REFUSED` | "The manager refused the validation, so everything was taken back." |
| no end of the validation job | `VALIDATE_NOT_SEEN` | "The end of the validation was not seen, so everything was taken back." |
| the validation job fails | `VALIDATE_FAILED` | "The manager's validation failed, so everything was taken back." |
| it succeeds with warning lines | `VALIDATE_WARNED` | "The manager's validation gave a warning, so everything was taken back. A warning is never passed over." |

The job takes back what it wrote, removes its lock and stops. The run log says "validation job N ended OK" or "without OK
with X detail and Y warning lines" (counts only, not the error text, and not whose error it is). The fact V2 stays open, so
a real run of the order stays shut; a person reads the validation job on Panorama. While such an error stands, every
rehearsal could fail the same way.
