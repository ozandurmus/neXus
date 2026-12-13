# Rule search: schedule, expiring, recurring fields - done when the rule query accepts the three fields with three-valued truth

status: done · target: PolicyRuleQuery schedule fields

2026-12-01: The rule query gains `schedule='always|active|upcoming|expired'`, `expiring=true|false` and `recurring=true|false`, all
read through `PolicyRuleMetrics.time` exactly as `expired` and `time` do; what status and expiring compute is unchanged. A rule whose
schedule is UNKNOWN (Check Point with no time reference, an unreadable schedule, an unknown timezone before the 26 h proof, a
FortiGate schedule not collected) never matches a clause or its negation. Query fields and the help text only; no migration, gate row
or device command. Automated validation only, no real-environment claim. ASA and FortiGate rules read UNKNOWN until their schedule
mappers are on main; the filter then works for them without a change.

2026-12-13: `recurring=true|false` now answers from the schedules' kind, not from the evaluated status, through the same recurrence
judgement as the Objects list (`PolicyScheduleState.recurring`): a readable recurring schedule on a device whose time zone is not stored
is YES. UNKNOWN stays for an unreadable or contradictory schedule, an unresolved time object, and a time restriction that was not
collected (Check Point with no time reference). `schedule`, `expired`, `expiring` and `time` are unchanged.
