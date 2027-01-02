# Panorama rule writing: pending work does not stop it, the day number warns

## Status

Delivery note, 2026-12-29. Not an authority. The rules are in `RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md` (FROZEN,
amended 2026-12-29).

## What changed

- The rehearsal and the switched-off real run no longer stop on uncommitted work. V1 (revert) is not in the job's request
  list and is never sent. Taking back is proven against the candidate read at the start of the job.
- More than the day number of new rules (200, or the setting) warns before approval and at the start of a real run of a
  Palo Alto job. It refuses nothing.
- The real run stays off (`PanRuleWriting.REAL_RUN_SWITCHED_ON=false`). No new request line, no gate row change, no
  migration.

## Reported, not changed

### Check Point still refuses by the same number

`DAY_LIMIT` is a refusal on the Check Point writing path in three places: job creation (`RuleChangeWriteService`), the
approval preview and approval (`RuleChangeRunService`) and the change program (`CpWriteRun`).

### Other refusals by a number on Panorama writing

- `STEP_LIMIT`: one real run writes at most `new_rules_per_job` new rules (setting, 3 while nothing is stored).
- `TOO_MANY_CHANGES`: one job holds at most 100 changes (`RuleChangeWriteService.MAX_CHANGES`, both vendors).

### Predefined services `service-http` and `service-https`

The rehearsal reads service objects from the device group, its parents, its children and Shared. The predefined services
are in none of these containers, so the live proof takes them as unknown and a plan that needs their value stops as not
proven not wider.

Request for the Product Owner: the product already holds a fixed list for them, used by the stored policy when no
configured object has the name (`PanoramaPolicyMapper.PREDEFINED_SERVICES`, from the PAN-OS 11.1 "Policy Objects" page):
`service-http` = TCP 80 and 8080, `service-https` = TCP 443. The sentence to approve: "In a Palo Alto rule writing job,
`service-http` means TCP 80 and 8080 and `service-https` means TCP 443, from that fixed list, when no scope read holds an
object of that name." A live read instead would be a new request line (the predefined services of the manager's
configuration); its form is UNKNOWN and it needs its own approval.

### Open before a real run

- The service checks a rehearsal of a real run with the Check Point fact list (`RehearsalProof.open`, for example
  `T8 SESSIONS_UNDERSTOOD`), which a Panorama rehearsal never records. A Palo Alto real run would be refused with
  `REHEARSAL_FACT_OPEN` once switched on.
  Settled: each vendor has its own list (`PanRehearsalFacts`), and the real run is on since 2027-01-01.
- V2 (validate) may fail or warn because of another administrator's uncommitted work: `UNKNOWN` (T10). A warning or failure
  still takes everything back (decision d).
- An object a rule names that differs between candidate and running is still read as unknown by the containment proof, and
  a reused object that is not committed still stops the run (`OBJECT_CHANGED`).
