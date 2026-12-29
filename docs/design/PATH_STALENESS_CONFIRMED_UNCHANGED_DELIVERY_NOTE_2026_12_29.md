# Path analysis staleness counts a confirmed-unchanged policy — delivery note (2026-12-29)

Status: delivery note, not a contract. No migration, no device command, no change to collection behaviour.

## Defect

A Check Point changed-only collection that finds a domain's published session unchanged republishes the stored snapshot.
Its `collected_at` stays the time of the last full read, so a policy confirmed minutes ago was bound `stale` in path
analysis (`STALE_OR_OUT_OF_SYNC_POLICY`) once that read was more than 24 h old.

## What records a confirmation

`cp_policy_domain_run` already holds it: one row per job and domain, `status = 'REUSED'`, `complete`. No new column was
needed. `PolicySnapshotRepository.confirmedUnchanged()` derives the time per stored Check Point policy
(`attempted_at` of the newest qualifying row). A row qualifies only when:

- its job ended `COMPLETED` (with or without warnings); a failed or cancelled job confirms nothing;
- it is the policy's own source and domain; a run that did not reach the domain confirms nothing;
- it began after the stored snapshot was read;
- no full read of the domain (`COLLECTED`) began after the stored snapshot was read. Such a read would have replaced the
  row; where it did not (package gone, or held back by the rule-drop guard) the stored version is not what the manager has.

`collected_at` is not moved: the delivery derivation, the version cache and every printed age keep meaning "last read".

Palo Alto, Cisco ASA and FortiGate: the collection has no reuse of an unchanged policy, each collection reads it, so
`collected_at` already is the last read. Nothing changed for them.

## Readers of the policy age

| Reader | Time used now |
|---|---|
| Path analysis hop binding (path query and every user of `PathPolicyBinder`) | read or confirmed |
| Zone matrix staleness verdict: stored summary, Home `stale_policies` attention, Coverage and Violations tabs, evidence report | read or confirmed |
| Zone matrix printed snapshot age | read |
| Policy screens: `Last collected`, freshness chip, tree dot, Hygiene fleet older-than count, Insights ages | read (left, below) |
| Policy cleanup waiting-period check | read (left: it asks for a new read after an observation) |
| HA policy pair snapshot ages | read (shown ages only) |
| Cutover assessment, broad-risk and insight-count "changed since" checks | snapshot identity, not an age |

The 24 h limit, the operator thresholds, the `OUT_OF_SYNC` rule, the unreadable-time rule and every reason code are
unchanged.

## Left open

- The Policy screens judge the read time, so a reused and confirmed policy can read "older than 24 h ... the scheduled
  refresh has not updated it". Changing an existing screen needs the Product Owner's yes. Suggested: keep the age of the
  read and add "confirmed unchanged <age> ago".
- A collection job that ends `FAILED` (for example a rule-drop refusal in one domain) confirms nothing for its other
  domains either.
- A reused snapshot carries the installation targets and sync status of its last read; the `OUT_OF_SYNC` rule judges those.

## Tests

`PathPolicyBinderTest`, `ZoneMatrixStalenessTest`, `ZoneMatrixRunServiceTest` and
`PolicyConfirmedUnchangedPostgresTest` (synthetic data).
