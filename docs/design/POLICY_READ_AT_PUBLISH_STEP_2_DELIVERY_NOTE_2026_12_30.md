# Policy read at publish, step 2 -- delivery note (2026-12-30)

Authority: `PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md` (RATIFIED) and its addendum of 2026-12-30. No new
device command, gate row, frequency, command context or switch position. Migration `V501__policy_publish_read.sql`.

## 1. What starts a read

A publish group with a determined policy list is saved as waiting. The next pass of the 30 s sweep starts, for one listed
policy at a time, the same one-policy collection the button asks for (`policy_collection_request.policy_id`), mode
`CHANGED_ONLY` (no hit counts). The job carries the event exemption of the other event-started reads, so the kill switch also
holds it when a worker claims it, and turning a switch off cancels it while unclaimed.

Applied before a job is made: global, Check Point and source switch; the source's binding; management server eligible and not
paused; collection gate rows; backup blackout and backup jobs; pre-window guard; no active policy job of the manager and no
held scheduled run; unit cooldown, unit hourly cap and fleet hourly cap (a unit is manager and domain, so the second policy of
one group waits for the cooldown). There is no daily cap in the product; none was added.

With any switch off the waiting result is closed with the switch's word and never read later. A result is also closed when the
policy was already read after the publish, the binding changed, the policy is no longer stored, or it waited 6 hours (the
scheduled read catches it). Otherwise it waits with a closed reason word.

## 2. One read for publishes close together

| Number | Shipped | Where it is set |
|---|---|---|
| Quiet time after the last message | 90 s | event trigger timing, `quiet_debounce_seconds` (90-600) |
| Longest wait after the first publish of a group | 600 s | event trigger timing, `max_debounce_wait_seconds` (600-3600) |

A group holds the publishes each within the quiet time of the one before and none later than (longest wait - quiet time)
after the first, so steady editing still gets a read at least about every ten minutes (subject to the cooldown, 600 s by
default). The reading pass adds up to 30 s. Publishes judged while a read of the policy runs wait together and are answered
by one read after it.

## 3. What the messages allow for `OTHER_CHANGE`

Only "Modify Rule" and "Access Control Rule" are listed words; every other operation or object type is stored as `OTHER`.
A message names a uid and no layer or package. So a group with an unlisted operation is read only when **every** change is an
access rule, at least one uid is stored, and all stored uids lie in one and the same policy. An access rule uid that is stored
nowhere is then **taken** to be a new rule of that policy. This is an inference, not a proof: the same session could have added
a rule to another policy; the scheduled read catches it and the comparison reports it as `MISSED` when it can see it. Any
object or other object type, stored uids in two policies (including a shared layer) or no stored uid: nothing is started.
A group whose changes are all "Modify Rule" with a uid stored nowhere stays `UID_NOT_STORED`, as before.

## 4. Comparison

A result is compared when every listed policy has a completed read submitted after its last publish: of the policy alone or of
its domain. The stored rule and object digests are no longer used; the rules' own `last-modified` times are.

- A listed policy changed: a changed uid in it was modified no earlier than 24 h before the first publish, or a uid it held at
  judgement is gone.
- `MISSED`: a policy that is not listed, read since the publish, holds a changed uid so modified, or a rule that no message of
  any publish names modified between 60 min before the first publish (never before the previous publish of the domain) and
  5 min after the last one; or a changed uid is in no listed policy and was never stored.
- `EXTRA`: a listed policy did not change. `MATCH`: neither.
- `NOT_EVALUABLE`: `READ_INCOMPLETE`, `NOT_READ_AGAIN`, or `NO_RULE_TIMES`.

Limits: policies that were not read since the publish are not looked at, so `MATCH` says that every announced rule is in the
listed policies, not that the whole domain was checked. A rule added and deleted inside one session is reported as `MISSED`.
The 24 h, 60 min and 5 min allowances are constants of the comparison, not measured facts.

## 5. Screen

The trial card of the event trigger status shows one line for the newest publish: "started the read of 1 policy", or why none
was started or why it waits, with the closed word and the age of the publish.

## 6. Not validated

Automated tests only. No publish has started a read on a real server; the switches are OFF.
