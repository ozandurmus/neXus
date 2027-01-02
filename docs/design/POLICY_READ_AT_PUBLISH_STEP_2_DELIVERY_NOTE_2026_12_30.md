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

## 3. Which groups are determined (changed 2027-01-01)

Only "Modify Rule" and "Access Control Rule" are listed words; every other operation or object type is stored as `OTHER`.
A message names a uid and no layer or package. Until 2027-01-01 one object or other object type stopped a group. The Product
Owner then asked "Burası çalışır hale gelsin" (make this part work) after three groups of the live pilot domain had ended
`OTHER_CHANGE` and none had started a read:

| Modify Rule, access rule | other operation, access rule | other object types | changed uids stored / not stored |
|---|---|---|---|
| 68 | 52 | 5 | 68 / 57 |
| 26 | 24 | 3 | 26 / 27 |
| 1 | 1 | 1 | 1 / 2 |

The rule now:

- **Determined:** at least one changed access rule is stored. The list is every policy that holds a changed access rule uid, so a
  shared layer lists all its policies and a group can list several; they are read one after the other.
- An access rule uid that is stored nowhere is then **taken** to be a new rule of the listed policies. This is an inference, not a
  proof: the same session could have added a rule to another policy; the scheduled read catches it and the comparison reports it
  as `MISSED`. This also holds when every operation is "Modify Rule" (before: `UID_NOT_STORED`).
- A change of anything else (an object, a NAT rule) neither stops the group nor adds a policy.
- **Not determined:** no changed access rule is stored (only new rules, only objects, or both): `NO_STORED_RULE`, counted on the
  card. The scheduled read catches it. `TOO_MANY`, `NO_CHANGES_SEEN`, `NO_STORED_POLICY`, `SNAPSHOT_UNUSABLE` and `NOT_BOUND` stay.
  `OTHER_CHANGE` and `UID_NOT_STORED` are no longer given; older results keep them.

A changed uid that is no access rule and that a policy **outside** the list stores (an object of its dictionary, or a NAT rule) is
kept with the result (`known_uids` of that policy). The card then adds "Other policies may use a changed object; the scheduled
read covers them." A new object is stored nowhere and adds nothing. It is found in the documents the calculation reads anyway; no
query was added. Without the sentence nothing is proven: a policy whose copy lacks the object is not seen.

## 4. Comparison

A result is compared when every listed policy has a completed read submitted after its last publish: of the policy alone or of
its domain. The stored rule and object digests are no longer used; the rules' own `last-modified` times are.

- A listed policy changed: a changed uid in it was modified no earlier than 24 h before the first publish, or a uid it held at
  judgement is gone.
- `MISSED`: a policy that is not listed, read since the publish, holds a changed uid so modified, or a rule that no message of
  any publish names modified between 60 min before the first publish (never before the previous publish of the domain) and
  5 min after the last one; or a changed access rule uid is in no listed policy and was never stored. An object uid that is
  found nowhere is not counted.
- `EXTRA`: a listed policy did not change. Not counted when another listed policy changed and every changed access rule this one
  held is also held by another listed policy: it is listed only because of a shared layer. `MATCH`: neither.
- `NOT_EVALUABLE`: `READ_INCOMPLETE`, `NOT_READ_AGAIN`, or `NO_RULE_TIMES`.

Limits: policies that were not read since the publish are not looked at, so `MATCH` says that every announced rule is in the
listed policies, not that the whole domain was checked. A rule added and deleted inside one session is reported as `MISSED`.
The 24 h, 60 min and 5 min allowances are constants of the comparison, not measured facts.

## 5. Screen

The trial card of the event trigger status shows one line for the newest publish: "started the read of 1 policy", or why none
was started or why it waits, with the closed word and the age of the publish, and the sentence of section 3 about other policies.

## 6. Words that are not known yet (2027-01-01)

Three policy installs in three days gave no install event, so the real message does not carry the allow-listed operation words.
The receiver writes one log line per clock hour and pod, `[EVENT_INTAKE_UNLISTED]`, at the end of an hour that had any such
message (and at shutdown for the unfinished hour):

- messages that were not allow-listed, per vendor and per pair of `operation` and `subject`;
- accepted change messages whose `objecttype` is on no list, per word.

Only these three keys are read. A value is written only when it is 1 to 40 letters, digits, spaces and hyphens, otherwise
`OTHER_SHAPE`; a missing key is `NOT_PRESENT`. At most 50 different pairs and 50 different object types per hour, the rest as one
count each. The values are read for Check Point sources only: in other vendors' logs the same key names can hold free text (the
subject of a mail), so their messages are one count per vendor, `NOT_READ`. Nothing is stored in the database.

## 7. Not validated

Automated tests only. The switches are on for the pilot domain (2027-01-01), and no publish has started a read on a real server
yet: the three groups judged since then ended `OTHER_CHANGE` under the rule before this change (table in section 3). Not measured:
the operation words of new and deleted rules, the object type words of objects, and the words of an install message.
