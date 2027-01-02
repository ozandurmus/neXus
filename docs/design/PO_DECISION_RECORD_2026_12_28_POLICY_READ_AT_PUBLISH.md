# PO decision record -- 2026-12-28: when a change is published, read only the changed policy

## Status

**RATIFIED -- PO APPROVED 2026-12-28.** A successor amendment to
`PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md` (Q1 event list, Q7 phase). PO words given in chat and
recorded by the engineering session. It approves no device command, no `gate_registry` row, no frequency and no switch.

## 1. Question and answer

Told: today one changed rule makes the product read every policy of a Check Point domain, 24 to 44 minutes for the large
ones. Asked: when a change is published, shall only the changed policy be read? The PO answered, in Turkish:

> "Evet, öyle yap"

In English: "Yes, do it so."

## 2. Told and accepted with it

1. Messages close together become one read.
2. The existing caps stay.
3. No hit counts in that read.
4. When the changed policy cannot be determined, or a shared object touches many policies, nothing is started and the
   scheduled read catches it.
5. First a shadow trial in one pilot domain.
6. The switches stay OFF until the PO is asked again.

## 3. What this changes in the 2026-11-26 record

- **Q1, event list:** besides the policy install operations, a Check Point **publish** and the **change messages** of its
  session are accepted from the audit syslog feed of the 2026-12-02 record.
- **Q7, phase:** the read of only the changed policy at publish is the aim of the Check Point work; it is built in steps,
  and each step is its own change.

## 4. What the real server sends (measured 2026-12-28, pilot domain, R82, Log Exporter, syslog format, audit only)

An RFC 5424 header, then `key:"value"` pairs separated by `; `. One access rule was disabled and published; two frames
arrived two seconds later:

- `operation` "Modify Rule", `subject` "Object Manipulation", `objecttype` "Access Control Rule", with `uid`,
  `session_uid` and `loguid`;
- `operation` "Publish", `subject` "Revision Control", with `session_uid` and `loguid`.

Neither frame has a status or result field. **UNKNOWN, not measured:** whether `uid` is the uid of the changed rule (the
shadow trial decides it), the `operation` and `objecttype` words of other changes, and what an unpublished or discarded
session sends.

## 5. The first step: understand and store, start nothing

1. A publish is the event class `POLICY_PUBLISHED`. Its outcome stays `UNKNOWN`; it is never read as success.
2. Of a change message only these are kept: the operation and object type words from closed lists (only the measured words
   are listed; every other word is `OTHER`), `uid`, `session_uid`, the log uid (as the keyed hash the feed already uses
   for duplicates), the event time and the source. No administrator, address, session name, domain name or change text.
3. Changes are stored per source and session, at most 2,000 per session; above it the session is marked too many. A
   publish without any stored change means the changes were not seen. Retention is the event retention.
4. Neither message marks a trigger scope or starts a job, with every switch position.

## Addendum 2026-12-30: what the shadow trial measured, and step 2

Section 4 recorded as UNKNOWN whether `uid` of a change message is the uid of the changed rule. Measured on the live pilot
domain on 2026-12-30:

- 17 publish groups with a determined list since the source was bound. Each named exactly one policy, always the same one
  (`POLICY-TANGO` here).
- Independent check against the rules' own last-modified time in the policies read afterwards: in the window of the first 14
  groups, 100 rules of that policy had changed and the trial had found 100 changed uids; the two other active policies of the
  domain had no changed rule. **`uid` of a change message is the uid of the changed rule.** The sentence of section 4 and the
  UNKNOWN of section 6 about it are settled by this.
- 2 groups ended `OTHER_CHANGE` with uids not found (39 found of 81, and 2 of 12): work that also created rules or objects.
- No group could be compared by the trial itself: one-policy reads and further publishes in between
  (`READ_OVERLAPPED`, `ANOTHER_PUBLISH`), and no full domain read ran.

Step 2 (delivery note `POLICY_READ_AT_PUBLISH_STEP_2_DELIVERY_NOTE_2026_12_30.md`) starts the read of the listed policies
under the existing event switches and limits. It approves no device command, gate row, frequency or switch position; the
switches stay OFF until the PO is asked again (section 2, item 6). It replaces, for the change messages, sentence 4 of
section 5: a publish group may now start a job, and only as section 2 says.

## Addendum 2027-01-01: a publish with new rules and objects also starts the read

The switches were turned on for the pilot domain. The Product Owner then wrote, in Turkish:

> "Aynı zamanda CP'deki publish ve install'e göre değişikliğe göre politika güncelleme tarafını da kontrol et"
>
> "Burası çalışır hale gelsin"

In English: "Also check the side that updates the policy by the change, from the publish and the install on Check Point" and
"Make this part work."

Measured on the live pilot domain since the switches are on: three publish groups were judged, none started a read, and all
three ended `OTHER_CHANGE`.

| Modify Rule, access rule | other operation, access rule | other object types | changed uids stored / not stored |
|---|---|---|---|
| 68 | 52 | 5 | 68 / 57 |
| 26 | 24 | 3 | 26 / 27 |
| 1 | 1 | 1 | 1 / 2 |

An administrator's normal work (change rules, add rules, add the objects they need) therefore never started a read.

What changes:

1. A group with at least one changed access rule whose uid is stored is determined. The list is every policy that holds such a
   uid, also through a shared layer. An access rule uid stored nowhere is taken to be a new rule of those policies. A uid that is
   no access rule no longer stops the group.
2. A group without a stored access rule uid (only new rules, only objects) starts nothing and ends `NO_STORED_RULE`, which the
   status screen counts; the scheduled read catches it (section 2, item 4).
3. A changed object that another policy also stores starts no read of that policy (section 2, item 4). The result and the
   status card say: "Other policies may use a changed object; the scheduled read covers them."
4. In three days three policy installs took place in the pilot domain and no install event was recognised. **UNKNOWN:** the words
   of the real install message. They are not guessed: the receiver writes one log line per hour with the counts of messages that
   are not allow-listed, per vendor and per pair of `operation` and `subject`, and of the `objecttype` words of changes that are
   on no list. The allow-list changes only after the words are measured.

Told that points 1 and 2 change what he accepted on 2026-12-28 (section 2, item 4) and that the limit of three policies for one
changed object is removed because an object no longer starts a read, the Product Owner answered: "FX tarafına ok. orası
değerlendirilsin ve çalışsın bu değişiklikler tüm CMA'lara uygulanacak" ("OK for the FX side. Let it be evaluated and work;
these changes will be applied to all CMAs"). The same rules therefore hold for every Check Point domain whose source is enrolled.
The source switch of another domain is turned on after a real publish has started a read in the pilot domain.

Every other limit, switch, gate row, frequency and device command stays as it was. Details: step 2 delivery note, sections 3 to 7.
