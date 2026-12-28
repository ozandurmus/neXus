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
