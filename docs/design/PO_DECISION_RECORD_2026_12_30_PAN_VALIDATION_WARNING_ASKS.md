# Palo Alto rule change jobs: a validation warning is shown and a person decides

## Status

`RATIFIED -- PO 2026-12-30`. Amends `RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md` (FROZEN): decision d ("a warning is
never passed over") no longer counts for a warning of the validation job (line V2); it counts unchanged for everything
else. No request line, gate row or switch changes. V498 adds two decision words. The real run was still switched off
then; it is on since 2027-01-01 (`PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON.md`).

## Decision

Product Owner, 2026-12-30 08:50, to the question whether the job should stop on a Panorama validation warning or show the
warning and ask the person: "Gösterip sorsun" ("It should show it and ask"). Earlier the same day, about commits:
"Bizi uyarmalı commit çıkacaksa yaptırtmalı" ("It should warn us, and if there is to be a commit it should let it
happen").

## What changes

1. **The question.** The validation job ended OK with warning lines only: the job is `WAITING_FOR_PERSON` with
   `WAITING_FOR_VALIDATION_ANSWER`. It keeps its lock and what it wrote, and the job page shows the warning and detail
   lines. A `security_admin` (the role that may approve the job) answers with a reason: **Go on** or **Stop and take my
   changes back**; inside business hours with the business hours confirmation.
2. **Time limit.** The job's "longest wait for a commit" (15 to 60 minutes; no new setting), as for the other waits of
   `PO_DECISION_RECORD_2026_12_29_PAN_WAIT_AND_COMMIT_EVERYTHING.md`. No answer in time: everything is taken back
   (`VALIDATE_WARNING_NOT_ANSWERED`).
3. **Go on.** A rehearsal takes everything back as after a clean validation and records V2 as `WARNED_ACCEPTED`: warned,
   accepted by that person, not proven clean. A real run proves the candidate again and goes on to its commit.
4. **Stop.** Everything is taken back (`VALIDATE_WARNING_TAKEN_BACK`), as before this record.
5. **Error.** A validation job that did not end OK, or that answers with error lines, stops and takes everything back
   without a question, as before.
6. **History.** The choice, the person, the reason and the warning lines are on the job page and in the job's live lines.
   The masked view gets no name, no reason and none of the manager's words.

## How the wait is built

The other "waiting for a person" stops end the run and a decision starts a new one. This wait cannot: the sign-in, the
read of the state before the first write and the take back proof live in the run. So the run stays, the job shows
`WAITING_FOR_PERSON`, the answer is read from the database every few seconds, and the job is `RUNNING` again before
anything else is done. No request is sent to the manager while it waits. A change program that dies during the wait is a
restart: reads only, and a person settles what is left.

## What a real run requires of V2 (delivery note)

As written on 2026-12-30: a real run of an order starts only after a rehearsal of the same order whose facts are all proven,
and V2 is proven only by a validation without a warning. Whether "warned and accepted" may open a real run was left open.

Answered 2027-01-01 (`PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON.md`): yes. A rehearsal whose warning a person accepted
opens the real run of the same order like a clean validation. It is still recorded and shown as warned and accepted, and the
real run asks again when its own validation warns.

`UNKNOWN`: how a real Panorama words warnings and errors of a validation job (only a job result other than OK and an
`errors` element are taken as an error; detail and warning lines are shown and not classified), and whether the sign-in's
key is still valid after a long wait. If it is not, the take back is refused and the job ends unclear with its lock.

No Palo Alto change job over a list of rules (disable, enable, delete, create) validates today, so none of them asks.
