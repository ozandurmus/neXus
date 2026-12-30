# Delivery note: first Panorama rehearsal on a real Panorama (2026-12-30)

Status: DRAFT (delivery note; no implementation authority).

First real rehearsal, 2026-12-30 08:44-08:46: one new rule above a test rule, two new host objects and the label.
Nothing was committed. 14 of 16 rehearsal facts were proven, everything was taken back and the candidate was as before.

## Two gaps and what was done

1. **The validation warning was not shown.** The run now writes each detail and warning line of the validation job
   into the job's live lines, and the job page lists them ("Validation job lines"). Each warning line says which of the
   job's names stand in it (a new rule, a new object, the narrowed rule, the device group). A line without such a name is
   said as "it cannot be told": a missing name does not show that the line is about something else. The text goes
   through the live lines' secret removal and length limit (600 characters per line); the masked view gets the fixed
   words only. At most 50 lines of each kind are written, then "+N more". No raw answer is stored. The lines live as long
   as the job's live lines do (30 days). A warning still takes everything back.
2. **"P4: The configuration lock is removed again" stayed Open.** The fact was recorded only at the successful end of a
   rehearsal. The stop paths (take back after a warning or failure, stop before the first write, release of a left lock)
   removed the lock without recording it. It is now recorded on every path where a read of the lock list after the removal
   shows the lock gone, and only then: an accepted removal without that read records nothing.

V2 stays Open after a warning. Not proven by this change: how a real Panorama words its warning and detail lines.

## What a decision "a validation warning warns and a person decides" would need (not built)

A Product Owner decision would have to settle the following before any of it is built.

- **Where the job waits:** after the validation job ended OK with warning lines, before the take back, in the existing
  "waiting for a person" state. The configuration lock stays on the device group and the job's changes stay in the
  candidate while it waits, so a time limit is needed, after which everything is taken back.
- **What the person sees:** the warning and detail lines with the judgement above, the rules and objects written, the
  read back proof, the lock that is held, the time left, and that a commit by another administrator would take these
  candidate changes along.
- **On no, or on time out:** the same take back as today: the label put back, the new rules and then the new objects
  deleted, the proof that the candidate is as before, and the lock removed.
- **On yes:** in a rehearsal, the take back as above, with the decision recorded; V2 would need its own fact word
  ("warned, accepted by a person") and a rule for whether it opens a real run. In a real run, the commit with the same
  foreign lock and hierarchy checks as today, after the lines are read again if the job was validated again.
- **Also to decide:** who may answer (the approver or another person), whether the answer is bound to the exact warning
  lines, and what a restart of the change program does with a waiting job.

A failed validation would not be covered: it takes everything back as today.

## Built later the same day

The Product Owner decided that a validation warning is shown and a person decides
(`PO_DECISION_RECORD_2026_12_30_PAN_VALIDATION_WARNING_ASKS.md`); that record replaces "a warning still takes everything
back" above and answers the open points of the section before this one. V2 now has three states: proven clean, warned and
accepted by a person, open. A real run still requires V2 proven clean; whether an accepted warning may open it has to be
decided before the real run is switched on. The real run stays switched off.
