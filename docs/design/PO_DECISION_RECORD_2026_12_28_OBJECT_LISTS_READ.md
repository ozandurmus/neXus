# PO decision record -- 2026-12-28: a short read of one Check Point domain's object lists

## Status

**RATIFIED -- PO APPROVED 2026-12-28** (chat). It adds one read a person starts. It adds no device command, gate row, page
size, limit or schedule, and nothing starts it automatically.

## Why

Measured on 2026-12-28: a full read of one large domain (38,211 rules, 7 policies) takes about 44 minutes. A rule change
job needs only the current object lists of that domain. A rehearsal stopped because the stored service list was older than
an object on the manager, so the plan tried to make a second one. Until now only a full domain read refreshed the lists, and
only when they were older than 24 hours; a one-policy read skips them.

## Question and answer

Product Owner question, verbatim: "Yalnız nesne listelerini okuyan kısa bir okuma ekleyeyim mi?" (Shall I add a short read
that reads only the object lists?), with the explanation: no new device command is needed, and we would always use it before
writing rules.

Answer, verbatim: "Evet, ekle" (Yes, add it).

## What the read does

- Collection mode `OBJECTS` (migration V482), for one Check Point domain that has a stored policy; a person starts it, with
  the permission of a policy read, on the same collect request and the same "source busy" answer.
- One session: sign in, the domain list, then the object lists of that domain (`show domains`, the approved object reads,
  with their gates, timeouts and page size). Lists are read again however young they are.
- A type that cannot be read whole keeps the `TYPE_INCOMPLETE` handling, except that it never replaces a stored list that
  was read whole. The job says how many types were read and how many were not; with an unread type it is shown as partial,
  and it fails when no type was read.
- It is listed as "Object lists".
- The write preview of a rule change job shows how old the lists the plan uses are (hosts, networks, address ranges, TCP and
  UDP services; unknown when one of them was never read whole) and offers the refresh. An old list is a hint only.

## What it does not do

No package, rulebase, hit-count or layer read; no snapshot, domain run, revision row or run record; no policy or domain
"last read" time moves; no change signal is consumed. It is not counted as a policy read (delivery state, event-triggered
cool-down, the source's last read). Every other mode keeps the 24-hour reuse of the object lists.
