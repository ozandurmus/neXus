# Schedule (time) objects show their evaluated state (active, not yet active, expired, expiring, unknown) in the container object list and the cross-container search, with a Schedule state filter

status: automated_validated · target: PO priority 3, PO 2026-12-01 item 8

2026-12-01: Time objects in the container object list and the cross-container search carry scheduleState {status, expiring, daysLeft, timezoneKnown, asOf} evaluated by PolicySchedule at an injected clock; new objects filter scheduleState (active, upcoming, expired, expiring, unknown; others 400); the unknown-zone 26 h margin is pinned. Automated tests only; the real-environment look is the PO's and the zone sources come from lane G1465.
