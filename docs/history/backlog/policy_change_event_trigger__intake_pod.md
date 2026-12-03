# After the fact check: ui2-event-intake pod (Q8, Q9) - done when its manifest and a submit test are on main

status: planned · target: PO record 2026-11-26

2026-12-02: PO amended Q1/Q2 (docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md, RATIFIED): Check Point sends audit syslog directly over plain UDP or TCP on an operator-set port, no TLS. Lane G1570 added the DB-free receiver core (eventintake.receiver: size cap, enrolled-source check, rate caps, allowlist parser, dedupe, listener re-bind on setting change; not wired, nothing listens). Open: one migration (listener setting, source enrollment by IP, intake record table; number from reserve-migration.sh), the store/REST/CLI/screen wiring, and the deploy/ Service or hostPort that follows the configured port.
