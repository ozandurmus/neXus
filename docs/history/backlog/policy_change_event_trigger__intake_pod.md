# After the fact check: ui2-event-intake pod (Q8, Q9) - done when its manifest and a submit test are on main

status: planned · target: PO record 2026-11-26

2026-12-02: PO amended Q1/Q2 (docs/design/PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md, RATIFIED): Check Point sends audit syslog directly over plain UDP or TCP on an operator-set port, no TLS. Lane G1570 added the DB-free receiver core (eventintake.receiver: size cap, enrolled-source check, rate caps, allowlist parser, dedupe, listener re-bind on setting change; not wired, nothing listens). Open: one migration (listener setting, source enrollment by IP, intake record table; number from reserve-migration.sh), the store/REST/CLI/screen wiring, and the deploy/ Service or hostPort that follows the configured port.

2026-12-24 backlog truth: waits for PO decision. Contradiction to decide, not reconciled here: the syslog receiver runs inside ui2-service (hostPort 5514, deploy/ui2/50-service-deployment.yaml), while PO Q8 of 2026-11-26 approved a separate ui2-event-intake pod. No ui2-event-intake manifest exists and no record replacing Q8 was found.

2026-12-29 backlog truth audit: PARTLY. Missing: No separate intake pod manifest; the PO keeps or replaces question Q8. On main: syslog receiver inside the service (deploy/ui2/50-service-deployment.yaml). See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
