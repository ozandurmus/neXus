# Event trigger operator status: read-only route and Operations tab (pipeline liveness, kill-switch state, per-unit trigger state)

status: planned · target: PO record 2026-11-26 Q4 and Q6 safeguard 4

2026-12-01: read-only GET /api/v2/event-trigger/status and the Operations > Event trigger tab are delivered; service, architecture, route golden, vitest and booted-app tests are green with in-memory fakes. The pilot itself is real-environment: the webhook route, nonce store and claim-column submit path are not wired.
