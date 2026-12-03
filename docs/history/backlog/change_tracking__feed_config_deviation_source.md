# Change feed: device configuration changes for every vendor (stored section deviation) and a per-device last successful read, so a missed change is never shown as no changes

status: automated_validated · target: PO priority 4; ChangeFeedService contract

2026-12-01: ChangeFeedService reads the stored section-level configuration deviation (V22/V176, all four vendors) as source config_deviation and adds coverage_by_device (newest successful configuration read per device, failed-read and stale-after-2-days flags); Changes panel shows both and opens a policy event's rule in Policy > Changes. AUTOMATED_VALIDATED only (service, persistence, architecture and frontend tests); no real-environment evidence yet. Open: no actor is stored; next-automatic-pull text (policy scheduler family UNKNOWN); config tracking contract draft is a separate lane.
