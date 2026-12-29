# System-log detection engine: design FROZEN by the PO, P1 shipped in shadow (842ff7cb, V272); later phases open

status: planned · target: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md

2026-11-26 (d2a95f34, 33c26833): phase P2 (layer B: catalog, rarity, rate) landed as code behind its own switch p2_enabled, default off, with migration V273; it runs only when the P1 switch and a FROZEN catalog version exist and cannot be switched on while the P1 shadow period runs. Pending chunk queries now run newest day first. Not in P2: BOOT_BURST, expected windows, version/HA segments, backtest replay, sources beyond cp_messages and pan_system, UI. Automated validation only; the design document is FROZEN and the open questions stay with the PO.

2026-11-29: EXPECTED_WINDOW for Overwatch-run failover windows (design 4.6); the upgrade, policy-install and HA-role-change windows and BOOT_BURST remain; automated validation only.

2026-11-29: fleet "rare events" view (design section 9): GET /api/v2/log-templates and /{id} (system_log_read), CLI log-templates / log-template, Administration > Notifications and logging > Rare log events; "rare" reuses the layer B FLEET_RARE share and MIN_COHORT; no migration, nothing written. The second tab ("fleet findings: the same new template on many devices") is NOT built (the design gives no threshold); automated validation only.
2026-11-29 (lane log-finding-suppression, V282): design 7.3 suppression built: a security_admin suppresses a layer-A marker or a layer-B template on 1 to 20 devices for 1 to 90 days with a reason (`POST /api/v2/log-suppressions`, revoke, list; CLI `log-suppress`, `log-suppressions`, `log-unsuppress`; findings panel action and "Show suppressed" toggle). The finding stays created and counted; its reading as SUPPRESSED is derived from the suppression row at read time, so expiry and revoke act at the next read; a weight-1.0 marker is refused (`MARKER_NOT_SUPPRESSIBLE`) and never read as suppressed. The "cohort" scope is NOT built (`SCOPE_NOT_SUPPORTED`; it needs the cohort definition of P2 question 10); reclassification (7.3) is not built. Automated validation only; no real-environment claim.

2026-11-30: expected windows (design 4.6) after a software install (Check Point `device_install_event` rows only, on the device's own wall clock; `device_software_version_history` is NOT read because its `first_seen_at` is an observation time, not the install time, so devices of other vendors get no upgrade window) and after a policy install (`device_policy_install`, the latest install only; an older install is not guessed) are built: `[event, event + 30 minutes]` (PO 2026-11-30 15:10, one constant `EXPECTED_WINDOW_AFTER_EVENT`), read by device id, a finding inside is `EXPECTED_WINDOW`, capped at INFO with `B_EXPECTED_WINDOW_UPGRADE` or `B_EXPECTED_WINDOW_POLICY_INSTALL`; when kinds overlap the failover window wins, then upgrade, then policy install. The HA role change window is NOT built (no sourced role-change history; findings keep `HA_ROLE_UNKNOWN`); BOOT_BURST and the version/HA-role segments remain. Automated validation only; no real-environment claim.

Fleet findings CLI: shipped, lane G1546 (the fleet findings tab is the done child ..__fleet_findings_tab, lane G1402)

Per-device suppression and the cohort suppression scope: shipped, lanes G1430 and G1491 (panel test c5710319)

Findings timeline: shipped, lanes G1155 and G1159 (follows the suppression toggle, 0f5b99cc)

2026-12-24 backlog truth: waits for PO decision. Later phases follow the shadow review.

2026-12-29 backlog truth audit: PARTLY. Missing: Boot-burst detector, HA-role window and segments; the order follows the shadow review. On main: docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md; LogDetectionServiceTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
