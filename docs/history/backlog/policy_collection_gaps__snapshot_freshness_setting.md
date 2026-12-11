# Policy snapshot freshness: stale-after hours (default 24) and old-after days (default 7) are audited operator settings used by every Policy screen chip and list - done when screen, CLI and tests are on main

status: done · target:

V381 adds policy_schedule_settings.snapshot_stale_hours (1 to 168, default 24) and snapshot_old_days (1 to 90, default 7); the service refuses a pair whose old (days x 24) is not greater than stale (hours) with POLICY_SCHEDULE_SETTINGS_FRESHNESS_ORDER. Left on purpose (other judgements of age, not Policy-screen chips): zone matrix staleness setting, ZoneUniverse.MAX_AGE, PathPolicyBinder.MAX_POLICY_AGE, PacketAnalysisCorrelationService.POLICY_STALE_THRESHOLD, report Freshness.STALE_AFTER, the 26 h unknown-time-zone schedule margin, the Policy headline's one-day spread, the change feed's own stale_after_hours.
