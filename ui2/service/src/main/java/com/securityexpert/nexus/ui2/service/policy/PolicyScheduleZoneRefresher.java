package com.securityexpert.nexus.ui2.service.policy;

import java.util.logging.Logger;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Fills the in-memory gateway timezone map that Check Point policy schedules are read with ({@link DeviceTimezones}), off the
 * request path. One pass at a time; a pass that fails or runs long changes nothing but the zone staying UNKNOWN for the devices
 * it did not reach. The delay is internal cache timing, not an operator value. Runs only while Spring scheduling is enabled
 * ({@code ui2.scheduling.enabled}); without it every Check Point schedule stays UNKNOWN (26 h expiry margin).
 */
@Component
public class PolicyScheduleZoneRefresher {
    private static final Logger LOG = Logger.getLogger(PolicyScheduleZoneRefresher.class.getName());
    private final PolicyQueryService policies;

    public PolicyScheduleZoneRefresher(PolicyQueryService policies) { this.policies = policies; }

    @Scheduled(fixedDelay = 5_000, initialDelay = 15_000)
    public void refresh() {
        try { policies.refreshScheduleZones(); }
        catch (RuntimeException | LinkageError failed) { LOG.warning("[POLICY_ZONE] refresh pass failed: " + failed.getClass().getSimpleName()); }
    }
}
