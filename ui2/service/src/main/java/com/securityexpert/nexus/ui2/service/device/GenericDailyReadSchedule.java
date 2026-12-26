package com.securityexpert.nexus.ui2.service.device;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.NetscalerRead;
import com.securityexpert.nexus.ui2.jobs.diagnostic.RouterCommandTrial;
import com.securityexpert.nexus.ui2.jobs.routerread.CiscoRouterRead;
import com.securityexpert.nexus.ui2.jobs.switchread.NxosSwitchRead;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;

/**
 * When the one scheduled read of a day is due (SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md 3.3 and 3.4,
 * NETSCALER_REGULAR_READ_CONTRACT_2026_12_24.md 3.3, PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md section 2):
 * 06:00 Europe/Istanbul, a Cisco NX-OS switch, a Cisco APIC, a NetScaler and a Cisco IOS XR or IOS router, enrolled and
 * not disabled. The F5 has no approved regular read and is never scheduled. A complete read made
 * earlier the same day, by anyone, is that day's read. Pure: the caller gives the time.
 */
public final class GenericDailyReadSchedule {

    /** The job window the daily read runs in. */
    public static final int HOUR = 6;
    /** Contract 3.4: data is stale 24 hours after a missed scheduled read. */
    static final Duration STALE_AFTER_MISSED = Duration.ofHours(24);

    private static final Map<String, String> CAPABILITY_BY_VENDOR = Map.of(
            NxosSwitchRead.VENDOR, NxosSwitchRead.CAPABILITY,
            ApicRead.VENDOR, ApicRead.CAPABILITY,
            NetscalerRead.VENDOR, NetscalerRead.CAPABILITY,
            RouterCommandTrial.VENDOR_IOSXR, CiscoRouterRead.CAPABILITY,
            RouterCommandTrial.VENDOR_IOS, CiscoRouterRead.CAPABILITY);

    private GenericDailyReadSchedule() {}

    /** The read job of a kind with a daily read; empty for every other kind. */
    public static Optional<String> capability(String vendor) {
        return Optional.ofNullable(vendor == null ? null : CAPABILITY_BY_VENDOR.get(vendor));
    }

    public static boolean scheduled(String vendor, DeviceEnrollmentState state, boolean disabled) {
        return capability(vendor).isPresent() && state == DeviceEnrollmentState.ENROLLED && !disabled;
    }

    /** Whether the unit's read of today is still to be submitted, at {@code now}, inside or after 06:00. */
    public static boolean due(String vendor, DeviceEnrollmentState state, boolean disabled, Optional<Instant> lastComplete,
            Instant now) {
        return scheduled(vendor, state, disabled) && !now.isBefore(slot(day(now))) && !readOn(lastComplete, day(now));
    }

    /** The next 06:00 at which a read of this unit is planned. */
    public static Instant nextPlanned(Optional<Instant> lastComplete, Instant now) {
        LocalDate today = day(now);
        return now.isBefore(slot(today)) && !readOn(lastComplete, today) ? slot(today) : slot(today.plusDays(1));
    }

    /**
     * Whether the last complete read is stale: the first scheduled read after its day is 24 hours or more past and nothing
     * complete came since. A disabled unit keeps its last data, marked stale. Empty when there is no complete read at all.
     */
    public static Optional<Boolean> stale(Optional<Instant> lastComplete, boolean disabled, Instant now) {
        return lastComplete.map(at -> disabled || !now.isBefore(slot(day(at).plusDays(1)).plus(STALE_AFTER_MISSED)));
    }

    /** The Istanbul calendar day of an instant: the day of "once a day". */
    public static LocalDate day(Instant instant) {
        return instant.atZone(JobWindowPolicy.ZONE_ID).toLocalDate();
    }

    private static boolean readOn(Optional<Instant> lastComplete, LocalDate today) {
        return lastComplete.filter(at -> !day(at).isBefore(today)).isPresent();
    }

    private static Instant slot(LocalDate day) {
        return day.atTime(HOUR, 0).atZone(JobWindowPolicy.ZONE_ID).toInstant();
    }
}
