package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore.Row;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The DB-backed runtime kill-switch of event-triggered policy collection (PO 2026-11-26 Q6 safeguard 4): reads the
 * {@code event_trigger_settings} rows into the {@link SettingsSnapshot} that {@link EventTriggerKillSwitch} evaluates, and
 * lets a {@code security_admin} change one existing row. No HTTP route yet (the submit lane wires it).
 *
 * <p>Fail closed: any read failure, and a missing GLOBAL row, answers the unreadable snapshot (null maps), which
 * {@link EventTriggerKillSwitch} evaluates as {@code KILL_SWITCH_SETTINGS_UNAVAILABLE}. The claim statement decides the
 * same question in SQL for already-queued jobs; this service answers it for new submissions.</p>
 */
public final class EventTriggerSettingsService {

    private static final Logger LOG = Logger.getLogger(EventTriggerSettingsService.class.getName());

    public static final int REASON_MIN = 8;
    public static final int REASON_MAX = 500;
    public static final String LEVEL_GLOBAL = "GLOBAL";
    public static final String LEVEL_VENDOR = "VENDOR";
    public static final String LEVEL_EVENT_SOURCE = "EVENT_SOURCE";

    /** Whether an actor holds the {@code security_admin} role now. Unevaluable counts as no. */
    @FunctionalInterface
    public interface SecurityAdminCheck {
        boolean isSecurityAdmin(String actorFingerprint);

        static SecurityAdminCheck of(RbacEvaluator rbac) {
            Objects.requireNonNull(rbac, "rbac");
            return actor -> rbac.evaluate(actor, Optional.of(RoleToken.SECURITY_ADMIN), Instant.now()).outcome()
                    == AuthzOutcome.PERMITTED;
        }
    }

    /** Why a change was not made. */
    public enum Refusal {
        NOT_SECURITY_ADMIN,
        REASON_TOO_SHORT,
        REASON_TOO_LONG,
        UNKNOWN_SETTING,
        STORE_UNAVAILABLE
    }

    /** Exactly one of {@code changed} and {@code refusal} is set. */
    public record Outcome(Row changed, Refusal refusal) {
        public boolean isChanged() {
            return changed != null;
        }
    }

    private final EventTriggerSettingsStore store;
    private final SecurityAdminCheck securityAdmin;
    private final Supplier<EventTriggerTiming> timing;

    /** With the shipped timing values (the blackout and the guard of the decision service stay at their defaults). */
    public EventTriggerSettingsService(EventTriggerSettingsStore store, SecurityAdminCheck securityAdmin) {
        this(store, securityAdmin, () -> EventTriggerTiming.DEFAULTS);
    }

    /** @param timing the timing values in force (the cached reader of {@link EventTriggerTimingService}) */
    public EventTriggerSettingsService(EventTriggerSettingsStore store, SecurityAdminCheck securityAdmin,
            Supplier<EventTriggerTiming> timing) {
        this.store = Objects.requireNonNull(store, "store");
        this.securityAdmin = Objects.requireNonNull(securityAdmin, "securityAdmin");
        this.timing = Objects.requireNonNull(timing, "timing");
    }

    /** The stored switches; the unreadable snapshot (null maps) when the table cannot be read or has no GLOBAL row. */
    public SettingsSnapshot load() {
        try {
            List<Row> rows = store.readAll();
            Boolean global = null;
            Map<String, Boolean> vendors = new LinkedHashMap<>();
            Map<String, Boolean> sources = new LinkedHashMap<>();
            for (Row row : rows) {
                switch (row.level()) {
                    case LEVEL_GLOBAL -> global = row.enabled();
                    case LEVEL_VENDOR -> vendors.put(row.key(), row.enabled());
                    case LEVEL_EVENT_SOURCE -> sources.put(row.key(), row.enabled());
                    default -> {
                        LOG.warning("[EVENT_TRIGGER_SETTINGS] a row has an unknown level; snapshot unreadable");
                        return unreadable();
                    }
                }
            }
            if (global == null) {
                LOG.warning("[EVENT_TRIGGER_SETTINGS] no GLOBAL row; snapshot unreadable");
                return unreadable();
            }
            return new SettingsSnapshot(global, vendors, sources);
        } catch (RuntimeException unreadable) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SETTINGS] settings read failed ("
                    + unreadable.getClass().getSimpleName() + "); snapshot unreadable");
            return unreadable();
        }
    }

    /**
     * Sets one existing switch; audited by the store's transaction. Refuses a caller that is not a
     * {@code security_admin} (checked first, so a refused caller learns nothing about the rows), a reason shorter than
     * {@value #REASON_MIN} or longer than {@value #REASON_MAX} characters, and a level/key pair that has no row.
     */
    public Outcome set(String actorFingerprint, String level, String key, boolean enabled, String reason) {
        if (!isSecurityAdmin(actorFingerprint)) return refused(Refusal.NOT_SECURITY_ADMIN);
        int length = reason == null ? 0 : reason.strip().length();
        if (length < REASON_MIN) return refused(Refusal.REASON_TOO_SHORT);
        if (length > REASON_MAX) return refused(Refusal.REASON_TOO_LONG);
        if (level == null || key == null || key.isBlank()) return refused(Refusal.UNKNOWN_SETTING);
        try {
            return store.update(actorFingerprint, level, key, enabled, reason.strip())
                    .map(row -> new Outcome(row, null))
                    .orElseGet(() -> refused(Refusal.UNKNOWN_SETTING));
        } catch (RuntimeException failed) {
            LOG.log(Level.WARNING, "[EVENT_TRIGGER_SETTINGS] change failed (" + failed.getClass().getSimpleName() + ")");
            return refused(Refusal.STORE_UNAVAILABLE);
        }
    }

    /**
     * The backup blackout and pre-window guard values read by {@link EventTriggerSubmitDecisionService}: the stored timing values
     * (V367, {@code event_trigger_timing_setting}) read through the timing service's 60-second cache, or the shipped values (01:45
     * to 03:00, guard from minute 45) with no row and on any read failure.
     */
    public EventTriggerSubmitDecisionService.WindowSettings windowSettings() {
        EventTriggerTiming inForce = timing.get();
        if (inForce == null) return EventTriggerSubmitDecisionService.WindowSettings.DEFAULTS;
        return new EventTriggerSubmitDecisionService.WindowSettings(
                inForce.blackoutStart(), inForce.blackoutEnd(), inForce.guardStartMinute());
    }

    private boolean isSecurityAdmin(String actorFingerprint) {
        if (actorFingerprint == null || actorFingerprint.isBlank()) return false;
        try {
            return securityAdmin.isSecurityAdmin(actorFingerprint);
        } catch (RuntimeException notEvaluable) {
            return false;
        }
    }

    private static Outcome refused(Refusal refusal) {
        return new Outcome(null, refusal);
    }

    private static SettingsSnapshot unreadable() {
        return new SettingsSnapshot(false, null, null);
    }
}
