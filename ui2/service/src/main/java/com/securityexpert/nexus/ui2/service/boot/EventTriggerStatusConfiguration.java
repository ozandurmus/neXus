package com.securityexpert.nexus.ui2.service.boot;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSilenceSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSilenceSettingRepository;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerDecisionLog;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.util.function.Supplier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wiring of the read-only event-trigger operator status (Operations &gt; Event trigger).
 *
 * <p>Two parts have no implementation yet and fall back fail-closed: the kill-switch settings store (a
 * {@code Supplier<SettingsSnapshot>} bean; until one exists the snapshot is unreadable, so the screen says the
 * settings are unavailable and the trigger is fail-closed, never "enabled") and the event source status provider
 * ({@link EventTriggerStatusSource}; until one exists no event source is configured).</p>
 */
@Configuration
public class EventTriggerStatusConfiguration {

    /** The unreadable snapshot: no store is wired, so the kill-switch state is not known. */
    static final Supplier<SettingsSnapshot> UNREADABLE_SETTINGS = () -> null;

    /** In-memory submit-decision counts for the status panel; restarts with the pod. */
    @Bean
    public EventTriggerDecisionLog eventTriggerDecisionLog(ObjectProvider<Clock> clock) {
        return new EventTriggerDecisionLog(clock.getIfAvailable(Clock::systemUTC).instant());
    }

    @Bean
    public EventTriggerSilenceSettingStore eventTriggerSilenceSettingStore(TransactionBoundary transactions) {
        return new JooqEventTriggerSilenceSettingRepository(transactions);
    }

    @Bean
    public EventTriggerSilenceSettingsService eventTriggerSilenceSettingsService(
            EventTriggerSilenceSettingStore store, ObjectProvider<Clock> clock,
            ObjectProvider<EventIntakeCounterSettingsService> counterRetention) {
        // The DEGRADED lookback never reaches past the counters that are kept: the retention in force clamps it (V389).
        EventIntakeCounterSettingsService retention = counterRetention.getIfAvailable();
        return retention == null
                ? new EventTriggerSilenceSettingsService(store, clock.getIfAvailable(Clock::systemUTC))
                : new EventTriggerSilenceSettingsService(store, clock.getIfAvailable(Clock::systemUTC), retention::effectiveDays);
    }

    @Bean
    public EventTriggerStatusService eventTriggerStatusService(
            ObjectProvider<Supplier<SettingsSnapshot>> settings,
            ObjectProvider<EventTriggerStatusSource> source,
            TopologyNamePseudonymizer names,
            ObjectProvider<Clock> clock,
            EventTriggerDecisionLog decisions,
            EventTriggerSilenceSettingsService silence) {
        return new EventTriggerStatusService(
                settings.getIfAvailable(() -> UNREADABLE_SETTINGS),
                source.getIfAvailable(EventTriggerStatusSource::none),
                names,
                clock.getIfAvailable(Clock::systemUTC),
                decisions,
                silence::effectiveDays,
                silence::effectiveWindows,
                silence::effectiveDegradedLookback);
    }
}
