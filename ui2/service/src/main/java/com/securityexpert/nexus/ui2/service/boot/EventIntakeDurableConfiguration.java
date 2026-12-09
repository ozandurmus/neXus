package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeRetentionSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeEventRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeRetentionSettingRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DurableDirectSyslogIntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetention;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.EventIntakeRetentionSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;

/**
 * Wiring of the durable evidence of the direct Check Point syslog feed: the event and scope store, the sink that makes the
 * receiver record into it (a sink bean other than the in-memory default replaces that default, see
 * {@link EventIntakeReceiverConfiguration}), and the hourly retention pass. Nothing here submits a job; the kill switch is read
 * from the same {@code Supplier<SettingsSnapshot>} the status view uses, and a switch that is missing or unreadable is OFF.
 */
@Configuration(proxyBeanMethods = false)
public class EventIntakeDurableConfiguration {

    @Bean
    public EventIntakeEventStore eventIntakeEventStore(TransactionBoundary transactions,
            Supplier<EventTriggerTiming> eventTriggerTimingSupplier) {
        return new JooqEventIntakeEventRepository(transactions, eventTriggerTimingSupplier);
    }

    @Bean
    public DurableDirectSyslogIntakeSink durableDirectSyslogIntakeSink(
            EventIntakeEventStore store, Supplier<SettingsSnapshot> eventTriggerSettingsSnapshot) {
        return new DurableDirectSyslogIntakeSink(store, eventTriggerSettingsSnapshot);
    }

    @Bean
    public EventIntakeRetentionSettingStore eventIntakeRetentionSettingStore(TransactionBoundary transactions) {
        return new JooqEventIntakeRetentionSettingRepository(transactions);
    }

    @Bean
    public EventIntakeRetentionSettingsService eventIntakeRetentionSettingsService(
            EventIntakeRetentionSettingStore store, ObjectProvider<Clock> clock) {
        return new EventIntakeRetentionSettingsService(store, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    public EventIntakeRetention eventIntakeRetention(
            EventIntakeEventStore store,
            ObjectProvider<Clock> clock,
            EventIntakeRetentionSettingsService retentionSettings,
            @Value("${ui2.event-intake.retention.enabled:true}") boolean enabled) {
        return new EventIntakeRetention(store, clock.getIfAvailable(Clock::systemUTC), enabled, retentionSettings::effectiveDays);
    }
}
