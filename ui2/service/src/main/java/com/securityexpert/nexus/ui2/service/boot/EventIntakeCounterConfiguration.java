package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterSettingRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeCounterRepository;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterFlusher;
import com.securityexpert.nexus.ui2.service.eventintake.counters.EventIntakeCounterRetention;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakePilotMeasurementService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Wiring of the durable hourly counters of the direct syslog receiver and their 14-day pilot read
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} sections 4.6 and 8 step 2): the store, the 30-second flusher (scheduled
 * only while Spring scheduling is enabled, flushed once more at shutdown), the retention pass (kept for the stored 14 to 90 days, default 90) and the read service.
 * Nothing here submits a job or touches a device.
 */
@Configuration(proxyBeanMethods = false)
public class EventIntakeCounterConfiguration {

    @Bean
    public EventIntakeCounterStore eventIntakeCounterStore(TransactionBoundary transactions) {
        return new JooqEventIntakeCounterRepository(transactions);
    }

    @Bean(destroyMethod = "close")
    public EventIntakeCounterFlusher eventIntakeCounterFlusher(
            DirectSyslogReceiverRuntime runtime, EventIntakeCounterStore store, ObjectProvider<Clock> clock) {
        return new EventIntakeCounterFlusher(EventIntakeCounterFlusher.viewOf(runtime), store, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    public EventIntakeCounterSettingStore eventIntakeCounterSettingStore(TransactionBoundary transactions) {
        return new JooqEventIntakeCounterSettingRepository(transactions);
    }

    @Bean
    public EventIntakeCounterSettingsService eventIntakeCounterSettingsService(
            EventIntakeCounterSettingStore store, ObjectProvider<Clock> clock) {
        return new EventIntakeCounterSettingsService(store, clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    public EventIntakeCounterRetention eventIntakeCounterRetention(
            EventIntakeCounterStore store,
            EventIntakeCounterSettingsService settings,
            ObjectProvider<Clock> clock,
            @Value("${ui2.event-intake.counter-retention.enabled:true}") boolean enabled) {
        return new EventIntakeCounterRetention(store, settings::effectiveDays, clock.getIfAvailable(Clock::systemUTC), enabled);
    }

    @Bean
    public EventIntakePilotMeasurementService eventIntakePilotMeasurementService(
            EventIntakeCounterStore store, TopologyNamePseudonymizer names, ObjectProvider<Clock> clock,
            EventIntakeCounterSettingsService settings) {
        return new EventIntakePilotMeasurementService(store, names, clock.getIfAvailable(Clock::systemUTC), settings::effectiveDays);
    }
}
