package com.securityexpert.nexus.ui2.service.boot;

import java.time.Clock;
import java.util.Optional;
import java.util.function.Supplier;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeReceiverStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerSettingsStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventTriggerTimingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeLimitRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventIntakeReceiverRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.JooqEventTriggerTimingRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyEventTriggerRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;
import com.securityexpert.nexus.ui2.service.eventtrigger.DirectSyslogEventTriggerStatusSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EffectiveDegradedLookback;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSilenceSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverLimitsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeReceiverSync;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSettingsService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerTimingService;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerWriteGuard;
import com.securityexpert.nexus.ui2.service.eventtrigger.PolicyEventTriggerFacts;
import com.securityexpert.nexus.ui2.service.policy.PolicySources;
import com.securityexpert.nexus.ui2.service.privacy.HmacKeyProvider;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * Wiring of the direct Check Point syslog receiver, its stored setting and sources, and the kill-switch store
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} sections 2 and 2.1).
 *
 * <p>Nothing listens until a {@code security_admin} stores a transport and a port; the kill switch stays as seeded (OFF) and
 * nothing here submits a job. The default intake sink only counts in memory; any other {@link IntakeSink} bean (a later durable
 * sink) is used instead of it. The dedupe key is derived from the installation's HMAC key; with no usable key the receiver
 * never binds ({@code DEDUPE_KEY_MISSING}), and no default key exists.</p>
 */
@Configuration(proxyBeanMethods = false)
public class EventIntakeReceiverConfiguration {

    @Bean
    public EventIntakeReceiverStore eventIntakeReceiverStore(TransactionBoundary transactions) {
        return new JooqEventIntakeReceiverRepository(transactions);
    }

    @Bean
    public EventTriggerSettingsStore eventTriggerSettingsStore(TransactionBoundary transactions) {
        return new JooqEventTriggerSettingsRepository(transactions);
    }

    @Bean
    public EventTriggerTimingStore eventTriggerTimingStore(TransactionBoundary transactions) {
        return new JooqEventTriggerTimingRepository(transactions);
    }

    /** The timing of event-triggered collection (blackout, guard, debounce, cooldown, hourly caps): stored, tighten-only, read through a 60-second cache. */
    @Bean
    public EventTriggerTimingService eventTriggerTimingService(EventTriggerTimingStore store, RbacEvaluator rbac,
            ObjectProvider<Clock> clock) {
        return new EventTriggerTimingService(store, EventTriggerSettingsService.SecurityAdminCheck.of(rbac),
                clock.getIfAvailable(Clock::systemUTC));
    }

    /** The timing values in force, read by the debounce of the durable intake and by the submit decision. */
    @Bean
    public Supplier<EventTriggerTiming> eventTriggerTimingSupplier(EventTriggerTimingService timing) {
        return timing.supplier();
    }

    @Bean
    public EventTriggerSettingsService eventTriggerSettingsService(EventTriggerSettingsStore store, RbacEvaluator rbac,
            Supplier<EventTriggerTiming> eventTriggerTimingSupplier) {
        return new EventTriggerSettingsService(store, EventTriggerSettingsService.SecurityAdminCheck.of(rbac),
                eventTriggerTimingSupplier);
    }

    /** The kill-switch snapshot the status view reads (the unreadable snapshot when the store fails: fail-closed). */
    @Bean
    public Supplier<SettingsSnapshot> eventTriggerSettingsSnapshot(EventTriggerSettingsService settings) {
        return settings::load;
    }

    /** The default sink: counts in memory and records nothing durable. Replaced by any other {@link IntakeSink} bean. */
    @Bean
    public InMemoryCountingIntakeSink defaultDirectSyslogIntakeSink() {
        return new InMemoryCountingIntakeSink();
    }

    @Bean(destroyMethod = "close")
    public DirectSyslogReceiverRuntime directSyslogReceiverRuntime(
            ObjectProvider<Clock> clock,
            ObjectProvider<HmacKeyProvider> keys,
            ObjectProvider<IntakeSink> sinks,
            InMemoryCountingIntakeSink defaultSink) {
        HmacKeyProvider provider = keys.getIfAvailable();
        byte[] installationKey = provider == null ? null : provider.getSecretKey();
        IntakeSink sink = sinks.orderedStream()
                .filter(candidate -> candidate != defaultSink)
                .findFirst()
                .orElse(defaultSink);
        return DirectSyslogReceiverRuntime.create(clock.getIfAvailable(Clock::systemUTC), installationKey, sink, null);
    }

    /**
     * A source can be bound only to an enrolled Check Point manager of the policy sources and to a domain a policy of it is
     * stored for; without the policy side every binding is refused.
     */
    @Bean
    public EventIntakeReceiverService eventIntakeReceiverService(EventIntakeReceiverStore store, DirectSyslogReceiverRuntime runtime,
            ObjectProvider<PolicyEventTriggerRepository> policies) {
        PolicyEventTriggerRepository repository = policies.getIfAvailable();
        return repository == null ? new EventIntakeReceiverService(store, runtime)
                : new EventIntakeReceiverService(store, runtime, (managerId, domainRef) -> {
                    var manager = repository.managers().stream().filter(m -> m.deviceId().equals(managerId)).findFirst()
                            .orElse(null);
                    if (manager == null) return EventIntakeReceiverService.Refusal.MANAGER_UNKNOWN;
                    return domainRef == null || manager.domains().stream().anyMatch(d -> d.domainRef().equals(domainRef))
                            ? null : EventIntakeReceiverService.Refusal.MANAGER_DOMAIN_UNKNOWN;
                });
    }

    @Bean
    public EventIntakeLimitStore eventIntakeLimitStore(TransactionBoundary transactions) {
        return new JooqEventIntakeLimitRepository(transactions);
    }

    /** The receiver's rate caps (per-source and global rate and burst): stored, tighten-only, applied without a restart. */
    @Bean
    public EventIntakeReceiverLimitsService eventIntakeReceiverLimitsService(EventIntakeLimitStore store,
            DirectSyslogReceiverRuntime runtime) {
        return new EventIntakeReceiverLimitsService(store, runtime);
    }

    @Bean(initMethod = "start", destroyMethod = "close")
    public EventIntakeReceiverSync eventIntakeReceiverSync(EventIntakeReceiverService service,
            EventIntakeReceiverLimitsService limits) {
        return new EventIntakeReceiverSync(service, limits);
    }

    @Bean
    public EventTriggerStatusSource directSyslogEventTriggerStatusSource(
            EventIntakeReceiverService service, ObjectProvider<Clock> clock, ObjectProvider<EventIntakeEventStore> events,
            ObjectProvider<EventIntakeCounterStore> counters, ObjectProvider<EventTriggerSilenceSettingsService> silence,
            ObjectProvider<PolicyEventTriggerRepository> policies, ObjectProvider<DeviceRepository> devices,
            ObjectProvider<PolicyPublishTrialRepository> trials) {
        // The DEGRADED lookback is the operator setting (V389); without the settings service the shipped 7 days apply.
        EventTriggerSilenceSettingsService settings = silence.getIfAvailable();
        var source = new DirectSyslogEventTriggerStatusSource(
                service, clock.getIfAvailable(Clock::systemUTC), events.getIfAvailable(), counters.getIfAvailable(),
                settings == null ? () -> EffectiveDegradedLookback.SHIPPED : settings::effectiveDegradedLookback);
        PolicyPublishTrialRepository trial = trials.getIfAvailable();
        if (trial != null) source.withSilentTrial(trial::summary);
        PolicyEventTriggerRepository repository = policies.getIfAvailable();
        if (repository == null) return source;
        DeviceRepository names = devices.getIfAvailable();
        return source.withPolicyFacts(new PolicyEventTriggerFacts(repository, deviceId -> PolicySources.displayName(
                names == null ? Optional.empty() : names.findSummary(deviceId).flatMap(d -> d.observedHostname()))));
    }

    @Bean
    public EventTriggerWriteGuard eventTriggerWriteGuard(ActionRegistry actions, RbacEvaluator rbac, ObjectProvider<Clock> clock) {
        return new EventTriggerWriteGuard(actions, rbac, clock.getIfAvailable(Clock::systemUTC));
    }
}
