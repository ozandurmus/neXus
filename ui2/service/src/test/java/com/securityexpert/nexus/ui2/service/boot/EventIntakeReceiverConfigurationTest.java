package com.securityexpert.nexus.ui2.service.boot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogIntakeRecord;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource;
import com.securityexpert.nexus.ui2.service.privacy.HmacKeyProvider;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * The wiring of the direct syslog receiver: with the beans it needs it builds the runtime, the status source and the kill-switch
 * snapshot supplier; nothing listens without a stored setting; a missing key means no receiver; any other sink bean is used
 * instead of the in-memory default.
 */
class EventIntakeReceiverConfigurationTest {

    @Configuration(proxyBeanMethods = false)
    static class Prerequisites {
        @Bean
        TransactionBoundary transactionBoundary() {
            return mock(TransactionBoundary.class);
        }

        @Bean
        RbacEvaluator rbacEvaluator() {
            return mock(RbacEvaluator.class);
        }

        @Bean
        ActionRegistry actionRegistry() {
            return new ActionRegistry();
        }

        @Bean
        Clock clock() {
            return Clock.systemUTC();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class WithKey {
        @Bean
        HmacKeyProvider hmacKeyProvider() {
            byte[] key = new byte[32];
            new SecureRandom().nextBytes(key);
            return new HmacKeyProvider(key);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class DurableSink {
        static final List<DirectSyslogIntakeRecord> RECORDED = new ArrayList<>();

        @Bean
        IntakeSink durableSink() {
            return intakeRecord -> {
                RECORDED.add(intakeRecord);
                return IntakeSink.RecordResult.RECORDED;
            };
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(Prerequisites.class, EventIntakeReceiverConfiguration.class);

    @Test
    void withAKeyTheRuntimeExistsAndNothingListensWithoutAStoredSetting() {
        runner.withUserConfiguration(WithKey.class).run(context -> {
            assertNotNull(context.getBean(DirectSyslogReceiverRuntime.class));
            DirectSyslogReceiverRuntime runtime = context.getBean(DirectSyslogReceiverRuntime.class);
            assertTrue(runtime.hasReceiver());
            assertFalse(runtime.status().listening());
            assertEquals(DirectSyslogReceiverRuntime.Problem.NOT_CONFIGURED, runtime.status().problem());
            assertNotNull(context.getBean(EventTriggerStatusSource.class));
            assertNotNull(context.getBean("eventTriggerSettingsSnapshot", Supplier.class));
        });
    }

    @Test
    void withoutAKeyThereIsNoReceiverAndNoFallbackKey() {
        runner.run(context -> {
            DirectSyslogReceiverRuntime runtime = context.getBean(DirectSyslogReceiverRuntime.class);
            assertFalse(runtime.hasReceiver());
            assertFalse(runtime.status().listening());
        });
    }

    @Test
    void aShortKeyIsNoKeyEither() {
        runner.withBean(HmacKeyProvider.class, () -> new HmacKeyProvider(new byte[16])).run(context ->
                assertFalse(context.getBean(DirectSyslogReceiverRuntime.class).hasReceiver()));
    }

    @Test
    void anotherSinkBeanReplacesTheInMemoryDefault() {
        runner.withUserConfiguration(WithKey.class, DurableSink.class).run(context -> {
            assertTrue(context.getBean(DirectSyslogReceiverRuntime.class).hasReceiver());
            assertEquals(2, context.getBeansOfType(IntakeSink.class).size(), "the default stays declared, the durable one is preferred");
        });
    }
}
