package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.InetAddress;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeLimitStore.LimitRow;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiverRuntime;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.InMemoryCountingIntakeSink;

/** The periodic pass makes the rate caps follow the stored value, and an unreadable caps table never stops the listener sync. */
class EventIntakeReceiverSyncTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-05T10:00:00Z"), ZoneOffset.UTC);

    @Test
    void aPassAppliesTheStoredCapsAndAFailingCapsReadFallsBackWithoutStoppingTheListenerSync() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        try (var runtime = DirectSyslogReceiverRuntime.create(CLOCK, key, new InMemoryCountingIntakeSink(), InetAddress.getLoopbackAddress())) {
            var listenerStore = new InMemoryEventIntakeReceiverStore();
            var limitStore = new InMemoryEventIntakeLimitStore();
            var sync = new EventIntakeReceiverSync(new EventIntakeReceiverService(listenerStore, runtime),
                    new EventIntakeReceiverLimitsService(limitStore, runtime));

            limitStore.row = new LimitRow(5, 10, 100, 200, "tighten during the pilot", "actor-synthetic", Instant.EPOCH);
            sync.tick();
            assertEquals(5, runtime.effectiveRateLimits().orElseThrow()[0]);
            assertEquals(200, runtime.effectiveRateLimits().orElseThrow()[3]);

            limitStore.readFailure = new IllegalStateException("db down");
            sync.tick();
            assertEquals(50, runtime.effectiveRateLimits().orElseThrow()[0], "an unreadable table means the shipped values");
            assertEquals(500, runtime.effectiveRateLimits().orElseThrow()[1]);
            assertEquals(true, new EventIntakeReceiverService(listenerStore, runtime).sync(),
                    "the listener sync is independent of the caps table");
        }
    }
}
