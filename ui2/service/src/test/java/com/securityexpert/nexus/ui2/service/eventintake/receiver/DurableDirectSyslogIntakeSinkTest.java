package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitch.SettingsSnapshot;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

/**
 * The durable sink hands the store closed words only, reads the kill switch fail-closed, maps the store's answer to the receiver's
 * closed result and lets a store failure reach the receiver, which counts it as {@code RECORD_FAILED} without remembering the key.
 */
class DurableDirectSyslogIntakeSinkTest {

    private static final Instant T0 = Instant.parse("2026-12-05T10:00:00Z");
    private static final String SOURCE = "cp-src-synthetic";
    private static final String KEY = "hmac-sha256:" + "a".repeat(64);

    private static final class FakeStore implements EventIntakeEventStore {
        final List<EventRecord> events = new ArrayList<>();
        final List<ChangeRecord> changes = new ArrayList<>();
        final List<KillSwitchState> switches = new ArrayList<>();
        boolean duplicate;
        RuntimeException failure;

        @Override
        public Stored record(EventRecord event, KillSwitchState killSwitch) {
            if (failure != null) {
                throw failure;
            }
            events.add(event);
            switches.add(killSwitch);
            return duplicate ? Stored.duplicateEvent() : new Stored(false, java.util.UUID.randomUUID(), TriggerOutcome.DEBOUNCING);
        }

        @Override
        public Stored recordChange(ChangeRecord change) {
            if (failure != null) {
                throw failure;
            }
            changes.add(change);
            return duplicate ? Stored.duplicateEvent() : new Stored(false, null, null);
        }

        @Override
        public java.util.Optional<PublishSession> publishSession(String sourceId, String sessionUid) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int deletePublishChangesBefore(Instant cutoff, int limit) {
            return 0;
        }

        @Override
        public int deletePublishSessionsBefore(Instant cutoff, int limit) {
            return 0;
        }

        @Override
        public Map<String, SourceSummary> summaries(Instant now) {
            return Map.of();
        }

        @Override
        public int deleteEventsBefore(Instant cutoff, int limit) {
            return 0;
        }

        @Override
        public int deleteIdleScopesBefore(Instant cutoff, int limit) {
            return 0;
        }
    }

    private static DirectSyslogIntakeRecord record() {
        return new DirectSyslogIntakeRecord(SOURCE, SourceVendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.SUCCEEDED, KEY, T0);
    }

    private static Supplier<SettingsSnapshot> allOn() {
        return () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of(SOURCE, true));
    }

    @Test
    void theStoreGetsClosedWordsAndTheSinkMapsItsAnswer() {
        FakeStore store = new FakeStore();
        var sink = new DurableDirectSyslogIntakeSink(store, allOn());
        assertEquals(IntakeSink.RecordResult.RECORDED, sink.record(record()));
        store.duplicate = true;
        assertEquals(IntakeSink.RecordResult.DUPLICATE, sink.record(record()));
        var event = store.events.get(0);
        assertEquals(new EventIntakeEventStore.EventRecord(SOURCE, "CHECK_POINT", "POLICY_INSTALLED", "SUCCEEDED", KEY, T0), event);
        assertEquals(List.of(KillSwitchState.ALL_OPEN, KillSwitchState.ALL_OPEN), store.switches);
    }

    @Test
    void aVendorWithoutATriggerIsRecordedWithTheSwitchClosedEvenWhenEveryRowIsOn() {
        FakeStore store = new FakeStore();
        for (SourceVendor vendor : SourceVendor.values()) {
            if (vendor == SourceVendor.CHECK_POINT) {
                continue;
            }
            Supplier<SettingsSnapshot> on = () -> new SettingsSnapshot(true, Map.of(vendor.name(), true), Map.of(SOURCE, true));
            new DurableDirectSyslogIntakeSink(store, on).record(new DirectSyslogIntakeRecord(
                    SOURCE, vendor, EventClass.CONFIG_COMMITTED, EventOutcome.SUCCEEDED, KEY, T0));
            assertEquals(vendor.name(), store.events.get(store.events.size() - 1).vendor());
        }
        assertEquals(5, store.switches.size());
        assertTrue(store.switches.stream().noneMatch(KillSwitchState::isOpen));
    }

    @Test
    void everySwitchThatIsNotExplicitlyOnIsClosed() {
        FakeStore store = new FakeStore();
        List<Supplier<SettingsSnapshot>> notOn = List.of(
                () -> new SettingsSnapshot(false, Map.of("CHECK_POINT", true), Map.of(SOURCE, true)),
                () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", false), Map.of(SOURCE, true)),
                () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of(SOURCE, false)),
                () -> new SettingsSnapshot(true, Map.of("CHECK_POINT", true), Map.of()),
                () -> new SettingsSnapshot(true, Map.of(), Map.of(SOURCE, true)),
                () -> new SettingsSnapshot(false, null, null),
                () -> null,
                () -> {
                    throw new IllegalStateException("settings store down");
                });
        for (Supplier<SettingsSnapshot> settings : notOn) {
            new DurableDirectSyslogIntakeSink(store, settings).record(record());
        }
        assertEquals(notOn.size(), store.switches.size());
        assertTrue(store.switches.stream().noneMatch(KillSwitchState::isOpen), "a switch that is OFF, missing or unreadable is closed");
    }

    @Test
    void aStoreFailureIsCountedByTheReceiverAsRecordFailedAndTheKeyIsNotRemembered() throws Exception {
        FakeStore store = new FakeStore();
        store.failure = new IllegalStateException("planted-store-detail 192.0.2.77");
        InetAddress sender = InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 10});
        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        byte[] hmacKey = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(hmacKey);
        var source = new EnrolledSyslogSource(SOURCE, SourceVendor.CHECK_POINT, sender, null);
        var receiver = new DirectSyslogReceiver(clock,
                address -> address.equals(sender) ? Optional.of(source) : Optional.empty(),
                new SyslogEventAllowlistParser(), new EventDedupeKeyHasher(hmacKey),
                new WireSpeedShedder(clock, WireSpeedShedder.Config.defaults()),
                new DurableDirectSyslogIntakeSink(store, allOn()));
        byte[] frame = ("<134>1 2026-12-05T10:00:00Z FW-TANGO-04 CheckPoint 4201 - [operation:\"Install Security policy\"; "
                + "operation number:\"7\"; session_name:\"s-1\";]").getBytes(StandardCharsets.UTF_8);

        assertEquals(ReceiveOutcome.RECORD_FAILED, receiver.receive(sender, frame, frame.length, null));
        assertEquals(ReceiveOutcome.RECORD_FAILED, receiver.receive(sender, frame, frame.length, null), "a failed key is not remembered");
        assertEquals(2, receiver.countersFor(SOURCE).count(ReceiveOutcome.RECORD_FAILED));
        assertFalse(receiver.countersFor(SOURCE).countsByOutcome().containsKey(ReceiveOutcome.ACCEPTED));

        store.failure = null;
        assertEquals(ReceiveOutcome.ACCEPTED, receiver.receive(sender, frame, frame.length, null));
        assertEquals(1, store.events.size());
    }
}
