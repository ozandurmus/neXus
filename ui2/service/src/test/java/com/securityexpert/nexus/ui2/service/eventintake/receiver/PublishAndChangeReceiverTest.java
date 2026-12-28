package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

/** A publish and a change frame are counted under their own words and are never an accepted install event. */
class PublishAndChangeReceiverTest {

    private static final Instant T0 = Instant.parse("2026-12-28T10:00:00Z");
    private static final String SOURCE = "cp-src-synthetic";
    private static final String HEADER = "<134>1 2026-12-28T10:00:00Z cp-mgmt.example.test CheckPoint 1 - ";

    private static byte[] frame(String pairs) {
        return (HEADER + "[" + pairs + "]").getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void eachFrameHasItsOwnOutcomeWordAndARepeatIsADuplicate() throws Exception {
        List<DirectSyslogIntakeRecord> records = new ArrayList<>();
        IntakeSink sink = record -> {
            records.add(record);
            return IntakeSink.RecordResult.RECORDED;
        };
        InetAddress sender = InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 10});
        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        var source = new EnrolledSyslogSource(SOURCE, SourceVendor.CHECK_POINT, sender, null);
        var receiver = new DirectSyslogReceiver(clock, address -> java.util.Optional.of(source), new SyslogEventAllowlistParser(),
                new EventDedupeKeyHasher(key), new WireSpeedShedder(clock), sink);

        byte[] change = frame("operation:\"Modify Rule\"; subject:\"Object Manipulation\"; objecttype:\"Access Control Rule\"; "
                + "session_uid:\"s-1\"; uid:\"o-1\"; loguid:\"{0x1}\"; time:\"1798452000\"");
        byte[] publish = frame("operation:\"Publish\"; subject:\"Revision Control\"; session_uid:\"s-1\"; loguid:\"{0x2}\"");
        assertEquals(ReceiveOutcome.CHANGE_MESSAGE, receiver.receive(sender, change, change.length, "c"));
        assertEquals(ReceiveOutcome.PUBLISH_MESSAGE, receiver.receive(sender, publish, publish.length, "c"));
        assertEquals(ReceiveOutcome.DUPLICATE, receiver.receive(sender, change, change.length, "c"));
        assertEquals(ReceiveOutcome.DUPLICATE, receiver.receive(sender, publish, publish.length, "c"));

        assertEquals(2, records.size());
        assertEquals(EventClass.POLICY_CHANGE, records.get(0).eventClass());
        assertEquals("o-1", records.get(0).session().objectUid());
        assertEquals(Instant.ofEpochSecond(1_798_452_000L), records.get(0).eventTime());
        assertEquals(EventClass.POLICY_PUBLISHED, records.get(1).eventClass());
        var counters = receiver.countersFor(SOURCE);
        assertEquals(1, counters.count(ReceiveOutcome.CHANGE_MESSAGE));
        assertEquals(1, counters.count(ReceiveOutcome.PUBLISH_MESSAGE));
        assertEquals(0, counters.count(ReceiveOutcome.ACCEPTED));
        assertEquals(0, counters.count(ReceiveOutcome.NOT_ALLOWLISTED));
        assertNull(counters.lastAcceptedAt(), "neither is an install or commit event");
    }
}
