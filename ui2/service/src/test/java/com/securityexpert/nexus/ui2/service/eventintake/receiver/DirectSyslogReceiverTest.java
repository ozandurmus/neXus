package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.liveness.EventPipelineLivenessState;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.SourceCounters;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The direct Check Point syslog pipeline ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}):
 * enrolled source, operation allowlist, unknown source, size cap, dedupe, outcome UNKNOWN, rate caps,
 * no raw value in the record and aiview masking. Synthetic addresses only (192.0.2.x, 198.51.100.x).
 */
class DirectSyslogReceiverTest {

    private static final Instant T0 = Instant.parse("2026-12-02T08:00:00Z");

    private final MutableClock clock = new MutableClock(T0);
    private final List<DirectSyslogIntakeRecord> recorded = new ArrayList<>();
    private InetAddress enrolledAddress;
    private InetAddress unknownAddress;
    private EnrolledSyslogSource source;
    private DirectSyslogReceiver receiver;

    @BeforeEach
    void setUp() throws UnknownHostException {
        enrolledAddress = InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 10});
        unknownAddress = InetAddress.getByAddress(new byte[] {(byte) 198, 51, 100, 7});
        source = new EnrolledSyslogSource("cp-src-alpha", Vendor.CHECK_POINT, enrolledAddress, "DOMAIN-TANGO-04");
        receiver = receiver(WireSpeedShedder.Config.defaults(), intake -> {
            recorded.add(intake);
            return IntakeSink.RecordResult.RECORDED;
        });
    }

    private DirectSyslogReceiver receiver(WireSpeedShedder.Config config, IntakeSink sink) {
        // The dedupe key is built at run time, never a literal.
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        return new DirectSyslogReceiver(
                clock,
                address -> address.equals(source.sourceAddress()) ? Optional.of(source) : Optional.empty(),
                new SyslogEventAllowlistParser(),
                new EventDedupeKeyHasher(key),
                new WireSpeedShedder(clock, config),
                sink);
    }

    private static byte[] cpFrame(String opNumber, String opName, String extra) {
        String frame = "<134>1 2026-12-02T08:00:00Z FW-TANGO-04 CheckPoint 4201 - "
                + "[operation:\"" + opName + "\"; operation number:\"" + opNumber + "\"; " + extra + "]";
        return frame.getBytes(StandardCharsets.UTF_8);
    }

    private ReceiveOutcome send(InetAddress from, byte[] frame) {
        return receiver.receive(from, frame, frame.length, null);
    }

    @ParameterizedTest
    @CsvSource({
        "7, Install Security policy",
        "39, Install Last Policy",
        "40, MDS Assign Global Policy",
        "41, Install Last Policy"
    })
    void enrolledCheckPointSourceWithAllowlistedOperationIsAccepted(String opNumber, String opName) {
        ReceiveOutcome outcome = send(enrolledAddress, cpFrame(opNumber, opName, "session_name:\"s-" + opNumber + "\";"));

        assertEquals(ReceiveOutcome.ACCEPTED, outcome);
        assertEquals(1, recorded.size());
        DirectSyslogIntakeRecord intake = recorded.get(0);
        assertEquals("cp-src-alpha", intake.sourceId());
        assertEquals(Vendor.CHECK_POINT, intake.vendor());
        assertNotNull(intake.eventClass());
        assertTrue(intake.dedupeKey().startsWith("hmac-sha256:"));
        assertEquals(T0, intake.receivedAt());
        SourceCounters counters = receiver.countersFor("cp-src-alpha");
        assertEquals(1, counters.count(ReceiveOutcome.ACCEPTED));
        assertEquals(T0, counters.lastAcceptedAt());
    }

    @Test
    void operationEightUninstallIsRefused() {
        ReceiveOutcome outcome = send(enrolledAddress, cpFrame("8", "Uninstall Security policy", "session_name:\"s-8\";"));

        assertEquals(ReceiveOutcome.NOT_ALLOWLISTED, outcome);
        assertTrue(recorded.isEmpty());
        SourceCounters counters = receiver.countersFor("cp-src-alpha");
        assertEquals(1, counters.count(ReceiveOutcome.NOT_ALLOWLISTED));
        assertNull(counters.lastAcceptedAt());
        assertEquals(T0, counters.lastFrameAt());
    }

    @Test
    void unknownSenderIsDroppedAndCountedWithoutItsAddress() {
        ReceiveOutcome outcome = send(unknownAddress, cpFrame("7", "Install Security policy", "session_name:\"s-1\";"));

        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, outcome);
        assertTrue(recorded.isEmpty());
        assertEquals(Map.of(ReceiveOutcome.UNKNOWN_SOURCE, 1L), receiver.unenrolledCounts());
        assertEquals(0, receiver.countersFor("cp-src-alpha").count(ReceiveOutcome.UNKNOWN_SOURCE));
        assertFalse(receiver.unenrolledCounts().toString().contains("198.51.100"));
    }

    @Test
    void oversizeFrameIsDroppedBeforeParsing() {
        byte[] big = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 1];
        Arrays.fill(big, (byte) 'a');

        assertEquals(ReceiveOutcome.OVERSIZE, send(enrolledAddress, big));
        // A UDP datagram cut at the buffer still reports its wire length.
        byte[] cut = Arrays.copyOf(big, DirectSyslogReceiver.MAX_FRAME_BYTES);
        assertEquals(ReceiveOutcome.OVERSIZE, receiver.receive(enrolledAddress, cut, 9000, null));
        // An oversize frame from an unknown sender is an unknown source (PO record 2026-12-02 control 1), counted without an address.
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(unknownAddress, big));

        assertTrue(recorded.isEmpty());
        assertEquals(2, receiver.countersFor("cp-src-alpha").count(ReceiveOutcome.OVERSIZE));
        assertEquals(Map.of(ReceiveOutcome.UNKNOWN_SOURCE, 1L), receiver.unenrolledCounts());
    }

    @Test
    void sameEventTwiceIsRecordedOnce() {
        byte[] frame = cpFrame("7", "Install Security policy", "loguid:\"{0x6745abc1,0x00000001}\";");

        assertEquals(ReceiveOutcome.ACCEPTED, send(enrolledAddress, frame));
        clock.advance(Duration.ofMinutes(5));
        assertEquals(ReceiveOutcome.DUPLICATE, send(enrolledAddress, frame));

        assertEquals(1, recorded.size());
        SourceCounters counters = receiver.countersFor("cp-src-alpha");
        assertEquals(1, counters.count(ReceiveOutcome.ACCEPTED));
        assertEquals(1, counters.count(ReceiveOutcome.DUPLICATE));
        assertEquals(T0, counters.lastAcceptedAt());
    }

    @Test
    void duplicateReportedByTheStoreIsCountedAsDuplicate() {
        DirectSyslogReceiver storeDedupes = receiver(WireSpeedShedder.Config.defaults(),
                intake -> IntakeSink.RecordResult.DUPLICATE);
        byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-9\";");

        assertEquals(ReceiveOutcome.DUPLICATE, storeDedupes.receive(enrolledAddress, frame, frame.length, null));
    }

    @Test
    void outcomeIsUnknownWhenTheFrameCarriesNoOutcome() {
        send(enrolledAddress, cpFrame("7", "Install Security policy", "session_name:\"s-2\";"));

        assertEquals(EventOutcome.UNKNOWN, recorded.get(0).eventOutcome());
    }

    @Test
    void recordHoldsNoRawValue() {
        send(enrolledAddress, cpFrame("7", "Install Security policy",
                "session_name:\"planted-session-name\"; administrator:\"planted-admin\";"));

        String text = recorded.get(0).toString();
        for (String planted : List.of("planted-session-name", "planted-admin", "FW-TANGO-04", "192.0.2.10", "Install")) {
            assertFalse(text.contains(planted), "record leaks " + planted);
        }
        assertFalse(source.toString().contains("192.0.2"));
    }

    @Test
    void perSourceRateCapDropsAndCounts() {
        WireSpeedShedder.Config tight = new WireSpeedShedder.Config(1.0, 2, 1_000.0, 1_000, 100,
                5_000L, 10L * 1024 * 1024, 10, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver capped = receiver(tight, intake -> IntakeSink.RecordResult.RECORDED);

        List<ReceiveOutcome> outcomes = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-r" + i + "\";");
            outcomes.add(capped.receive(enrolledAddress, frame, frame.length, null));
        }

        assertEquals(List.of(ReceiveOutcome.ACCEPTED, ReceiveOutcome.ACCEPTED,
                ReceiveOutcome.RATE_LIMITED_SOURCE, ReceiveOutcome.RATE_LIMITED_SOURCE), outcomes);
        assertEquals(2, capped.countersFor("cp-src-alpha").count(ReceiveOutcome.RATE_LIMITED_SOURCE));
    }

    @Test
    void globalRateCapDropsAndCounts() {
        WireSpeedShedder.Config tight = new WireSpeedShedder.Config(1_000.0, 1_000, 1.0, 1, 100,
                5_000L, 10L * 1024 * 1024, 10, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver capped = receiver(tight, intake -> IntakeSink.RecordResult.RECORDED);

        byte[] first = cpFrame("7", "Install Security policy", "session_name:\"s-g1\";");
        byte[] second = cpFrame("7", "Install Security policy", "session_name:\"s-g2\";");
        assertEquals(ReceiveOutcome.ACCEPTED, capped.receive(enrolledAddress, first, first.length, null));
        assertEquals(ReceiveOutcome.RATE_LIMITED_GLOBAL, capped.receive(enrolledAddress, second, second.length, null));
    }

    @Test
    void storeFailureIsCountedAndNotRemembered() {
        DirectSyslogReceiver failing = receiver(WireSpeedShedder.Config.defaults(), intake -> {
            throw new IllegalStateException("planted-store-detail");
        });
        byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-f\";");

        assertEquals(ReceiveOutcome.RECORD_FAILED, failing.receive(enrolledAddress, frame, frame.length, null));
        assertEquals(ReceiveOutcome.RECORD_FAILED, failing.receive(enrolledAddress, frame, frame.length, null));
    }

    @Test
    void nonCheckPointEventFromAnEnrolledSourceIsAVendorMismatch() {
        byte[] fgt = ("<189>Nov  5 09:01:02 h fortigate: date=2026-11-05 time=09:01:02 "
                + "devid=\"FGT-TEST-0001\" logid=\"44547\" cfgtid=554433221").getBytes(StandardCharsets.UTF_8);

        assertEquals(ReceiveOutcome.VENDOR_MISMATCH, send(enrolledAddress, fgt));
        assertTrue(recorded.isEmpty());
    }

    @Test
    void transportRefusalFromAnUnknownSenderIsUnknownSource() {
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE,
                receiver.recordTransportRefusal(unknownAddress, ReceiveOutcome.OVERSIZE));
        assertEquals(ReceiveOutcome.FRAMING_ERROR,
                receiver.recordTransportRefusal(enrolledAddress, ReceiveOutcome.FRAMING_ERROR));
        assertThrows(IllegalArgumentException.class,
                () -> receiver.recordTransportRefusal(enrolledAddress, ReceiveOutcome.ACCEPTED));
    }

    private static InetAddress ip(int... octets) throws UnknownHostException {
        byte[] raw = new byte[octets.length];
        for (int i = 0; i < octets.length; i++) {
            raw[i] = (byte) octets[i];
        }
        return InetAddress.getByAddress(raw);
    }

    @Test
    void unenrolledFramesAreCountedByAddressClassAndAgreeWithTheOutcomeCount() throws UnknownHostException {
        byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-c1\";");
        InetAddress privateSender = ip(10, 1, 2, 3);
        InetAddress documentationSender = ip(198, 51, 100, 9);
        InetAddress ipv6Sender = InetAddress.getByName("2001:db8::7");

        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(privateSender, frame));
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(privateSender, frame));
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(documentationSender, frame));
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(ipv6Sender, frame));

        DirectSyslogReceiver.TrafficTotals totals = receiver.trafficTotals();
        assertEquals(2, totals.unenrolledRfc1918());
        assertEquals(1, totals.unenrolledOtherIpv4());
        assertEquals(1, totals.unenrolledIpv6());
        assertEquals(receiver.unenrolledCounts().get(ReceiveOutcome.UNKNOWN_SOURCE),
                totals.unenrolledRfc1918() + totals.unenrolledOtherIpv4() + totals.unenrolledIpv6());
        assertEquals(T0, totals.countedSince());
        assertEquals(0, totals.refusedRateLimited());
        assertEquals(0, totals.refusedQueueFull());
        assertEquals(0, totals.refusedFloodFuse());
    }

    @Test
    void transportRefusalsFromUnenrolledAddressesAreCountedInTheirClass() throws UnknownHostException {
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE,
                receiver.recordTransportRefusal(ip(172, 16, 5, 5), ReceiveOutcome.UNKNOWN_SOURCE));
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE,
                receiver.recordTransportRefusal(unknownAddress, ReceiveOutcome.OVERSIZE));
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE,
                receiver.recordTransportRefusal(InetAddress.getByName("2001:db8::9"), ReceiveOutcome.OVERSIZE, "tcp:x", 10));
        // An enrolled sender's framing error is not unenrolled traffic.
        assertEquals(ReceiveOutcome.FRAMING_ERROR, receiver.recordTransportRefusal(enrolledAddress, ReceiveOutcome.FRAMING_ERROR));

        DirectSyslogReceiver.TrafficTotals totals = receiver.trafficTotals();
        assertEquals(1, totals.unenrolledRfc1918());
        assertEquals(1, totals.unenrolledOtherIpv4());
        assertEquals(1, totals.unenrolledIpv6());
    }

    @Test
    void oversizeUdpDatagramFromAnUnenrolledSenderIsAnUnknownSourceCountedByAddressClass() {
        byte[] huge = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 1];
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, receiver.receive(unknownAddress, huge, huge.length, null));
        // A datagram cut at the buffer reports its wire length: still an unknown source.
        byte[] cut = Arrays.copyOf(huge, DirectSyslogReceiver.MAX_FRAME_BYTES);
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, receiver.receive(unknownAddress, cut, 9000, null));

        DirectSyslogReceiver.TrafficTotals totals = receiver.trafficTotals();
        assertEquals(2, totals.unenrolledOtherIpv4());
        assertEquals(Map.of(ReceiveOutcome.UNKNOWN_SOURCE, 2L), receiver.unenrolledCounts());
        assertTrue(recorded.isEmpty());
    }

    @Test
    void oversizeTcpFrameFromAnUnenrolledSenderIsAnUnknownSourceLikeUdp() {
        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE,
                receiver.recordTransportRefusal(unknownAddress, ReceiveOutcome.OVERSIZE, "tcp:conn-1", 9000));

        assertEquals(1, receiver.trafficTotals().unenrolledOtherIpv4());
        assertEquals(Map.of(ReceiveOutcome.UNKNOWN_SOURCE, 1L), receiver.unenrolledCounts());
    }

    @Test
    void oversizeFrameFromAnEnrolledSenderStaysOversizeAndIsNotAnUnknownSource() {
        byte[] huge = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 1];
        assertEquals(ReceiveOutcome.OVERSIZE, receiver.receive(enrolledAddress, huge, huge.length, null));
        assertEquals(ReceiveOutcome.OVERSIZE,
                receiver.recordTransportRefusal(enrolledAddress, ReceiveOutcome.OVERSIZE, "tcp:conn-2", 9000));

        assertEquals(2, receiver.countersFor("cp-src-alpha").count(ReceiveOutcome.OVERSIZE));
        assertEquals(0, receiver.trafficTotals().unenrolledOtherIpv4());
        assertTrue(receiver.unenrolledCounts().isEmpty());
    }

    @Test
    void rateCapQueueAndFloodRefusalsOfEnrolledSourcesAreSummed() {
        WireSpeedShedder.Config tightRate = new WireSpeedShedder.Config(1.0, 1, 1.0, 1_000, 100,
                5_000L, 10L * 1024 * 1024, 10, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver capped = receiver(tightRate, intake -> IntakeSink.RecordResult.RECORDED);
        for (int i = 0; i < 3; i++) {
            byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-t" + i + "\";");
            capped.receive(enrolledAddress, frame, frame.length, null);
        }
        assertEquals(2, capped.trafficTotals().refusedRateLimited());

        WireSpeedShedder.Config globalCap = new WireSpeedShedder.Config(1_000.0, 1_000, 1.0, 1, 100,
                5_000L, 10L * 1024 * 1024, 10, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver globalCapped = receiver(globalCap, intake -> IntakeSink.RecordResult.RECORDED);
        for (int i = 0; i < 2; i++) {
            byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-g" + i + "\";");
            globalCapped.receive(enrolledAddress, frame, frame.length, null);
        }
        assertEquals(1, globalCapped.trafficTotals().refusedRateLimited());

        // One queue slot, held while the sink stores the first frame: the second frame finds the queue full.
        WireSpeedShedder.Config oneSlot = new WireSpeedShedder.Config(1_000.0, 1_000, 1_000.0, 1_000, 1,
                5_000L, 10L * 1024 * 1024, 10, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver[] holder = new DirectSyslogReceiver[1];
        holder[0] = receiver(oneSlot, intake -> {
            byte[] inner = cpFrame("7", "Install Security policy", "session_name:\"s-inner\";");
            holder[0].receive(enrolledAddress, inner, inner.length, null);
            return IntakeSink.RecordResult.RECORDED;
        });
        byte[] outer = cpFrame("7", "Install Security policy", "session_name:\"s-outer\";");
        holder[0].receive(enrolledAddress, outer, outer.length, null);
        assertEquals(1, holder[0].trafficTotals().refusedQueueFull());

        // A flood of more than one frame a second, sustained for one second, trips the fuse.
        WireSpeedShedder.Config flood = new WireSpeedShedder.Config(1_000.0, 1_000, 1_000.0, 1_000, 100,
                1L, 10L * 1024 * 1024, 1, Duration.ofSeconds(60), 64, 4);
        DirectSyslogReceiver flooded = receiver(flood, intake -> IntakeSink.RecordResult.RECORDED);
        for (int second = 0; second < 3; second++) {
            for (int i = 0; i < 3; i++) {
                byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-f" + second + "-" + i + "\";");
                flooded.receive(enrolledAddress, frame, frame.length, null);
            }
            clock.advance(Duration.ofSeconds(1));
        }
        DirectSyslogReceiver.TrafficTotals floodTotals = flooded.trafficTotals();
        assertTrue(floodTotals.refusedFloodFuse() > 0, "flood fuse refusals are counted");
        assertEquals(flooded.countersFor("cp-src-alpha").count(ReceiveOutcome.FLOOD_FUSE), floodTotals.refusedFloodFuse());
    }

    @Test
    void trafficTotalsCarryNoAddress() throws UnknownHostException {
        byte[] frame = cpFrame("7", "Install Security policy", "session_name:\"s-p1\";");
        send(ip(10, 9, 8, 7), frame);
        send(unknownAddress, frame);
        send(InetAddress.getByName("2001:db8::77"), frame);

        String text = receiver.trafficTotals().toString() + receiver.unenrolledCounts();
        for (String planted : List.of("10.9.8.7", "198.51.100", "2001:db8", "2001:0db8")) {
            assertFalse(text.contains(planted), "totals leak " + planted);
        }
    }

    @Test
    void aiviewRowMasksTheSourceAddressAndDomainLabel() {
        send(enrolledAddress, cpFrame("7", "Install Security policy", "session_name:\"s-3\";"));
        send(enrolledAddress, cpFrame("8", "Uninstall Security policy", "session_name:\"s-4\";"));
        clock.advance(Duration.ofMinutes(1));

        DirectSyslogSourceView masked = DirectSyslogSourceView.of(
                source, receiver.countersFor("cp-src-alpha"), clock.instant(), true, label -> "DOM-ROMEO-01");
        assertEquals(DirectSyslogSourceView.MASKED_ADDRESS, masked.sourceAddress());
        assertEquals("DOM-ROMEO-01", masked.domainLabel());
        assertFalse(masked.toString().contains("192.0.2"));
        assertFalse(masked.toString().contains("DOMAIN-TANGO-04"));
        assertEquals(T0, masked.lastAcceptedAt());
        assertEquals(1L, masked.countsByReason().get(ReceiveOutcome.ACCEPTED));
        assertEquals(1L, masked.countsByReason().get(ReceiveOutcome.NOT_ALLOWLISTED));
        assertEquals(EventPipelineLivenessState.PASSIVE_NO_HEARTBEAT, masked.liveness());

        DirectSyslogSourceView admin = DirectSyslogSourceView.of(
                source, receiver.countersFor("cp-src-alpha"), clock.instant(), false, label -> "unused");
        assertEquals("192.0.2.10", admin.sourceAddress());
        assertEquals("DOMAIN-TANGO-04", admin.domainLabel());
    }

    @Test
    void droppedFramesMakeTheSourceDegradedAndASilentSourceHasNoTimes() {
        byte[] big = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 1];
        send(enrolledAddress, big);

        DirectSyslogSourceView view = DirectSyslogSourceView.of(
                source, receiver.countersFor("cp-src-alpha"), clock.instant(), true, label -> "DOM-ROMEO-01");
        assertEquals(EventPipelineLivenessState.DEGRADED, view.liveness());

        EnrolledSyslogSource other = new EnrolledSyslogSource("cp-src-bravo", Vendor.CHECK_POINT, unknownAddress, null);
        DirectSyslogSourceView silent = DirectSyslogSourceView.of(
                other, receiver.countersFor("cp-src-bravo"), clock.instant(), true, label -> "x");
        assertNull(silent.lastAcceptedAt());
        assertNull(silent.lastFrameAt());
        assertNull(silent.domainLabel());
        assertTrue(silent.countsByReason().isEmpty());
    }

    @Test
    void enrollmentRefusesAddressShapedIdsAndOtherVendors() {
        assertThrows(IllegalArgumentException.class,
                () -> new EnrolledSyslogSource("192.0.2.10", Vendor.CHECK_POINT, enrolledAddress, null));
        assertThrows(IllegalArgumentException.class,
                () -> new EnrolledSyslogSource("pan-src", Vendor.PALO_ALTO, enrolledAddress, null));
        assertThrows(IllegalArgumentException.class,
                () -> new EnrolledSyslogSource("cp-src", Vendor.CHECK_POINT, enrolledAddress, "x".repeat(129)));
        assertNull(new EnrolledSyslogSource("cp-src", Vendor.CHECK_POINT, enrolledAddress, "  ").domainLabel());
    }

    @Test
    void recordRefusesAnUnkeyedDedupeValue() {
        assertThrows(IllegalArgumentException.class, () -> new DirectSyslogIntakeRecord(
                "cp-src-alpha", Vendor.CHECK_POINT, EventClass.POLICY_INSTALLED, EventOutcome.UNKNOWN, "s-1", T0));
    }

    /** A settable clock for the shedder's token buckets and the dedupe window. */
    private static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
