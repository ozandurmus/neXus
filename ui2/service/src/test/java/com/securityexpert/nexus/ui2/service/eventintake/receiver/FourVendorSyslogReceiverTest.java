package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventClass;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The direct syslog pipeline for the enrolled vendors ({@code PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md}):
 * per vendor an accepted id, a refused id, a vendor mismatch, an unknown sender, an oversize frame and a duplicate. Every
 * frame is synthetic (TEST-NET addresses, FW-TANGO-04 style names, invented identifiers).
 */
class FourVendorSyslogReceiverTest {

    private static final Instant T0 = Instant.parse("2026-12-23T08:00:00Z");

    private final List<DirectSyslogIntakeRecord> recorded = new ArrayList<>();

    private static InetAddress address(int last) {
        try {
            return InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, (byte) last});
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private DirectSyslogReceiver receiver(SourceVendor vendor) {
        var source = new EnrolledSyslogSource("src-test", vendor, address(10), null);
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        return new DirectSyslogReceiver(clock,
                sender -> sender.equals(source.sourceAddress()) ? Optional.of(source) : Optional.empty(),
                new SyslogEventAllowlistParser(), new EventDedupeKeyHasher(key),
                new WireSpeedShedder(clock, WireSpeedShedder.Config.defaults()),
                intake -> {
                    recorded.add(intake);
                    return IntakeSink.RecordResult.RECORDED;
                });
    }

    private static ReceiveOutcome send(DirectSyslogReceiver receiver, int fromLast, String frame) {
        byte[] bytes = frame.getBytes(StandardCharsets.UTF_8);
        return receiver.receive(address(fromLast), bytes, bytes.length, null);
    }

    /** A frame of the vendor that must be accepted. */
    private static String accepted(SourceVendor vendor) {
        return switch (vendor) {
            case CHECK_POINT -> "<134>1 2026-12-23T08:00:00Z FW-TANGO-04 CheckPoint 1 - [operation:\"Install Security policy\"; "
                    + "operation number:\"7\"; loguid:\"{0x1,0x2}\";]";
            case PALO_ALTO -> panCsv("commit", "700001", true);
            case PANORAMA -> "<14>1 2026-12-23T08:00:00Z FW-TANGO-04 panorama - - - "
                    + "type=CONFIG serial=000000000111 dg_id=12 cmd=commit-all result=Succeeded seqno=700002";
            case FORTIGATE -> "<189>date=2026-12-23 time=08:00:00 devname=\"FW-TANGO-04\" devid=\"FGT-TEST-0001\" "
                    + "logid=\"0100044546\" type=\"event\" subtype=\"system\" level=\"information\" cfgtid=700003 "
                    + "cfgpath=\"firewall.policy\"";
            case FORTIMANAGER -> "<189>date=2026-12-23 time=08:00:00 devname=\"FMG-TANGO-04\" logid=\"0004021023\" "
                    + "type=\"event\" subtype=\"dvm\" session_id=700004 dev_oid=42";
            case CISCO_ASA -> "<165>Dec 23 2026 08:00:00: %ASA-5-111005: 192.0.2.50 end configuration: OK";
        };
    }

    /** A message of the same vendor outside its allowlist: a traffic log, and for Check Point an uninstall. */
    private static String refused(SourceVendor vendor) {
        return switch (vendor) {
            case CHECK_POINT -> "<134>1 2026-12-23T08:00:00Z FW-TANGO-04 CheckPoint 1 - "
                    + "[operation:\"Uninstall Security policy\"; operation number:\"8\";]";
            case PALO_ALTO, PANORAMA -> "<14>Dec 23 08:00:00 FW-TANGO-04 1,2026/12/23 08:00:00,000000000111,TRAFFIC,end,"
                    + "2561,2026/12/23 08:00:00,192.0.2.1,198.51.100.1,0.0.0.0,0.0.0.0,rule-test,,,web-browsing,vsys1";
            case FORTIGATE, FORTIMANAGER -> "<189>date=2026-12-23 time=08:00:00 devid=\"FGT-TEST-0001\" "
                    + "logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" action=\"accept\"";
            case CISCO_ASA -> "<166>Dec 23 2026 08:00:00: %ASA-6-302013: Built outbound TCP connection 1 for outside";
        };
    }

    /** An accepted frame of another vendor or role. */
    private static String otherVendor(SourceVendor vendor) {
        return switch (vendor) {
            case CHECK_POINT -> accepted(SourceVendor.FORTIGATE);
            case PALO_ALTO -> accepted(SourceVendor.PANORAMA);
            case PANORAMA, FORTIGATE -> accepted(SourceVendor.FORTIMANAGER);
            case FORTIMANAGER -> accepted(SourceVendor.FORTIGATE);
            case CISCO_ASA -> accepted(SourceVendor.CHECK_POINT);
        };
    }

    /** A PAN-OS BSD CSV Config log; {@code detailColumns} = the custom layout with the two change-detail columns. */
    private static String panCsv(String command, String sequence, boolean detailColumns) {
        return "<14>Dec 23 08:00:00 FW-TANGO-04 1,2026/12/23 08:00:00,000000000111,CONFIG,0,2561,2026/12/23 08:00:00,"
                + "192.0.2.44,vsys1," + command + ",operator-test,Web,Succeeded,/config,"
                + (detailColumns ? "before,after," : "") + sequence + ",0x0,11,0,0,0,vsys1,FW-TANGO-04";
    }

    @ParameterizedTest
    @EnumSource(SourceVendor.class)
    void anAllowlistedChangeFromItsOwnSourceIsRecordedWithTheSourceVendor(SourceVendor vendor) {
        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver(vendor), 10, accepted(vendor)));

        assertEquals(1, recorded.size());
        assertEquals(vendor, recorded.get(0).vendor());
        assertTrue(recorded.get(0).dedupeKey().startsWith("hmac-sha256:"));
    }

    @ParameterizedTest
    @EnumSource(SourceVendor.class)
    void aMessageOutsideTheAllowlistIsDroppedAndCounted(SourceVendor vendor) {
        DirectSyslogReceiver receiver = receiver(vendor);

        assertEquals(ReceiveOutcome.NOT_ALLOWLISTED, send(receiver, 10, refused(vendor)));

        assertEquals(1, receiver.countersFor("src-test").count(ReceiveOutcome.NOT_ALLOWLISTED));
        assertTrue(recorded.isEmpty());
    }

    @ParameterizedTest
    @EnumSource(SourceVendor.class)
    void aFrameOfAnotherVendorOrRoleIsDroppedAndCounted(SourceVendor vendor) {
        DirectSyslogReceiver receiver = receiver(vendor);

        assertEquals(ReceiveOutcome.VENDOR_MISMATCH, send(receiver, 10, otherVendor(vendor)));

        assertEquals(1, receiver.countersFor("src-test").count(ReceiveOutcome.VENDOR_MISMATCH));
        assertTrue(recorded.isEmpty());
    }

    @ParameterizedTest
    @EnumSource(SourceVendor.class)
    void anUnenrolledSenderAndAnOversizeFrameAreDropped(SourceVendor vendor) {
        DirectSyslogReceiver receiver = receiver(vendor);

        assertEquals(ReceiveOutcome.UNKNOWN_SOURCE, send(receiver, 99, accepted(vendor)));
        String oversize = accepted(vendor) + " pad=" + "x".repeat(DirectSyslogReceiver.MAX_FRAME_BYTES);
        assertEquals(ReceiveOutcome.OVERSIZE, send(receiver, 10, oversize));
        assertTrue(recorded.isEmpty());
    }

    @ParameterizedTest
    @EnumSource(SourceVendor.class)
    void theSameFrameTwiceIsRecordedOnce(SourceVendor vendor) {
        DirectSyslogReceiver receiver = receiver(vendor);

        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver, 10, accepted(vendor)));
        assertEquals(ReceiveOutcome.DUPLICATE, send(receiver, 10, accepted(vendor)));
        assertEquals(1, recorded.size());
    }

    @Test
    void aPanoramaSourceAlsoRecordsItsOwnCommit() {
        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver(SourceVendor.PANORAMA), 10, panCsv("commit", "700001", true)));
        assertEquals(EventClass.CONFIG_COMMITTED, recorded.get(0).eventClass());
    }

    /** Without the two change-detail columns column 16 is a device-group level: two commits must still differ. */
    @Test
    void twoCommitsOfADefaultLayoutCsvAreNotMergedAsDuplicates() {
        DirectSyslogReceiver receiver = receiver(SourceVendor.PALO_ALTO);

        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver, 10, panCsv("commit", "700001", false)));
        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver, 10, panCsv("commit", "700009", false)));
        assertEquals(ReceiveOutcome.DUPLICATE, send(receiver, 10, panCsv("commit", "700009", false)));
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {
            "<165>%ASA-5-111010: User 'operator-test', running 'CLI' from IP 192.0.2.50, executed 'write memory'",
            "<165>:Dec 23 08:00:00 UTC: %ASA-5-111005: 192.0.2.50 end configuration: OK",
            "<165>Dec 23 2026 08:00:00 : %ASA-5-111004: 192.0.2.50 end configuration: OK",
            "<165>Dec 23 2026 08:00:00 FW-TANGO-04 : %ASA-5-111004: 192.0.2.50 end configuration: OK"})
    void anAsaLineWithOrWithoutItsOwnTimestampIsRead(String frame) {
        assertEquals(ReceiveOutcome.ACCEPTED, send(receiver(SourceVendor.CISCO_ASA), 10, frame));
    }

    @Test
    void theAsaCommandTextAloneProvesNoOutcome() {
        send(receiver(SourceVendor.CISCO_ASA), 10,
                "<165>%ASA-5-111010: User 'operator-test', running 'CLI' from IP 192.0.2.50, executed 'write memory'");
        assertEquals(EventOutcome.UNKNOWN, recorded.get(0).eventOutcome());
    }

    @Test
    void aLineWithoutAHeaderThatIsNeitherVendorFormIsUnparsable() {
        DirectSyslogReceiver receiver = receiver(SourceVendor.FORTIGATE);
        assertEquals(ReceiveOutcome.UNPARSABLE, send(receiver, 10, "<189>logid=\"0100044546\" devid=\"FGT-TEST-0001\""));
    }
}
