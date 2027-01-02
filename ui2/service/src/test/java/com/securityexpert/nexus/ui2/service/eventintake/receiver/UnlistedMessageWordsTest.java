package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.logging.Handler;
import java.util.logging.LogRecord;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

/** The hourly log line of words that are on no list: its counts, its bounds and that nothing else of a frame reaches it. */
class UnlistedMessageWordsTest {

    private static final Instant T0 = Instant.parse("2027-01-01T10:10:00Z");

    private final List<String> lines = new ArrayList<>();
    private final Handler handler = new Handler() {
        @Override public void publish(LogRecord entry) { lines.add(entry.getMessage()); }
        @Override public void flush() { }
        @Override public void close() { }
    };
    private final class TestClock extends Clock {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private Instant now = T0;
    private SourceVendor vendor = SourceVendor.CHECK_POINT;
    private InetAddress sender;
    private DirectSyslogReceiver receiver;

    @BeforeEach
    void aReceiver() throws Exception {
        UnlistedMessageWords.LOG.addHandler(handler);
        sender = InetAddress.getByAddress(new byte[] {(byte) 192, 0, 2, 10});
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        Clock clock = new TestClock();
        receiver = new DirectSyslogReceiver(clock,
                address -> Optional.of(new EnrolledSyslogSource("src-synthetic", vendor, sender, null)),
                new SyslogEventAllowlistParser(), new EventDedupeKeyHasher(key), new WireSpeedShedder(clock),
                intake -> IntakeSink.RecordResult.RECORDED);
    }

    @AfterEach
    void removeTheHandler() {
        UnlistedMessageWords.LOG.removeHandler(handler);
    }

    private void send(String body) {
        byte[] frame = ("<134>1 2027-01-01T10:10:00Z cp-mgmt.example.test CheckPoint 1 - " + body).getBytes(StandardCharsets.UTF_8);
        receiver.receive(sender, frame, frame.length, "c");
    }

    private String hourLine() {
        now = now.plusSeconds(3600);
        receiver.writeUnlistedWords(false);
        assertThat(lines).hasSize(1);
        return lines.remove(0);
    }

    @Test
    void oneLinePerHourCountsThePairsAndTheUnlistedObjectTypes() {
        receiver.writeUnlistedWords(false);
        send("[operation:\"Synthetic Install\"; subject:\"Synthetic Policy\"]");
        send("[operation:\"Synthetic Install\"; subject:\"Synthetic Policy\"]");
        send("[operation:\"Synthetic Log-In 2\"]");
        String change = "[operation:\"Modify Rule\"; subject:\"Object Manipulation\"; session_uid:\"s-1\"; uid:\"o-1\"; objecttype:";
        send(change + "\"Synthetic Host\"]");
        send(change + "\"Access Control Rule\"]");
        send("[operation:\"Publish\"; subject:\"Revision Control\"; session_uid:\"s-1\"]");
        receiver.writeUnlistedWords(false);
        assertThat(lines).as("not before the hour is over").isEmpty();

        // The next message of a later hour writes the finished one; the periodic pass then has nothing left.
        now = T0.plusSeconds(3600);
        send("[operation:\"Synthetic Later\"]");
        receiver.writeUnlistedWords(false);
        assertThat(lines).containsExactly("[EVENT_INTAKE_UNLISTED] hour 2027-01-01T10:00:00Z; messages not allow-listed: "
                + "CHECK_POINT operation=\"Synthetic Install\" subject=\"Synthetic Policy\" 2, "
                + "CHECK_POINT operation=\"Synthetic Log-In 2\" subject=\"NOT_PRESENT\" 1, other pairs 0; "
                + "object types of changes: CHECK_POINT objecttype=\"Synthetic Host\" 1, other types 0");
        lines.clear();
        assertThat(hourLine()).contains("hour 2027-01-01T11:00:00Z", "Synthetic Later", "object types of changes: none");
        now = now.plusSeconds(7200);
        receiver.writeUnlistedWords(false);
        assertThat(lines).as("an hour without such a message writes nothing").isEmpty();

        send("[operation:\"Synthetic Last\"]");
        receiver.writeUnlistedWords(true);
        assertThat(lines).as("shutdown writes the unfinished hour").hasSize(1);
    }

    @Test
    void nothingElseOfAFrameReachesTheLine() {
        send("[administrator:\"planted-admin\"; client_ip:\"192.0.2.55\"; origin:\"198.51.100.7\"; session_name:\"planted-session\"; "
                + "comment:\"planted-comment; operation:\\\"planted-quoted\\\"; subject:\\\"planted-quoted\\\"\"; "
                + "operation:\"Synthetic Install\"; subject:\"Synthetic Policy\"; objecttype:\"planted-type\"]");
        send("[operation:\"Modify Rule\"; subject:\"Object Manipulation\"; session_uid:\"planted-uid-1\"; uid:\"planted-uid-2\"; "
                + "objectname:\"planted-name\"; fieldschanges:\"planted-change\"; objecttype:\"Synthetic Host\"]");
        assertThat(hourLine()).contains("Synthetic Install", "Synthetic Policy", "Synthetic Host")
                .doesNotContain("planted", "192.0.2", "198.51.100", "cp-mgmt", "src-synthetic");
    }

    @Test
    void aValueOfAnotherShapeIsOneClosedWord() {
        for (String value : List.of("planted@example.test", "192.0.2.55", "planted_name", "planted, planted", "p".repeat(41),
                "planted\u00fc", "planted/planted")) {
            send("[operation:\"" + value + "\"; subject:\"Synthetic Policy\"]");
        }
        // Two different values; without the operation number the frame would be NOT_EVALUABLE and not counted here.
        send("[operation_number:\"99\"; operation:\"planted one\"; subject:\"planted two\"; subject:\"planted three\"]");
        assertThat(hourLine()).contains("operation=\"OTHER_SHAPE\" subject=\"Synthetic Policy\" 7",
                "operation=\"OTHER_SHAPE\" subject=\"OTHER_SHAPE\" 1").doesNotContain("planted", "ppp");
    }

    @Test
    void atMostFiftyDifferentPairsAreKeptPerHour() {
        for (int i = 0; i < 60; i++) send("[operation:\"Synthetic " + i + "\"]");
        send("[operation:\"Synthetic 0\"]");
        String line = hourLine();
        assertThat(line.split("operation=", -1)).hasSize(51);
        assertThat(line).contains("\"Synthetic 0\" subject=\"NOT_PRESENT\" 2", "other pairs 10");
    }

    /** The same key names hold free text in other vendors' logs, so their values are never read. */
    @Test
    void otherVendorsAreCountedWithoutTheirValues() {
        vendor = SourceVendor.FORTIGATE;
        send("- logid=\"0508020480\" subject=\"planted mail subject\" operation=\"planted\"");
        assertThat(hourLine()).contains("FORTIGATE NOT_READ 1").doesNotContain("planted");
    }
}
