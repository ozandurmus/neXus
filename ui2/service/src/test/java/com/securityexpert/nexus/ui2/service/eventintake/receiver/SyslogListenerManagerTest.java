package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.IntakeSink;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerManager.Problem;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerManager.Status;
import com.securityexpert.nexus.ui2.service.eventintake.receiver.SyslogListenerSettings.Transport;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.EventDedupeKeyHasher;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventAllowlistParser;
import com.securityexpert.nexus.ui2.service.eventintake.syslog.SyslogEventParseResult.Vendor;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The listener binds only what the operator set, re-binds on a change without a restart, and says
 * whether it listens. Loopback only; the enrolled source in these tests is the loopback sender.
 */
class SyslogListenerManagerTest {

    private final List<DirectSyslogIntakeRecord> recorded = new CopyOnWriteArrayList<>();
    private InetAddress loopback;
    private boolean loopbackEnrolled = true;
    private DirectSyslogReceiver receiver;
    private SyslogListenerManager manager;

    @BeforeEach
    void setUp() {
        loopback = InetAddress.getLoopbackAddress();
        EnrolledSyslogSource source = new EnrolledSyslogSource("cp-src-loop", Vendor.CHECK_POINT, loopback, null);
        byte[] key = new byte[EventDedupeKeyHasher.REQUIRED_KEY_LENGTH_BYTES];
        new SecureRandom().nextBytes(key);
        WireSpeedShedder shedder = new WireSpeedShedder(Clock.systemUTC(), WireSpeedShedder.Config.defaults());
        receiver = new DirectSyslogReceiver(
                Clock.systemUTC(),
                address -> loopbackEnrolled && address.equals(loopback) ? Optional.of(source) : Optional.empty(),
                new SyslogEventAllowlistParser(),
                new EventDedupeKeyHasher(key),
                shedder,
                intake -> {
                    recorded.add(intake);
                    return IntakeSink.RecordResult.RECORDED;
                });
        manager = new SyslogListenerManager(receiver, shedder, loopback);
    }

    @AfterEach
    void tearDown() {
        manager.close();
    }

    /** A port that is free for both UDP and TCP on loopback (a TCP-only probe can collide with a UDP user). */
    private static int freePort() throws IOException {
        for (int attempt = 0; attempt < 50; attempt++) {
            try (ServerSocket tcp = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
                int port = tcp.getLocalPort();
                try (DatagramSocket udp = new DatagramSocket(port, InetAddress.getLoopbackAddress())) {
                    if (udp.isBound() && port != lastPort) {
                        lastPort = port;
                        return port;
                    }
                } catch (java.net.BindException busy) {
                    // try another port
                }
            }
        }
        throw new IOException("no free port");
    }

    private static int lastPort = -1;

    private static DatagramSocket bindUdpEventually(int port, InetAddress addr) throws Exception {
        java.net.BindException last = null;
        for (int i = 0; i < 50; i++) {
            try {
                return new DatagramSocket(port, addr);
            } catch (java.net.BindException e) {
                last = e;
                Thread.sleep(100);
            }
        }
        throw last;
    }

    private static ServerSocket bindTcpEventually(int port, InetAddress addr) throws Exception {
        java.net.BindException last = null;
        for (int i = 0; i < 50; i++) {
            try {
                ServerSocket s = new ServerSocket();
                s.setReuseAddress(true);
                try {
                    s.bind(new java.net.InetSocketAddress(addr, port), 1);
                    return s;
                } catch (java.net.BindException e) {
                    s.close();
                    throw e;
                }
            } catch (java.net.BindException e) {
                last = e;
                Thread.sleep(100);
            }
        }
        throw last;
    }

    private static byte[] cpFrame(String session) {
        return ("<134>1 2026-12-02T08:00:00Z FW-TANGO-04 CheckPoint 4201 - "
                + "[operation:\"Install Security policy\"; operation number:\"7\"; session_name:\"" + session + "\";]")
                .getBytes(StandardCharsets.UTF_8);
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("condition not met within 5 s");
            }
            Thread.sleep(20);
        }
    }

    @Test
    void nothingListensUntilTheOperatorSetsTransportAndPort() {
        Status status = manager.status();
        assertFalse(status.listening());
        assertEquals(Problem.NOT_CONFIGURED, status.problem());
        assertFalse(status.effective().listens());

        assertFalse(manager.apply(SyslogListenerSettings.notListening()).listening());
    }

    @Test
    void udpDatagramIsReceivedThenRebindToTcpClosesTheUdpPort() throws Exception {
        int udpPort = freePort();
        Status udp = manager.apply(SyslogListenerSettings.of(Transport.UDP, udpPort));
        assertTrue(udp.listening());
        assertEquals(SyslogListenerSettings.of(Transport.UDP, udpPort), udp.effective());

        try (DatagramSocket client = new DatagramSocket(0, loopback)) {
            byte[] frame = cpFrame("s-udp-1");
            client.send(new DatagramPacket(frame, frame.length, loopback, udpPort));
            byte[] big = new byte[DirectSyslogReceiver.MAX_FRAME_BYTES + 100];
            client.send(new DatagramPacket(big, big.length, loopback, udpPort));
        }
        await(() -> recorded.size() == 1
                && receiver.countersFor("cp-src-loop").count(ReceiveOutcome.OVERSIZE) == 1);

        int tcpPort = freePort();
        Status tcp = manager.apply(SyslogListenerSettings.of(Transport.TCP, tcpPort));
        assertTrue(tcp.listening());
        assertEquals(SyslogListenerSettings.of(Transport.TCP, tcpPort), tcp.effective());
        // The old UDP port is free again: the re-bind closed it.
        try (DatagramSocket rebound = bindUdpEventually(udpPort, loopback)) {
            assertTrue(rebound.isBound());
        }

        try (Socket client = new Socket(loopback, tcpPort); OutputStream out = client.getOutputStream()) {
            byte[] octet = cpFrame("s-tcp-octet");
            out.write((octet.length + " ").getBytes(StandardCharsets.US_ASCII));
            out.write(octet);
            out.write(cpFrame("s-tcp-line"));
            out.write('\n');
            out.flush();
            await(() -> recorded.size() == 3);
        }
        assertEquals(3, receiver.countersFor("cp-src-loop").count(ReceiveOutcome.ACCEPTED));

        assertFalse(manager.apply(SyslogListenerSettings.notListening()).listening());
        try (ServerSocket rebound = bindTcpEventually(tcpPort, loopback)) {
            assertTrue(rebound.isBound());
        }
    }

    @Test
    void tcpConnectionFromAnUnenrolledAddressIsClosedAndCounted() throws Exception {
        loopbackEnrolled = false;
        int tcpPort = freePort();
        assertTrue(manager.apply(SyslogListenerSettings.of(Transport.TCP, tcpPort)).listening());

        try (Socket client = new Socket(loopback, tcpPort)) {
            await(() -> receiver.unenrolledCounts().getOrDefault(ReceiveOutcome.UNKNOWN_SOURCE, 0L) == 1L);
            assertEquals(-1, client.getInputStream().read());
        }
        assertTrue(recorded.isEmpty());
    }

    @Test
    void portInUseIsReportedAsBindFailedNotListening() throws Exception {
        try (DatagramSocket occupier = new DatagramSocket(0, loopback)) {
            Status status = manager.apply(SyslogListenerSettings.of(Transport.UDP, occupier.getLocalPort()));
            assertFalse(status.listening());
            assertEquals(Problem.BIND_FAILED, status.problem());
            assertEquals(SyslogListenerSettings.of(Transport.UDP, occupier.getLocalPort()), status.configured());
            assertFalse(status.effective().listens());
        }
    }

    @Test
    void sameSettingTwiceKeepsTheBoundSocket() throws Exception {
        int port = freePort();
        SyslogListenerSettings settings = SyslogListenerSettings.of(Transport.UDP, port);
        assertTrue(manager.apply(settings).listening());
        assertTrue(manager.apply(settings).listening());
        assertEquals(settings, manager.status().effective());
    }
}
