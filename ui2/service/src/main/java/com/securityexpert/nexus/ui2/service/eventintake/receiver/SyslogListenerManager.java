package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import com.securityexpert.nexus.ui2.service.eventintake.receiver.DirectSyslogReceiver.ReceiveOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.WireSpeedShedder;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Binds the direct syslog listener to the operator's {@link SyslogListenerSettings} and re-binds it
 * when the setting changes, without a process restart
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2.1).
 *
 * <p>Nothing listens until {@link #apply(SyslogListenerSettings)} is called with a transport and a
 * port. Every datagram or TCP frame goes to {@link DirectSyslogReceiver}. A TCP connection from an
 * address that is not enrolled is counted as {@code UNKNOWN_SOURCE} and closed before any byte is
 * read; enrolled connections are bounded by {@link WireSpeedShedder}'s connection limits. Logs carry
 * closed words only, never an address or frame text.</p>
 */
public final class SyslogListenerManager implements Closeable {

    private static final Logger LOG = Logger.getLogger(SyslogListenerManager.class.getName());

    /** A UDP buffer one byte larger than the cap, so an oversize datagram is seen as oversize. */
    static final int UDP_BUFFER_BYTES = DirectSyslogReceiver.MAX_FRAME_BYTES + 1;
    /** An idle TCP connection is closed after this many milliseconds. */
    static final int TCP_IDLE_TIMEOUT_MILLIS = 15 * 60 * 1000;

    /** Pause after a failed accept on an open listener. */
    static final long ACCEPT_ERROR_BACKOFF_MILLIS = 200L;

    /** Closed problem words of {@link Status}. */
    public enum Problem {
        NONE,
        NOT_CONFIGURED,
        BIND_FAILED
    }

    /** What the settings screen shows: the configured setting, the effective one and whether it listens. */
    public record Status(SyslogListenerSettings configured, SyslogListenerSettings effective, boolean listening, Problem problem) {
        public Status {
            Objects.requireNonNull(configured, "configured");
            Objects.requireNonNull(effective, "effective");
            Objects.requireNonNull(problem, "problem");
        }
    }

    private final DirectSyslogReceiver receiver;
    private final WireSpeedShedder shedder;
    private final InetAddress bindAddress;

    private SyslogListenerSettings configured = SyslogListenerSettings.notListening();
    private Listener active;
    private Problem problem = Problem.NOT_CONFIGURED;

    /**
     * @param bindAddress local address to bind; {@code null} binds every local address
     */
    public SyslogListenerManager(DirectSyslogReceiver receiver, WireSpeedShedder shedder, InetAddress bindAddress) {
        this.receiver = Objects.requireNonNull(receiver, "receiver");
        this.shedder = Objects.requireNonNull(shedder, "shedder");
        this.bindAddress = bindAddress;
    }

    /**
     * Makes the listener match {@code settings}. The same setting while listening is a no-op; a
     * different one closes the old socket and binds the new one; "not listening" closes it.
     */
    public synchronized Status apply(SyslogListenerSettings settings) {
        Objects.requireNonNull(settings, "settings");
        if (settings.equals(configured) && ((active != null && active.isOpen()) || !settings.listens())) {
            return status();
        }
        configured = settings;
        stopActive();
        if (!settings.listens()) {
            problem = Problem.NOT_CONFIGURED;
            return status();
        }
        try {
            active = settings.transport() == SyslogListenerSettings.Transport.UDP
                    ? startUdp(settings.port())
                    : startTcp(settings.port());
            problem = Problem.NONE;
        } catch (IOException | RuntimeException e) {
            LOG.log(Level.WARNING, "direct syslog listener bind failed: {0}", e.getClass().getSimpleName());
            active = null;
            problem = Problem.BIND_FAILED;
        }
        return status();
    }

    public synchronized Status status() {
        boolean listening = active != null && active.isOpen();
        SyslogListenerSettings effective = listening ? active.settings : SyslogListenerSettings.notListening();
        return new Status(configured, effective, listening, listening ? Problem.NONE : problem);
    }

    @Override
    public synchronized void close() {
        stopActive();
        configured = SyslogListenerSettings.notListening();
        problem = Problem.NOT_CONFIGURED;
    }

    private void stopActive() {
        if (active != null) {
            active.close();
            active = null;
        }
    }

    private Listener startUdp(int port) throws IOException {
        DatagramSocket socket = new DatagramSocket(null);
        try {
            socket.setReuseAddress(false);
            socket.bind(new InetSocketAddress(bindAddress, port));
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
        Listener listener = new Listener(SyslogListenerSettings.of(SyslogListenerSettings.Transport.UDP, port), socket);
        startDaemon("direct-syslog-udp", () -> udpLoop(socket));
        return listener;
    }

    private void udpLoop(DatagramSocket socket) {
        byte[] buffer = new byte[UDP_BUFFER_BYTES];
        DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        while (!socket.isClosed()) {
            try {
                packet.setLength(buffer.length);
                socket.receive(packet);
                byte[] frame = Arrays.copyOf(buffer, Math.min(packet.getLength(), DirectSyslogReceiver.MAX_FRAME_BYTES));
                try {
                    receiver.receive(packet.getAddress(), frame, packet.getLength(), null);
                } finally {
                    Arrays.fill(frame, (byte) 0);
                    Arrays.fill(buffer, (byte) 0);
                }
            } catch (SocketException failed) {
                if (socket.isClosed()) {
                    return;
                }
                // A SocketException on an open socket ends the reader: close the socket so status() stops
                // reporting "listening" for a listener that no longer reads.
                LOG.log(Level.WARNING, "direct syslog udp reader stopped: {0}", failed.getClass().getSimpleName());
                socket.close();
                return;
            } catch (IOException | RuntimeException e) {
                LOG.log(Level.WARNING, "direct syslog datagram failed: {0}", e.getClass().getSimpleName());
            }
        }
    }

    private Listener startTcp(int port) throws IOException {
        ServerSocket server = new ServerSocket();
        try {
            // Closing a listener leaves its connections in TIME_WAIT; a re-bind on the same port must still work.
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(bindAddress, port));
        } catch (IOException | RuntimeException e) {
            server.close();
            throw e;
        }
        Listener listener = new Listener(SyslogListenerSettings.of(SyslogListenerSettings.Transport.TCP, port), server);
        startDaemon("direct-syslog-tcp-accept", () -> acceptLoop(listener));
        return listener;
    }

    private void acceptLoop(Listener listener) {
        ServerSocket server = listener.serverSocket;
        while (!server.isClosed()) {
            Socket socket;
            try {
                socket = server.accept();
            } catch (IOException closed) {
                if (server.isClosed()) {
                    return;
                }
                // A persistent accept error (for example no free descriptors) must not spin.
                try {
                    Thread.sleep(ACCEPT_ERROR_BACKOFF_MILLIS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return;
                }
                continue;
            }
            InetAddress peer = socket.getInetAddress();
            Optional<EnrolledSyslogSource> source = receiver.enrolledSource(peer);
            if (source.isEmpty()) {
                receiver.recordTransportRefusal(peer, ReceiveOutcome.UNKNOWN_SOURCE);
                closeQuietly(socket);
                continue;
            }
            String sourceId = source.get().sourceId();
            String connectionKey = "tcp:" + UUID.randomUUID();
            WireSpeedShedder.ConnectionDecision decision = shedder.tryAcquireConnection(connectionKey, sourceId, sourceId);
            if (decision != WireSpeedShedder.ConnectionDecision.ACCEPTED) {
                receiver.recordTransportRefusal(peer, ReceiveOutcome.CONNECTION_LIMIT);
                closeQuietly(socket);
                continue;
            }
            if (!listener.track(socket)) {
                shedder.releaseConnection(connectionKey);
                return;
            }
            startDaemon("direct-syslog-tcp-conn", () -> connectionLoop(listener, socket, peer, connectionKey));
        }
    }

    private void connectionLoop(Listener listener, Socket socket, InetAddress peer, String connectionKey) {
        ServerSocket server = listener.serverSocket;
        try (socket) {
            socket.setSoTimeout(TCP_IDLE_TIMEOUT_MILLIS);
            InputStream in = new BufferedInputStream(socket.getInputStream());
            TcpSyslogFrameReader reader = new TcpSyslogFrameReader(in);
            while (!server.isClosed()) {
                Optional<TcpSyslogFrameReader.Frame> next = reader.next();
                if (next.isEmpty()) {
                    return;
                }
                TcpSyslogFrameReader.Frame frame = next.get();
                switch (frame.kind()) {
                    case FRAME -> {
                        try {
                            ReceiveOutcome outcome = receiver.receive(peer, frame.bytes(), frame.bytes().length, connectionKey);
                            if (outcome == ReceiveOutcome.FLOOD_FUSE) {
                                return;
                            }
                        } finally {
                            Arrays.fill(frame.bytes(), (byte) 0);
                        }
                    }
                    case OVERSIZE, FRAMING_ERROR -> {
                        ReceiveOutcome refusal = frame.kind() == TcpSyslogFrameReader.Kind.OVERSIZE
                                ? ReceiveOutcome.OVERSIZE : ReceiveOutcome.FRAMING_ERROR;
                        if (receiver.recordTransportRefusal(peer, refusal, connectionKey, frame.wireBytes())
                                == ReceiveOutcome.FLOOD_FUSE) {
                            return;
                        }
                    }
                }
                if (frame.closeConnection()) {
                    return;
                }
            }
        } catch (IOException | RuntimeException e) {
            // Peer closed, idle timeout or listener re-bind: closed word only.
            LOG.log(Level.FINE, "direct syslog connection ended: {0}", e.getClass().getSimpleName());
        } finally {
            listener.untrack(socket);
            shedder.releaseConnection(connectionKey);
        }
    }

    private static void startDaemon(String name, Runnable body) {
        Thread thread = new Thread(body, name);
        thread.setDaemon(true);
        thread.start();
    }

    private static void closeQuietly(Closeable closeable) {
        try {
            closeable.close();
        } catch (IOException ignored) {
            // nothing to report
        }
    }

    /** One bound socket and its setting. */
    private static final class Listener {
        private final SyslogListenerSettings settings;
        private final DatagramSocket datagramSocket;
        private final ServerSocket serverSocket;
        private final Set<Socket> connections = ConcurrentHashMap.newKeySet();
        private volatile boolean closed;

        Listener(SyslogListenerSettings settings, DatagramSocket datagramSocket) {
            this.settings = settings;
            this.datagramSocket = datagramSocket;
            this.serverSocket = null;
        }

        Listener(SyslogListenerSettings settings, ServerSocket serverSocket) {
            this.settings = settings;
            this.datagramSocket = null;
            this.serverSocket = serverSocket;
        }

        boolean isOpen() {
            return datagramSocket != null ? !datagramSocket.isClosed() : !serverSocket.isClosed();
        }

        /** Registers an open connection; refuses (and closes it) when the listener is already closed. */
        boolean track(Socket socket) {
            connections.add(socket);
            if (closed) {
                connections.remove(socket);
                closeQuietly(socket);
                return false;
            }
            return true;
        }

        void untrack(Socket socket) {
            connections.remove(socket);
        }

        void close() {
            closed = true;
            if (datagramSocket != null) {
                datagramSocket.close();
            } else {
                closeQuietly(serverSocket);
                for (Socket socket : connections) {
                    closeQuietly(socket);
                }
                connections.clear();
            }
        }
    }
}
