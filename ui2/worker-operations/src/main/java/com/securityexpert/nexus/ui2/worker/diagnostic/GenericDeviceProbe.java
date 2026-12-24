package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository.Result;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Certificate;
import com.securityexpert.nexus.ui2.worker.transport.https.PinnedTlsHandshake;

/**
 * One connection check of a Generic Device: TCP connect, then either the TLS handshake against the pinned certificate or
 * the SSH identification line, then close. No login, no request, no command and no credential: the channel has nothing to
 * write with. One deadline bounds the whole check.
 */
public final class GenericDeviceProbe {

    public static final Duration TIMEOUT = Duration.ofSeconds(10);
    /** RFC 4253 section 4.2 lets a server send other lines before its identification; this bounds them. */
    private static final int MAX_BANNER_BYTES = 8192;

    /** Opens a connected socket; the seam a test replaces. */
    @FunctionalInterface
    public interface Dialer {
        Socket connect(String host, int port, int timeoutMillis) throws IOException;

        Dialer TCP = (host, port, timeoutMillis) -> {
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(host, port), timeoutMillis);
                return socket;
            } catch (IOException e) {
                socket.close();
                throw e;
            }
        };
    }

    /** The check's closed result; {@code changed} is the certificate shown when it is not the pinned one. */
    public record Answer(Result result, Optional<Certificate> changed) {
        static Answer of(Result result) {
            return new Answer(result, Optional.empty());
        }
    }

    private final Dialer dialer;
    private final Duration timeout;

    public GenericDeviceProbe() {
        this(Dialer.TCP, TIMEOUT);
    }

    GenericDeviceProbe(Dialer dialer, Duration timeout) {
        this.dialer = Objects.requireNonNull(dialer, "dialer");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
    }

    /** The HTTPS vendors: {@code pinned} is the accepted leaf fingerprint of the endpoint, empty before any is pinned. */
    public Answer tls(String host, int port, Optional<String> pinned) {
        long deadline = System.nanoTime() + timeout.toNanos();
        try (Socket socket = dialer.connect(host, port, (int) timeout.toMillis())) {
            socket.setSoTimeout(remaining(deadline));
            var handshake = PinnedTlsHandshake.run(socket, host, port, pinned);
            return switch (handshake.outcome()) {
                case COMPLETED -> Answer.of(Result.REACHABLE);
                case CERTIFICATE_CHANGED -> new Answer(Result.CERTIFICATE_CHANGED, handshake.changed());
                case NO_TLS_ANSWER -> Answer.of(Result.NO_TLS_ANSWER);
            };
        } catch (SocketTimeoutException e) {
            return Answer.of(Result.TIMEOUT);
        } catch (IOException e) {
            return Answer.of(Result.NO_ROUTE_OR_REFUSED);
        }
    }

    /** The switch: the server's identification line is read; nothing is sent. */
    public Answer ssh(String host, int port) {
        long deadline = System.nanoTime() + timeout.toNanos();
        try (Socket socket = dialer.connect(host, port, (int) timeout.toMillis())) {
            return Answer.of(identifies(socket, deadline) ? Result.REACHABLE : Result.NO_SSH_BANNER);
        } catch (SocketTimeoutException e) {
            return Answer.of(Result.TIMEOUT);
        } catch (IOException e) {
            return Answer.of(Result.NO_ROUTE_OR_REFUSED);
        }
    }

    /** True when a line starting {@code SSH-} arrives in time. The line itself is not kept. */
    private static boolean identifies(Socket socket, long deadline) {
        try {
            InputStream in = socket.getInputStream();
            StringBuilder line = new StringBuilder(8);
            byte[] one = new byte[1];
            for (int read = 0; read < MAX_BANNER_BYTES; read++) {
                socket.setSoTimeout(remaining(deadline));
                if (in.read(one) < 0) return false;
                char c = new String(one, StandardCharsets.ISO_8859_1).charAt(0);
                if (c == '\n') {
                    line.setLength(0);
                } else if (line.length() < 4) {
                    line.append(c);
                    if ("SSH-".contentEquals(line)) return true;
                }
            }
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    private static int remaining(long deadline) throws SocketTimeoutException {
        long millis = (deadline - System.nanoTime()) / 1_000_000;
        if (millis <= 0) throw new SocketTimeoutException("check deadline passed");
        return (int) millis;
    }
}
