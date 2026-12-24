package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository.Result;

/** Every closed result of one connection check, over a fake channel or a loopback server. Nothing is ever sent as data. */
class GenericDeviceProbeTest {

    private static final String HOST = "192.0.2.10";

    /** A connected socket that only answers {@code bytes}; asking it for an output stream fails the test. */
    private static GenericDeviceProbe.Dialer says(String bytes) {
        return (host, port, timeout) -> new Socket() {
            @Override public InputStream getInputStream() {
                return new ByteArrayInputStream(bytes.getBytes(StandardCharsets.ISO_8859_1));
            }

            @Override public OutputStream getOutputStream() {
                throw new AssertionError("the switch check sends nothing");
            }

            @Override public void setSoTimeout(int millis) {
                assertTrue(millis > 0);
            }
        };
    }

    private static GenericDeviceProbe probe(GenericDeviceProbe.Dialer dialer) {
        return new GenericDeviceProbe(dialer, Duration.ofSeconds(10));
    }

    private static GenericDeviceProbe failing(IOException failure) {
        return probe((host, port, timeout) -> {
            throw failure;
        });
    }

    @Test
    void aConnectThatTimesOutIsTimeoutAndOneThatFailsIsNoRouteOrRefused() {
        assertEquals(Result.TIMEOUT, failing(new SocketTimeoutException("x")).ssh(HOST, 22).result());
        assertEquals(Result.TIMEOUT, failing(new SocketTimeoutException("x")).tls(HOST, 443, Optional.empty()).result());
        assertEquals(Result.NO_ROUTE_OR_REFUSED, failing(new ConnectException("x")).ssh(HOST, 22).result());
        assertEquals(Result.NO_ROUTE_OR_REFUSED, failing(new ConnectException("x")).tls(HOST, 443, Optional.empty()).result());
    }

    @Test
    void theIdentificationLineIsReachableAlsoAfterOtherLines() {
        assertEquals(Result.REACHABLE, probe(says("SSH-2.0-synthetic\r\n")).ssh(HOST, 22).result());
        assertEquals(Result.REACHABLE, probe(says("notice line\r\nSSH-2.0-synthetic\r\n")).ssh(HOST, 22).result());
    }

    @Test
    void aConnectionWithoutAnIdentificationLineIsNoSshBanner() {
        assertEquals(Result.NO_SSH_BANNER, probe(says("")).ssh(HOST, 22).result());
        assertEquals(Result.NO_SSH_BANNER, probe(says("HTTP/1.1 400 Bad Request\r\n\r\n")).ssh(HOST, 22).result());
        assertEquals(Result.NO_SSH_BANNER, probe(says("x".repeat(9000) + "\nSSH-2.0-late\r\n")).ssh(HOST, 22).result());
    }

    @Test
    void theHandshakeIsComparedWithThePinAndNoRequestIsSent(@TempDir Path directory) throws Exception {
        try (LoopbackTlsStub stub = new LoopbackTlsStub(LoopbackTlsStub.certificate(directory), request -> null)) {
            var probe = new GenericDeviceProbe();
            var other = probe.tls(stub.host(), stub.port(), Optional.of("0".repeat(64)));
            assertEquals(Result.CERTIFICATE_CHANGED, other.result());
            String shown = other.changed().orElseThrow().fingerprintSha256();

            var pinned = probe.tls(stub.host(), stub.port(), Optional.of(shown));
            assertEquals(Result.REACHABLE, pinned.result());
            assertTrue(pinned.changed().isEmpty());
            // Nothing pinned yet: the completed handshake is reachable, and nothing is offered for pinning.
            var unpinned = probe.tls(stub.host(), stub.port(), Optional.empty());
            assertEquals(Result.REACHABLE, unpinned.result());
            assertTrue(unpinned.changed().isEmpty());
            assertTrue(stub.requests.isEmpty(), "no request reaches the device");
        }
    }

    @Test
    void aServerThatDoesNotSpeakTlsIsNoTlsAnswer() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress())) {
            Thread accept = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write("not tls\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    socket.getOutputStream().flush();
                    socket.getInputStream().read();
                } catch (IOException ignored) {
                    // the client closes first
                }
            });
            accept.setDaemon(true);
            accept.start();
            var answer = new GenericDeviceProbe().tls(InetAddress.getLoopbackAddress().getHostAddress(),
                    server.getLocalPort(), Optional.empty());
            assertEquals(Result.NO_TLS_ANSWER, answer.result());
        }
    }
}
