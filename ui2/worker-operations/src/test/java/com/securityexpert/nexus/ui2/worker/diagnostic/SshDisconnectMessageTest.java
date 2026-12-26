package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import org.apache.sshd.common.kex.KexProposalOption;
import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionListener;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.server.session.ServerSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * A DISCONNECT message of the device (RFC 4253, section 11.1) before the key exchange, after the host key and after the
 * password, in both login forms. The result names the class and the reason as a closed word; never the device's text.
 */
class SshDisconnectMessageTest {
    private static final List<UnaryOperator<SshExecTransport>> BOTH = List.of(
            SshExecTransport::withSingleLoginAttempt, SshExecTransport::withPasswordQuestionAnswer);
    private static final String DEVICE_TEXT = "synthetic-device-text";
    private static final String TOO_MANY = "Too many authentication failures " + DEVICE_TEXT;

    private enum Phase { BEFORE_KEY_EXCHANGE, AFTER_HOST_KEY, AFTER_PASSWORD }

    private record Said(int reason, String word, String text) {
    }

    private static final List<Said> REASONS = List.of(
            new Said(2, "PROTOCOL_ERROR", DEVICE_TEXT),
            new Said(11, "BY_APPLICATION", DEVICE_TEXT),
            new Said(12, "TOO_MANY_CONNECTIONS", DEVICE_TEXT),
            new Said(14, "NO_MORE_AUTH_METHODS_AVAILABLE", DEVICE_TEXT));

    private final String password = UUID.randomUUID().toString();
    private final AtomicInteger submissions = new AtomicInteger();
    private volatile Phase phase;
    private volatile Said said;

    @TempDir Path temporary;
    private SshServer server;
    private Front front;
    private TestEndpointAdmission admission;

    /**
     * Relays to the server and counts every TCP accept. When the server closes, only the sending side towards the client
     * is closed and what the client still writes is read away, so the message cannot be lost to a connection reset.
     */
    private static final class Front implements AutoCloseable {
        private final ServerSocket listening;
        private final List<Socket> open = new CopyOnWriteArrayList<>();
        private final AtomicInteger accepts = new AtomicInteger();

        Front(int serverPort) throws IOException {
            listening = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
            daemon(() -> {
                while (!listening.isClosed()) {
                    Socket client = listening.accept();
                    open.add(client);
                    accepts.incrementAndGet();
                    Socket upstream = new Socket("127.0.0.1", serverPort);
                    open.add(upstream);
                    daemon(() -> {
                        try {
                            upstream.getInputStream().transferTo(client.getOutputStream());
                        } finally {
                            client.shutdownOutput();
                        }
                    });
                    daemon(() -> drain(client.getInputStream(), upstream.getOutputStream()));
                }
            });
        }

        private static void drain(InputStream from, OutputStream to) throws IOException {
            byte[] buffer = new byte[4096];
            boolean serverGone = false;
            for (int count = from.read(buffer); count >= 0; count = from.read(buffer)) {
                if (serverGone) continue;
                try {
                    to.write(buffer, 0, count);
                } catch (IOException closed) {
                    serverGone = true;
                }
            }
        }

        private interface Body {
            void run() throws IOException;
        }

        private static void daemon(Body body) {
            Thread thread = new Thread(() -> {
                try {
                    body.run();
                } catch (IOException closed) {
                    // the front or one side of it was closed
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        @Override
        public void close() throws IOException {
            listening.close();
            for (Socket socket : open) socket.close();
        }
    }

    @BeforeEach
    void start() throws IOException {
        server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(temporary.resolve("hostkey.ser")));
        server.setPasswordAuthenticator((username, submitted, session) -> {
            submissions.incrementAndGet();
            if (phase == Phase.AFTER_PASSWORD) disconnect(session);
            return false;
        });
        server.setUserAuthFactories(List.of(UserAuthPasswordFactory.INSTANCE));
        server.addSessionListener(new SessionListener() {
            @Override public void sessionNegotiationEnd(Session session, java.util.Map<KexProposalOption, String> client,
                    java.util.Map<KexProposalOption, String> serverSide, java.util.Map<KexProposalOption, String> agreed,
                    Throwable reason) {
                if (phase == Phase.BEFORE_KEY_EXCHANGE) disconnect((ServerSession) session);
            }

            @Override public void sessionEvent(Session session, Event event) {
                if (phase == Phase.AFTER_HOST_KEY && event == Event.KeyEstablished) disconnect((ServerSession) session);
            }
        });
        server.start();
        front = new Front(server.getPort());
        admission = new TestEndpointAdmission();
    }

    @AfterEach
    void stop() throws IOException {
        admission.close();
        front.close();
        server.stop(true);
    }

    private void disconnect(ServerSession session) {
        try {
            session.disconnect(said.reason(), said.text());
        } catch (IOException gone) {
            throw new java.io.UncheckedIOException(gone);
        }
    }

    private ConnectResult connect(UnaryOperator<SshExecTransport> form) {
        var trust = mock(ManagementEndpointSshTrustRepository.class);
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
        when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
        var transport = form.apply(new SshExecTransport(
                ref -> new SshCredentialMaterial("synthetic", password.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true));
        int port = front.listening.getLocalPort();
        return transport.connect(new ConnectionTarget("endpoint-fixture", "127.0.0.1", port),
                new ConnectSpec("credential-ref", PersistedManagementEndpointTrustResolver.scopeRef("127.0.0.1", port),
                        Optional.empty()),
                Duration.ofSeconds(20));
    }

    private ConnectResult once(UnaryOperator<SshExecTransport> form, Phase at, Said message) {
        phase = at;
        said = message;
        int before = front.accepts.get();
        ConnectResult result = connect(form);
        assertEquals(before + 1, front.accepts.get(), "one TCP connection, and no second try");
        assertFalse(result.toString().contains(DEVICE_TEXT), "the device's text is not kept");
        return result;
    }

    private static void closed(ConnectResult result, String reason, String word, String sent) {
        var closed = assertInstanceOf(ConnectResult.ConnectionClosed.class, result);
        assertEquals(reason, closed.reason());
        assertTrue(closed.toString().contains("disconnect=" + word + " credential_sent=" + sent), closed.toString());
    }

    @Test
    void beforeTheKeyExchangeNoPasswordLeaves() {
        for (var form : BOTH) {
            for (Said message : REASONS) {
                closed(once(form, Phase.BEFORE_KEY_EXCHANGE, message), "CONNECTION_CLOSED_BEFORE_LOGIN", message.word(), "no");
            }
        }
        assertEquals(0, submissions.get());
    }

    @Test
    void afterTheHostKeyNoPasswordLeaves() {
        for (var form : BOTH) {
            for (Said message : REASONS) {
                closed(once(form, Phase.AFTER_HOST_KEY, message), "CONNECTION_CLOSED_BEFORE_PASSWORD", message.word(), "no");
            }
        }
        assertEquals(0, submissions.get());
    }

    @Test
    void afterThePasswordOnlyARefusalIsARefusedLogin() {
        for (var form : BOTH) {
            for (Said message : REASONS.subList(0, 3)) {
                closed(once(form, Phase.AFTER_PASSWORD, message), "CONNECTION_CLOSED_AFTER_PASSWORD", message.word(), "yes");
            }
            for (Said refusal : List.of(REASONS.get(3), new Said(2, "PROTOCOL_ERROR", TOO_MANY))) {
                var refused = assertInstanceOf(ConnectResult.AuthenticationFailed.class,
                        once(form, Phase.AFTER_PASSWORD, refusal));
                assertTrue(refused.reason().startsWith("AUTH_FAILED"), refused.reason());
                assertTrue(refused.toString().contains("disconnect=" + refusal.word() + " credential_sent=yes"),
                        refused.toString());
            }
        }
        assertEquals(10, submissions.get());
    }
}
