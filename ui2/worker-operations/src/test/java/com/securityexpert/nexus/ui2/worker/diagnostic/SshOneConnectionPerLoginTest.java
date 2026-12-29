package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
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

import org.apache.sshd.common.session.Session;
import org.apache.sshd.common.session.SessionListener;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.keyboard.InteractiveChallenge;
import org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator;
import org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory;
import org.apache.sshd.server.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.server.session.ServerSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.diagnostic.ClosedConnection;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * One TCP connection per login, and a connection the device ends before a password was sent is not a refused login. Both
 * login forms of the transport run against an in-process SSH server behind a front that counts every TCP accept and, as
 * measured on a router (2026-12-26), closes a connection arriving within a second of the one before it.
 */
class SshOneConnectionPerLoginTest {
    private static final UnaryOperator<SshExecTransport> PASSWORD_LOGIN = SshExecTransport::withSingleLoginAttempt;
    private static final UnaryOperator<SshExecTransport> ANSWERING_LOGIN = SshExecTransport::withPasswordQuestionAnswer;
    private static final List<UnaryOperator<SshExecTransport>> BOTH = List.of(PASSWORD_LOGIN, ANSWERING_LOGIN);

    private final String password = UUID.randomUUID().toString();
    private String given = password;
    private final AtomicInteger submissions = new AtomicInteger();
    private boolean closesOnThePassword;

    @TempDir Path temporary;
    private SshServer server;
    private Front front;
    private TestEndpointAdmission admission;

    /** The TCP port the transport is given. It relays to the server, byte for byte. */
    private static final class Front implements AutoCloseable {
        private final ServerSocket listening;
        private final List<Socket> open = new CopyOnWriteArrayList<>();
        private final AtomicInteger accepts = new AtomicInteger();
        private volatile boolean closesAtOnce;
        private volatile long lastAcceptNanos;

        Front(int serverPort) throws IOException {
            listening = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
            daemon(() -> {
                while (!listening.isClosed()) {
                    Socket client = listening.accept();
                    open.add(client);
                    long now = System.nanoTime();
                    boolean tooSoon = accepts.getAndIncrement() > 0 && now - lastAcceptNanos < 1_000_000_000L;
                    lastAcceptNanos = now;
                    if (closesAtOnce || tooSoon) {
                        client.close();
                        continue;
                    }
                    Socket upstream = new Socket("127.0.0.1", serverPort);
                    open.add(upstream);
                    relay(client, upstream);
                    relay(upstream, client);
                }
            });
        }

        private static void relay(Socket from, Socket to) {
            daemon(() -> {
                try (from; to) {
                    from.getInputStream().transferTo(to.getOutputStream());
                }
            });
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

        /**
         * The last login is now longer ago than the front's one second. For a test that goes on to another, independent
         * login: the same as waiting that long, without the wait.
         */
        void forgetTheLastLogin() {
            lastAcceptNanos = System.nanoTime() - 1_100_000_000L;
        }

        int port() {
            return listening.getLocalPort();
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
            if (closesOnThePassword) session.close(true);
            return password.equals(submitted);
        });
        server.setUserAuthFactories(List.of(UserAuthPasswordFactory.INSTANCE));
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

    private ConnectResult connect(UnaryOperator<SshExecTransport> form) {
        var trust = mock(ManagementEndpointSshTrustRepository.class);
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
        when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
        var transport = form.apply(new SshExecTransport(
                ref -> new SshCredentialMaterial("synthetic", given.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true));
        ConnectResult result = transport.connect(new ConnectionTarget("endpoint-fixture", "127.0.0.1", front.port()),
                new ConnectSpec("credential-ref",
                        PersistedManagementEndpointTrustResolver.scopeRef("127.0.0.1", front.port()), Optional.empty()),
                Duration.ofSeconds(20));
        if (result instanceof ConnectResult.Authenticated authenticated) transport.disconnect(authenticated.session());
        return result;
    }

    private static String closed(ConnectResult result) {
        return assertInstanceOf(ConnectResult.ConnectionClosed.class, result).reason();
    }

    private void eachFormIs(String reason) {
        for (var form : BOTH) {
            int before = front.accepts.get();
            assertEquals(reason, closed(connect(form)));
            assertEquals(before + 1, front.accepts.get(), "one TCP connection, and no second try");
        }
    }

    @Test
    void theLoginRunsOnTheOneConnectionThatWasOpened() {
        for (var form : BOTH) {
            int before = front.accepts.get();
            assertInstanceOf(ConnectResult.Authenticated.class, connect(form));
            assertEquals(before + 1, front.accepts.get());
            front.forgetTheLastLogin(); // it refuses a login that follows another one within a second
        }
        assertEquals(2, submissions.get());
    }

    @Test
    void closedBeforeTheBannerIsNotARefusedLogin() {
        front.closesAtOnce = true;

        eachFormIs(ClosedConnection.BEFORE_LOGIN);
        assertEquals(0, submissions.get());
    }

    @Test
    void closedAfterTheKeyExchangeSendsNoPassword() {
        server.addSessionListener(new SessionListener() {
            @Override public void sessionEvent(Session session, Event event) {
                if (event == Event.KeyEstablished) session.close(true);
            }
        });

        for (var form : BOTH) {
            assertEquals(ClosedConnection.BEFORE_PASSWORD, closed(connect(form)));
            front.forgetTheLastLogin();
        }
        assertEquals(0, submissions.get());
    }

    /** Only the answering login asks for the question; the password login never does. */
    @Test
    void closedOnTheRequestForTheQuestionSendsNoPassword() {
        server.setUserAuthFactories(List.of(UserAuthKeyboardInteractiveFactory.INSTANCE));
        server.setKeyboardInteractiveAuthenticator(new KeyboardInteractiveAuthenticator() {
            @Override public InteractiveChallenge generateChallenge(ServerSession session, String username, String lang,
                    String subMethods) {
                session.close(true);
                return null;
            }

            @Override public boolean authenticate(ServerSession session, String username, List<String> responses) {
                throw new AssertionError("an answer was sent");
            }
        });

        assertEquals(ClosedConnection.BEFORE_PASSWORD, closed(connect(ANSWERING_LOGIN)));
    }

    @Test
    void aRefusedPasswordStaysARefusedLogin() {
        given = UUID.randomUUID().toString();

        assertEquals("AUTH_FAILED",
                assertInstanceOf(ConnectResult.AuthenticationFailed.class, connect(PASSWORD_LOGIN)).reason());
        front.forgetTheLastLogin();
        assertEquals("AUTH_FAILED offered=password",
                assertInstanceOf(ConnectResult.AuthenticationFailed.class, connect(ANSWERING_LOGIN)).reason());
        assertEquals(2, submissions.get());
    }

    /** The password left, so the device may have counted it: that stays with the refusals. */
    @Test
    void closedAfterThePasswordWasSentStaysARefusedLogin() {
        closesOnThePassword = true;

        for (var form : BOTH) {
            assertInstanceOf(ConnectResult.AuthenticationFailed.class, connect(form));
            front.forgetTheLastLogin();
        }
        assertEquals(2, submissions.get());
    }
}
