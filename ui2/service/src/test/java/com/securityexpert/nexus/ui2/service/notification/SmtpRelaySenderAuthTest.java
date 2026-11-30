package com.securityexpert.nexus.ui2.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * SCRIPT_EXECUTION_CONTRACT 3.5: the SMTP relay login (AUTH PLAIN / AUTH LOGIN) against an in-process relay that speaks
 * STARTTLS with a throw-away certificate. Synthetic names only; the planted secret is built at run time.
 */
class SmtpRelaySenderAuthTest {

    private static SSLContext tls;
    private static final String USER = "relay-user";
    private final String secret = "pw-" + UUID.randomUUID();
    private final List<String> logged = new CopyOnWriteArrayList<>();
    private final Handler capture = new Handler() {
        @Override public void publish(LogRecord record) {
            logged.add(record.getLevel() + " " + record.getLoggerName() + " " + record.getMessage() + " "
                    + java.util.Arrays.toString(record.getParameters()));
        }
        @Override public void flush() { }
        @Override public void close() { }
    };

    @BeforeAll
    static void certificate(@TempDir Path dir) throws Exception {
        Path store = dir.resolve("relay.p12");
        String password = UUID.randomUUID().toString();
        Process keytool = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(),
                "-genkeypair", "-alias", "relay", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=localhost",
                "-ext", "san=dns:localhost", "-validity", "2", "-storetype", "PKCS12", "-keystore", store.toString(),
                "-storepass", password).redirectErrorStream(true).start();
        keytool.getInputStream().readAllBytes();
        assertEquals(0, keytool.waitFor());
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keys.load(in, password.toCharArray());
        }
        KeyManagerFactory km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        km.init(keys, password.toCharArray());
        TrustManagerFactory tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tm.init(keys);
        tls = SSLContext.getInstance("TLS");
        tls.init(km.getKeyManagers(), tm.getTrustManagers(), null);
    }

    @AfterEach
    void reset() {
        SmtpRelaySender.useCredentials(null);
        SmtpRelaySender.useTlsFactory(null);
        java.util.logging.Logger.getLogger("").removeHandler(capture);
    }

    private void prepare(SmtpRelayCredentials credentials) {
        SmtpRelaySender.useCredentials(credentials);
        SmtpRelaySender.useTlsFactory(tls.getSocketFactory());
        java.util.logging.Logger root = java.util.logging.Logger.getLogger("");
        root.setLevel(Level.ALL);
        capture.setLevel(Level.ALL);
        root.addHandler(capture);
    }

    private SmtpRelayCredentials login(List<char[]> issued) {
        return new SmtpRelayCredentials() {
            @Override public Optional<String> problemWith(String referenceId) { return Optional.empty(); }
            @Override public Optional<Login> resolve(String referenceId) {
                char[] password = secret.toCharArray();
                issued.add(password);
                return Optional.of(new Login(USER, password));
            }
        };
    }

    private static NotificationSettings settings(int port, boolean starttls, String credentialRef) {
        return new NotificationSettings(false, null, 514, "udp", 16, true, "localhost", port, starttls,
                "nexus@example.test", "default@example.test", false, false, null, List.of(), "masked", credentialRef);
    }

    private void send(NotificationSettings settings) throws IOException {
        SmtpRelaySender.send(settings, List.of("admin@example.test"), "synthetic subject", "synthetic body");
    }

    // ---- the in-process relay -------------------------------------------------------------------------------

    private static final class Relay implements AutoCloseable {
        final ServerSocket server;
        final List<String> commands = new CopyOnWriteArrayList<>();
        final List<String> authLines = new CopyOnWriteArrayList<>();
        final Thread thread;
        volatile int accepted;
        volatile boolean sawSecretInClear;
        private final String authCapability; // e.g. "PLAIN LOGIN", or null for none
        private final String expectedUser;
        private final String expectedSecret;

        Relay(String authCapability, String expectedUser, String expectedSecret) throws IOException {
            this.server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
            this.authCapability = authCapability;
            this.expectedUser = expectedUser;
            this.expectedSecret = expectedSecret;
            this.thread = new Thread(this::serve, "fake-relay");
            this.thread.setDaemon(true);
            this.thread.start();
        }

        int port() { return server.getLocalPort(); }

        private void serve() {
            try (Socket socket = server.accept()) {
                accepted++;
                run(socket);
            } catch (Exception ignored) {
                // the client closes or the server is closed
            }
        }

        private void run(Socket plain) throws Exception {
            Socket socket = plain;
            BufferedReader in = reader(socket);
            OutputStream out = socket.getOutputStream();
            boolean secure = false;
            write(out, "220 synthetic relay");
            boolean data = false;
            for (String line; (line = in.readLine()) != null;) {
                if (data) {
                    if (line.equals(".")) { write(out, "250 accepted"); data = false; }
                    continue;
                }
                String verb = line.split(" ", 3)[0].toUpperCase();
                if (verb.equals("AUTH")) {
                    commands.add(line.startsWith("AUTH PLAIN") ? "AUTH PLAIN" : "AUTH LOGIN");
                    authLines.add(line);
                    if (!secure) sawSecretInClear = true;
                    if (line.startsWith("AUTH PLAIN")) {
                        String decoded = new String(Base64.getDecoder().decode(line.substring("AUTH PLAIN ".length())), StandardCharsets.UTF_8);
                        write(out, decoded.equals("\0" + expectedUser + "\0" + expectedSecret)
                                ? "235 2.7.0 ok" : "535 5.7.8 rejected");
                    } else {
                        write(out, "334 VXNlcm5hbWU6");
                        String user = new String(Base64.getDecoder().decode(in.readLine()), StandardCharsets.UTF_8);
                        write(out, "334 UGFzc3dvcmQ6");
                        String pass = new String(Base64.getDecoder().decode(in.readLine()), StandardCharsets.UTF_8);
                        write(out, user.equals(expectedUser) && pass.equals(expectedSecret) ? "235 2.7.0 ok" : "535 5.7.8 rejected");
                    }
                } else if (verb.equals("EHLO")) {
                    commands.add("EHLO");
                    List<String> capabilities = new ArrayList<>(List.of("localhost", "STARTTLS", "8BITMIME"));
                    if (authCapability != null) capabilities.add("AUTH " + authCapability);
                    for (int i = 0; i < capabilities.size(); i++) {
                        write(out, "250" + (i < capabilities.size() - 1 ? "-" : " ") + capabilities.get(i));
                    }
                } else if (verb.equals("STARTTLS")) {
                    commands.add("STARTTLS");
                    write(out, "220 go ahead");
                    SSLSocket wrapped = (SSLSocket) tls.getSocketFactory().createSocket(socket, null, socket.getPort(), true);
                    wrapped.setUseClientMode(false);
                    wrapped.startHandshake();
                    socket = wrapped;
                    in = reader(socket);
                    out = socket.getOutputStream();
                    secure = true;
                } else if (verb.equals("MAIL") || verb.equals("RCPT")) {
                    commands.add(verb + (verb.equals("MAIL") ? " FROM" : " TO"));
                    write(out, "250 ok");
                } else if (verb.equals("DATA")) {
                    commands.add("DATA");
                    data = true;
                    write(out, "354 go");
                } else if (verb.equals("QUIT")) {
                    commands.add("QUIT");
                    write(out, "221 bye");
                    return;
                } else {
                    commands.add("UNEXPECTED " + verb);
                    write(out, "500 no");
                }
            }
        }

        private static BufferedReader reader(Socket s) throws IOException {
            return new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
        }

        private static void write(OutputStream out, String line) throws IOException {
            out.write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
        }

        @Override public void close() throws IOException { server.close(); }
    }

    // ---- tests ----------------------------------------------------------------------------------------------

    @Test
    void authPlainIsAcceptedAfterStarttlsAndTheSecretIsZeroedAfterwards() throws Exception {
        List<char[]> issued = new ArrayList<>();
        prepare(login(issued));
        try (Relay relay = new Relay("PLAIN LOGIN", USER, secret)) {
            send(settings(relay.port(), true, "ref-mail"));
            relay.thread.join(5_000);
            assertEquals(List.of("EHLO", "STARTTLS", "EHLO", "AUTH PLAIN", "MAIL FROM", "RCPT TO", "DATA", "QUIT"), relay.commands);
            assertFalse(relay.sawSecretInClear, "the login must only travel inside TLS");
        }
        assertEquals(1, issued.size());
        for (char c : issued.get(0)) {
            assertEquals('\0', c, "the resolved secret must be zeroed after the send");
        }
    }

    @Test
    void authLoginIsTheFallbackWhenPlainIsNotOffered() throws Exception {
        prepare(login(new ArrayList<>()));
        try (Relay relay = new Relay("LOGIN", USER, secret)) {
            send(settings(relay.port(), true, "ref-mail"));
            relay.thread.join(5_000);
            assertEquals(List.of("EHLO", "STARTTLS", "EHLO", "AUTH LOGIN", "MAIL FROM", "RCPT TO", "DATA", "QUIT"), relay.commands);
            assertFalse(relay.sawSecretInClear);
        }
    }

    @Test
    void aCredentialWithStarttlsOffSendsNothingAndNamesTheReason() throws Exception {
        prepare(login(new ArrayList<>()));
        try (Relay relay = new Relay("PLAIN LOGIN", USER, secret)) {
            relay.server.setSoTimeout(300);
            IOException refused = assertThrows(IOException.class, () -> send(settings(relay.port(), false, "ref-mail")));
            assertInstanceOf(SmtpRelaySender.RelayCredentialException.class, refused);
            assertEquals("relay credential needs STARTTLS", refused.getMessage());
            relay.thread.join(1_000);
            assertEquals(0, relay.accepted, "not even a connection is opened");
            assertTrue(relay.commands.isEmpty());
        }
    }

    @Test
    void aRelayThatOffersNeitherPlainNorLoginIsNamedAndNothingIsSent() throws Exception {
        prepare(login(new ArrayList<>()));
        try (Relay relay = new Relay("CRAM-MD5 XOAUTH2", USER, secret)) {
            IOException refused = assertThrows(IOException.class, () -> send(settings(relay.port(), true, "ref-mail")));
            assertEquals("the relay offers neither AUTH PLAIN nor AUTH LOGIN", refused.getMessage());
            relay.thread.join(2_000);
            assertFalse(relay.commands.contains("MAIL FROM"));
            assertTrue(relay.authLines.isEmpty());
        }
        try (Relay relay = new Relay(null, USER, secret)) {
            IOException refused = assertThrows(IOException.class, () -> send(settings(relay.port(), true, "ref-mail")));
            assertEquals("the relay offers neither AUTH PLAIN nor AUTH LOGIN", refused.getMessage());
        }
    }

    @Test
    void aWrongPasswordFailsWithoutTheSecretInTheMessageTheCauseOrTheLog() throws Exception {
        prepare(login(new ArrayList<>()));
        for (String mechanisms : List.of("PLAIN LOGIN", "LOGIN")) {
            try (Relay relay = new Relay(mechanisms, USER, "different-" + UUID.randomUUID())) {
                IOException refused = assertThrows(IOException.class, () -> send(settings(relay.port(), true, "ref-mail")));
                assertEquals("the relay refused the relay credential (535)", refused.getMessage());
                for (Throwable t = refused; t != null; t = t.getCause()) {
                    assertFalse(String.valueOf(t.getMessage()).contains(secret), "exception text");
                    assertFalse(java.util.Arrays.toString(t.getStackTrace()).contains(secret));
                }
                assertFalse(String.valueOf(refused).contains(Base64.getEncoder().encodeToString(secret.getBytes(StandardCharsets.UTF_8))));
                assertFalse(relay.commands.contains("MAIL FROM"));
            }
        }
        assertFalse(logged.stream().anyMatch(line -> line.contains(secret)), "captured log output: " + logged);
    }

    @Test
    void aReferenceThatCannotBeResolvedIsNamedAndTheLoginIsNeverSent() throws Exception {
        prepare(new SmtpRelayCredentials() {
            @Override public Optional<String> problemWith(String referenceId) { return Optional.of("gone"); }
            @Override public Optional<Login> resolve(String referenceId) { return Optional.empty(); }
        });
        try (Relay relay = new Relay("PLAIN", USER, secret)) {
            IOException refused = assertThrows(IOException.class, () -> send(settings(relay.port(), true, "ref-gone")));
            assertEquals("the relay credential could not be resolved from the credential store", refused.getMessage());
            relay.thread.join(2_000);
            assertTrue(relay.authLines.isEmpty());
        }
    }

    @Test
    void withoutACredentialTheCommandSequenceIsTodaysExactOne() throws Exception {
        prepare(login(new ArrayList<>())); // a configured source is never asked for a setting without a reference
        try (Relay relay = new Relay("PLAIN LOGIN", USER, secret)) {
            send(settings(relay.port(), false, null));
            relay.thread.join(5_000);
            assertEquals(List.of("EHLO", "MAIL FROM", "RCPT TO", "DATA", "QUIT"), relay.commands);
        }
        try (Relay relay = new Relay("PLAIN LOGIN", USER, secret)) {
            send(settings(relay.port(), true, "  "));
            relay.thread.join(5_000);
            assertEquals(List.of("EHLO", "STARTTLS", "EHLO", "MAIL FROM", "RCPT TO", "DATA", "QUIT"), relay.commands);
        }
    }

    @Test
    void loginAndSettingsNeverPrintTheSecret() {
        char[] password = secret.toCharArray();
        SmtpRelayCredentials.Login login = new SmtpRelayCredentials.Login(USER, password);
        assertFalse(login.toString().contains(secret));
        login.close();
        assertEquals(new String(new char[password.length]), new String(password));
        NotificationSettings settings = settings(2525, true, "ref-mail");
        assertFalse(settings.toString().contains(secret));
        assertEquals("ref-mail", settings.smtpCredentialRef());
    }

    @Test
    void authMechanismsAreReadFromBothEhloSpellings() {
        assertEquals(List.of("PLAIN", "LOGIN"), SmtpRelaySender.authMechanisms(List.of("250-localhost", "250-AUTH PLAIN LOGIN", "250 8BITMIME")));
        assertEquals(List.of("LOGIN", "PLAIN"), SmtpRelaySender.authMechanisms(List.of("250-localhost", "250 AUTH=LOGIN PLAIN")));
        assertEquals(List.of(), SmtpRelaySender.authMechanisms(List.of("250-localhost", "250 STARTTLS")));
    }
}
