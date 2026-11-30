package com.securityexpert.nexus.ui2.service.notification;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * A plain SMTP client for an internal relay: EHLO, STARTTLS when configured
 * (the certificate is verified against the image's trust store, which carries
 * the corporate CA), MAIL FROM / RCPT TO / DATA, multipart/alternative
 * (text/plain + text/html) UTF-8 quoted-printable bodies, and RFC 2047 headers.
 * Without a relay credential no login is sent (an internal relay accepts by source address). With one
 * ({@code smtp_credential_ref}, a credential-store reference) the login is AUTH PLAIN or AUTH LOGIN, taken from the
 * relay's own EHLO list, and only ever over STARTTLS: a credential with STARTTLS off sends nothing. The secret is
 * resolved at send time, lives in a char/byte array that is zeroed after use, and is never logged or put in a message.
 */
public final class SmtpRelaySender {

    private static final int TIMEOUT_MS = 15_000;
    private static final HexFormat HEX = HexFormat.of().withUpperCase();

    /** Named reasons a credentialed send is refused; none of them carries a secret. */
    static final String REASON_NEEDS_STARTTLS = "relay credential needs STARTTLS";
    static final String REASON_UNRESOLVED = "the relay credential could not be resolved from the credential store";
    static final String REASON_NO_MECHANISM = "the relay offers neither AUTH PLAIN nor AUTH LOGIN";

    /** A refusal about the relay login. The text is one of the named reasons above or a bare reply code: no secret. */
    public static final class RelayCredentialException extends IOException {
        private static final long serialVersionUID = 1L;

        RelayCredentialException(String reason) {
            super(reason);
        }
    }

    private static volatile SmtpRelayCredentials credentials;
    private static volatile SSLSocketFactory tlsFactory;

    /** The TLS client factory: the JVM default (the image trust store) unless a test installs its own. */
    private static SSLSocketFactory tlsFactory() {
        SSLSocketFactory custom = tlsFactory;
        return custom != null ? custom : (SSLSocketFactory) SSLSocketFactory.getDefault();
    }

    /** Test seam: a factory that trusts a synthetic relay certificate; {@code null} restores the default. */
    static void useTlsFactory(SSLSocketFactory factory) {
        tlsFactory = factory;
    }

    private SmtpRelaySender() {
    }

    /** Wired once at start-up from the credential store; tests set their own and reset it with {@code null}. */
    public static void useCredentials(SmtpRelayCredentials source) {
        credentials = source;
    }

    public static void send(NotificationSettings settings, String subject, String body) throws IOException {
        send(settings, settings.recipients(), subject, body);
    }

    public static void send(NotificationSettings settings, List<String> recipients, String subject, String body) throws IOException {
        send(settings, recipients, subject, body, NotificationMailTemplate.renderPlainFallback(subject, body));
    }

    public static void send(NotificationSettings settings, List<String> recipients, String subject, String textBody,
            String htmlBody) throws IOException {
        if (settings.smtpHost() == null || settings.smtpHost().isBlank() || settings.smtpFrom() == null || recipients.isEmpty()) {
            throw new IOException("SMTP relay host, from address or recipients are not configured");
        }
        if (settings.hasRelayCredential() && !settings.smtpStarttls()) {
            // Nothing is sent, not even a connection: a login never travels in clear text.
            throw new RelayCredentialException(REASON_NEEDS_STARTTLS);
        }
        String html = htmlBody == null || htmlBody.isBlank()
                ? NotificationMailTemplate.renderPlainFallback(subject, textBody)
                : htmlBody;
        String mime = formatMessage(settings, recipients, subject, textBody == null ? "" : textBody, html);
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(settings.smtpHost(), settings.smtpPort()), TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);
            Session session = new Session(socket);
            session.expect(220);
            List<String> capabilities = session.command("EHLO nexus", 250);
            if (settings.smtpStarttls()) {
                session.command("STARTTLS", 220);
                SSLSocket tls = (SSLSocket) tlsFactory()
                        .createSocket(socket, settings.smtpHost(), settings.smtpPort(), true);
                javax.net.ssl.SSLParameters parameters = tls.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(parameters);
                tls.startHandshake();
                socket = tls;
                session = new Session(tls);
                capabilities = session.command("EHLO nexus", 250);
            }
            if (settings.hasRelayCredential()) {
                authenticate(session, settings.smtpCredentialRef(), capabilities);
            }
            session.command("MAIL FROM:<" + settings.smtpFrom().strip() + ">", 250);
            for (String to : recipients) {
                session.command("RCPT TO:<" + to + ">", 250, 251);
            }
            session.command("DATA", 354);
            StringBuilder data = new StringBuilder(mime.length() + 32);
            String[] lines = mime.split("\r\n", -1);
            int limit = lines.length > 0 && lines[lines.length - 1].isEmpty() ? lines.length - 1 : lines.length;
            for (int i = 0; i < limit; i++) {
                String line = lines[i];
                data.append(line.startsWith(".") ? "." + line : line).append("\r\n");
            }
            data.append(".");
            session.command(data.toString(), 250);
            session.command("QUIT", 221);
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
                // closing a finished session
            }
        }
    }

    /** AUTH PLAIN, else AUTH LOGIN, from the relay's own list; the secret only as a zeroed array, only after TLS. */
    private static void authenticate(Session session, String referenceId, List<String> capabilities) throws IOException {
        List<String> mechanisms = authMechanisms(capabilities);
        boolean plain = mechanisms.contains("PLAIN");
        if (!plain && !mechanisms.contains("LOGIN")) {
            throw new RelayCredentialException(REASON_NO_MECHANISM);
        }
        SmtpRelayCredentials source = credentials;
        java.util.Optional<SmtpRelayCredentials.Login> resolved = source == null
                ? java.util.Optional.empty() : source.resolve(referenceId);
        if (resolved.isEmpty()) {
            throw new RelayCredentialException(REASON_UNRESOLVED);
        }
        try (SmtpRelayCredentials.Login login = resolved.get()) {
            byte[] user = login.username().getBytes(StandardCharsets.UTF_8);
            byte[] secret = utf8(login.password());
            byte[] initial = null;
            byte[] encodedUser = null;
            byte[] encodedSecret = null;
            try {
                if (plain) {
                    initial = new byte[user.length + secret.length + 2];
                    System.arraycopy(user, 0, initial, 1, user.length);
                    System.arraycopy(secret, 0, initial, user.length + 2, secret.length);
                    session.authenticate(base64("AUTH PLAIN ", initial));
                } else {
                    session.authenticateLoginStart();
                    encodedUser = Base64.getEncoder().encode(user);
                    session.authenticateStep(encodedUser, 334);
                    encodedSecret = Base64.getEncoder().encode(secret);
                    session.authenticateStep(encodedSecret, 235);
                }
            } finally {
                zero(user, secret, initial, encodedUser, encodedSecret);
            }
        }
    }

    /** The mechanism names ("PLAIN", "LOGIN", ...) from the {@code AUTH} line of an EHLO reply, upper-cased. */
    static List<String> authMechanisms(List<String> ehloLines) {
        java.util.ArrayList<String> mechanisms = new java.util.ArrayList<>();
        for (String line : ehloLines) {
            String text = line.length() > 4 ? line.substring(4).strip().toUpperCase(java.util.Locale.ROOT) : "";
            if (text.startsWith("AUTH ") || text.startsWith("AUTH=")) {
                for (String token : text.substring(5).split("[\\s=]+")) {
                    if (!token.isEmpty()) {
                        mechanisms.add(token);
                    }
                }
            }
        }
        return mechanisms;
    }

    private static byte[] utf8(char[] chars) {
        java.nio.ByteBuffer buffer = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(chars));
        byte[] bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        if (buffer.hasArray()) {
            Arrays.fill(buffer.array(), (byte) 0);
        }
        return bytes;
    }

    /** {@code prefix} + base64(raw) as one command line, built as bytes so it can be zeroed. */
    private static byte[] base64(String prefix, byte[] raw) {
        byte[] head = prefix.getBytes(StandardCharsets.US_ASCII);
        byte[] encoded = Base64.getEncoder().encode(raw);
        byte[] line = new byte[head.length + encoded.length];
        System.arraycopy(head, 0, line, 0, head.length);
        System.arraycopy(encoded, 0, line, head.length, encoded.length);
        Arrays.fill(encoded, (byte) 0);
        return line;
    }

    private static void zero(byte[]... arrays) {
        for (byte[] array : arrays) {
            if (array != null) {
                Arrays.fill(array, (byte) 0);
            }
        }
    }

    static String formatMessage(NotificationSettings settings, List<String> recipients, String subject, String textBody,
            String htmlBody) {
        String boundary = "=_nexus_" + UUID.randomUUID().toString().replace("-", "");
        StringBuilder message = new StringBuilder();
        message.append("From: ").append(encodeHeader(MailBrand.name())).append(" <").append(settings.smtpFrom().strip()).append(">\r\n");
        message.append("To: ").append(String.join(", ", recipients)).append("\r\n");
        message.append("Subject: ").append(encodeHeader(subject)).append("\r\n");
        message.append("Date: ").append(DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now())).append("\r\n");
        message.append("Message-ID: <").append(UUID.randomUUID()).append("@nexus>\r\n");
        message.append("MIME-Version: 1.0\r\n");
        message.append("Content-Type: multipart/alternative; boundary=\"").append(boundary).append("\"\r\n\r\n");
        message.append("--").append(boundary).append("\r\n");
        message.append("Content-Type: text/plain; charset=UTF-8\r\n");
        message.append("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        message.append(encodeQuotedPrintable(textBody)).append("\r\n");
        message.append("--").append(boundary).append("\r\n");
        message.append("Content-Type: text/html; charset=UTF-8\r\n");
        message.append("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        message.append(encodeQuotedPrintable(htmlBody)).append("\r\n");
        message.append("--").append(boundary).append("--\r\n");
        return message.toString();
    }

    static String encodeHeader(String value) {
        if (value == null) return "";
        String clean = value.replaceAll("[\\r\\n]", " ").strip();
        boolean ascii = clean.chars().allMatch(c -> c >= 32 && c < 127);
        return ascii ? clean : "=?UTF-8?B?" + Base64.getEncoder().encodeToString(clean.getBytes(StandardCharsets.UTF_8)) + "?=";
    }

    static String decodeHeader(String encoded) {
        if (encoded == null) return "";
        String trimmed = encoded.strip();
        if (trimmed.startsWith("=?UTF-8?B?") && trimmed.endsWith("?=")) {
            String b64 = trimmed.substring("=?UTF-8?B?".length(), trimmed.length() - 2);
            return new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
        }
        return trimmed;
    }

    static String encodeQuotedPrintable(String text) {
        if (text == null || text.isEmpty()) return "";
        String normalized = text.replace("\r\n", "\n");
        String[] lines = normalized.split("\n", -1);
        StringBuilder out = new StringBuilder(normalized.length() + 64);
        for (int i = 0; i < lines.length; i++) {
            if (i > 0) out.append("\r\n");
            byte[] bytes = lines[i].getBytes(StandardCharsets.UTF_8);
            int lineLen = 0;
            for (int j = 0; j < bytes.length; j++) {
                int b = bytes[j] & 0xFF;
                boolean lastByte = j == bytes.length - 1;
                boolean literal = (b >= 33 && b <= 126 && b != '=')
                        || ((b == ' ' || b == '\t') && !lastByte);
                String token = literal ? String.valueOf((char) b) : "=" + HEX.toHexDigits((byte) b);
                if (lineLen + token.length() > 75) {
                    out.append("=\r\n");
                    lineLen = 0;
                }
                out.append(token);
                lineLen += token.length();
            }
        }
        return out.toString();
    }

    static String decodeQuotedPrintable(String encoded) {
        if (encoded == null || encoded.isEmpty()) return "";
        String unfolded = encoded.replace("=\r\n", "").replace("=\n", "").replace("\r\n", "\n");
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(unfolded.length());
        for (int i = 0; i < unfolded.length(); i++) {
            char c = unfolded.charAt(i);
            if (c == '=' && i + 2 < unfolded.length()) {
                int hi = Character.digit(unfolded.charAt(i + 1), 16);
                int lo = Character.digit(unfolded.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            bytes.write((byte) c);
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }

    static String extractTextPart(String mimeMessage) {
        return extractPart(mimeMessage, "Content-Type: text/plain; charset=UTF-8");
    }

    static String extractHtmlPart(String mimeMessage) {
        return extractPart(mimeMessage, "Content-Type: text/html; charset=UTF-8");
    }

    private static String extractPart(String mimeMessage, String contentTypeHeader) {
        String normalized = mimeMessage.replace("\r\n", "\n");
        int headerStart = normalized.indexOf(contentTypeHeader);
        if (headerStart < 0) {
            throw new IllegalArgumentException("missing part: " + contentTypeHeader);
        }
        int bodyStart = normalized.indexOf("\n\n", headerStart);
        if (bodyStart < 0) {
            throw new IllegalArgumentException("missing part body: " + contentTypeHeader);
        }
        bodyStart += 2;
        int boundaryPos = normalized.indexOf("\n--=_nexus_", bodyStart);
        if (boundaryPos < 0) {
            throw new IllegalArgumentException("missing closing boundary for: " + contentTypeHeader);
        }
        return decodeQuotedPrintable(normalized.substring(bodyStart, boundaryPos));
    }

    private static final class Session {
        private final BufferedReader in;
        private final OutputStream out;

        Session(Socket socket) throws IOException {
            this.in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            this.out = socket.getOutputStream();
        }

        /** Sends one command and returns the reply's lines. */
        List<String> command(String line, int... accepted) throws IOException {
            out.write((line + "\r\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            return expect(accepted);
        }

        /** AUTH PLAIN with the initial response; {@code line} is zeroed by the caller. */
        void authenticate(byte[] line) throws IOException {
            try {
                writeLine(line);
                expectLogin(235);
            } finally {
                Arrays.fill(line, (byte) 0);
            }
        }

        void authenticateLoginStart() throws IOException {
            out.write("AUTH LOGIN\r\n".getBytes(StandardCharsets.US_ASCII));
            out.flush();
            expectLogin(334);
        }

        /** One AUTH LOGIN answer; {@code answer} is zeroed by the caller. */
        void authenticateStep(byte[] answer, int expected) throws IOException {
            writeLine(answer);
            expectLogin(expected);
        }

        private void writeLine(byte[] line) throws IOException {
            out.write(line);
            out.write('\r');
            out.write('\n');
            out.flush();
        }

        /** A login reply: the relay's own text is never repeated, only its code (it could echo what was sent). */
        private void expectLogin(int accepted) throws IOException {
            String last = lastLine();
            int code = codeOf(last);
            if (code != accepted) {
                throw new RelayCredentialException("the relay refused the relay credential ("
                        + (code < 0 ? "no reply code" : code) + ")");
            }
        }

        List<String> expect(int... accepted) throws IOException {
            List<String> lines = new java.util.ArrayList<>();
            String line;
            do {
                line = in.readLine();
                if (line == null) {
                    throw new IOException("the relay closed the connection");
                }
                lines.add(line);
            } while (line.length() > 3 && line.charAt(3) == '-');
            String last = lines.get(lines.size() - 1);
            int code = codeOf(last);
            if (code < 0) {
                throw new IOException("unexpected relay reply");
            }
            for (int ok : accepted) {
                if (code == ok) {
                    return lines;
                }
            }
            if (code == 530 || code == 535) {
                throw new IOException("the relay requires authentication (" + code
                        + "); pick a relay credential in Settings > Notifications");
            }
            throw new IOException("the relay answered " + last.replaceAll("[\\r\\n]", " ").strip());
        }

        private String lastLine() throws IOException {
            String line;
            String last;
            do {
                line = in.readLine();
                if (line == null) {
                    throw new IOException("the relay closed the connection");
                }
                last = line;
            } while (line.length() > 3 && line.charAt(3) == '-');
            return last;
        }

        private static int codeOf(String line) {
            try {
                return Integer.parseInt(line.substring(0, 3));
            } catch (RuntimeException e) {
                return -1;
            }
        }
    }
}
