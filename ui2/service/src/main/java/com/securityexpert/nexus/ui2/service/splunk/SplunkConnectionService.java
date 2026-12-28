package com.securityexpert.nexus.ui2.service.splunk;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;

/**
 * The Splunk integration card: address, user label, token, the Check Point index and source type, on/off, the connection test
 * and the certificates a Security Admin accepts before the token is ever sent. No answer holds the token or the credential
 * reference.
 */
public final class SplunkConnectionService {

    static final String TEST_PATH = "/services/authentication/current-context?output_mode=json";
    static final Duration TEST_DEADLINE = Duration.ofSeconds(30);
    static final int TEST_MAX_BYTES = 1024 * 1024;
    static final int MAX_TOKEN_LENGTH = 8192;
    static final int DEFAULT_PORT = 8089;
    static final String DEFAULT_INDEX = "checkpoint";
    static final String DEFAULT_SOURCE_TYPE = "cp_log";

    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9]([A-Za-z0-9.\\-]{0,251}[A-Za-z0-9])?");
    /** Index and source type go into a search later: a plain name only, no wildcard and no search text. */
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9_\\-:.]{1,128}");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** A request the card refuses, with the words for the person. */
    static final class Refusal extends RuntimeException {
        private final int status;
        private final String code;

        Refusal(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        int status() {
            return status;
        }

        Map<String, Object> body() {
            return Map.of("error", code, "message", getMessage());
        }
    }

    record Endpoint(String host, int port) {
    }

    private final SplunkSettingsStore settings;
    private final SplunkConnectionLog log;
    private final SplunkConnection.Certificates certificates;
    private final SplunkLogins logins;
    private final SplunkConnection connection;

    public SplunkConnectionService(SplunkSettingsStore settings, SplunkConnectionLog log,
            SplunkConnection.Certificates certificates, SplunkLogins logins, SplunkConnection connection) {
        this.settings = settings;
        this.log = log;
        this.certificates = certificates;
        this.logins = logins;
        this.connection = connection;
    }

    Map<String, Object> view() {
        SplunkSettingsStore.Settings stored = settings.settings().orElse(null);
        SplunkLogins.Login login = stored == null ? null : logins.find(stored.credentialReferenceId()).orElse(null);
        SplunkConnectionLog.Entry test = login == null ? null : currentTest(login).orElse(null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("url", stored == null ? "" : "https://" + stored.host() + ":" + stored.port());
        body.put("enabled", stored != null && stored.enabled());
        body.put("userName", stored == null ? "" : stored.userName());
        body.put("index", stored == null ? DEFAULT_INDEX : stored.cpIndex());
        body.put("sourceType", stored == null ? DEFAULT_SOURCE_TYPE : stored.cpSourceType());
        body.put("tokenSetAt", login == null ? null : login.setAt().toString());
        body.put("state", state(stored, login, test));
        Map<String, Object> lastTest = null;
        if (test != null) {
            lastTest = new LinkedHashMap<>(result(test.event()));
            lastTest.put("at", test.at().toString());
        }
        body.put("lastTest", lastTest);
        List<Map<String, Object>> accepted = new ArrayList<>();
        List<Map<String, Object>> pending = new ArrayList<>();
        if (stored != null) {
            for (var entry : certificates.entries(stored.host(), stored.port())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("certificateId", entry.trustEntryId());
                row.put("fingerprintSha256", entry.certificate().fingerprintSha256());
                row.put("subject", entry.certificate().subjectCn());
                row.put("issuer", entry.certificate().issuerCn());
                row.put("notAfter", entry.certificate().notAfter().toString());
                ("ACTIVE".equals(entry.status()) ? accepted : pending).add(row);
            }
        }
        body.put("acceptedCertificates", accepted);
        body.put("pendingCertificates", pending);
        return body;
    }

    /** An empty token keeps the stored one; empty index and source type mean the defaults. */
    synchronized Map<String, Object> save(String actor, String url, String userName, char[] token, String index,
            String sourceType, boolean enabled) {
        char[] secret = null;
        try {
            Endpoint endpoint = endpoint(url);
            String user = userName == null ? "" : userName.strip();
            if (user.isEmpty() || user.length() > 200 || user.chars().anyMatch(Character::isISOControl)) {
                throw new Refusal(400, "USER_NAME_INVALID", "Enter the user name the token belongs to, at most 200 characters.");
            }
            String cpIndex = name(index, DEFAULT_INDEX, "index");
            String cpSourceType = name(sourceType, DEFAULT_SOURCE_TYPE, "source type");
            secret = token(token);
            SplunkSettingsStore.Settings before = settings.settings().orElse(null);
            String reference = before == null ? null : before.credentialReferenceId();
            boolean stored = logins.find(reference).isPresent();
            boolean newToken = secret.length > 0;
            if (enabled && !stored && !newToken) {
                throw new Refusal(400, "TOKEN_REQUIRED", "Enter the token before switching the connection on.");
            }
            boolean changed = newToken || before == null || !before.host().equals(endpoint.host())
                    || before.port() != endpoint.port() || !before.userName().equals(user);
            String linked = newToken ? logins.save(actor, reference, user, secret) : stored ? reference : null;
            settings.save(actor, new SplunkSettingsStore.Settings(endpoint.host(), endpoint.port(), enabled, user, cpIndex,
                    cpSourceType, linked));
            if (changed) log.record(actor, Event.CONNECTION_CHANGED);
            return view();
        } finally {
            if (token != null) Arrays.fill(token, '\0');
            if (secret != null) Arrays.fill(secret, '\0');
        }
    }

    /** One {@code GET} that names the token's own user. */
    synchronized Map<String, Object> test(String actor) {
        SplunkConnection.Answer answer;
        try {
            answer = connection.sendEvenWhenOff(actor, TEST_PATH, null, TEST_DEADLINE, TEST_MAX_BYTES);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Refusal(503, "TEST_INTERRUPTED", "The test was interrupted; try again.");
        }
        Event event = switch (answer.status()) {
            case NOT_SET_UP -> throw new Refusal(409, "NOT_SET_UP", "Save the address, user name and token first.");
            case TOKEN_UNREADABLE -> throw new Refusal(409, "TOKEN_UNREADABLE",
                    "The stored token could not be read; enter it again.");
            case OFF -> throw new IllegalStateException("the test is sent even when the connection is off");
            case ANSWERED -> answered(answer);
            case LOGIN_REFUSED -> Event.LOGIN_REFUSED;
            case CERTIFICATE_NOT_ACCEPTED -> Event.CERTIFICATE_NOT_ACCEPTED;
            case CERTIFICATE_CHANGED -> Event.CERTIFICATE_CHANGED;
            case TLS_REFUSED -> Event.TLS_REFUSED;
            case UNREACHABLE -> Event.UNREACHABLE;
        };
        // The connection records a refusal itself, so that every sender is held back by it.
        if (event != Event.LOGIN_REFUSED) log.record(actor, event);
        Map<String, Object> test = new LinkedHashMap<>(result(event));
        test.put("sent", answer.sent());
        Map<String, Object> body = view();
        body.put("test", test);
        return body;
    }

    synchronized Map<String, Object> accept(String actor, String certificateId) {
        SplunkSettingsStore.Settings stored = settings.settings().orElse(null);
        if (stored == null || certificateId == null || certificateId.isBlank()
                || !certificates.accept(stored.host(), stored.port(), certificateId.strip(), actor)) {
            throw new Refusal(409, "CERTIFICATE_NOT_PENDING", "That certificate is no longer waiting for acceptance.");
        }
        log.record(actor, Event.CONNECTION_CHANGED);
        return view();
    }

    /**
     * Working only for a 200 JSON answer that names a user; the answer's shape is not proven on a real server, so anything
     * else is an unexpected answer. The user name is only compared, never returned.
     */
    private Event answered(SplunkConnection.Answer answer) {
        byte[] body = answer.body();
        try {
            if (answer.httpStatus() == 403) return Event.NO_PERMISSION;
            if (answer.httpStatus() != 200 || !answer.json() || answer.truncated()) return Event.UNEXPECTED_ANSWER;
            JsonNode root = MAPPER.readTree(body);
            JsonNode user = root == null ? null : root.path("entry").path(0).path("content").path("username");
            if (user == null || !user.isTextual() || user.asText().isBlank()) return Event.UNEXPECTED_ANSWER;
            String entered = settings.settings().map(SplunkSettingsStore.Settings::userName).orElse("");
            return user.asText().equals(entered) ? Event.WORKING : Event.WORKING_OTHER_USER;
        } catch (IOException unreadable) {
            return Event.UNEXPECTED_ANSWER;
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    /** {@code result}, and for a working connection whether the answering user is the one entered. */
    private static Map<String, Object> result(Event event) {
        Map<String, Object> result = new LinkedHashMap<>();
        boolean working = event == Event.WORKING || event == Event.WORKING_OTHER_USER;
        result.put("result", working ? Event.WORKING.name() : event.name());
        result.put("userMatches", working ? event == Event.WORKING : null);
        return result;
    }

    /** The last test, unless the address, token, user or accepted certificate changed after it. */
    private Optional<SplunkConnectionLog.Entry> currentTest(SplunkLogins.Login login) {
        Instant tokenSet = login.setAt();
        return log.latest().filter(e -> e.event() != Event.CONNECTION_CHANGED && !tokenSet.isAfter(e.at()));
    }

    /** UNKNOWN is never shown as working: no current test is NOT_TESTED. */
    private static String state(SplunkSettingsStore.Settings stored, SplunkLogins.Login login, SplunkConnectionLog.Entry test) {
        if (stored == null || login == null) return "NOT_SET_UP";
        if (!stored.enabled()) return "OFF";
        if (test == null) return "NOT_TESTED";
        return test.event() == Event.WORKING || test.event() == Event.WORKING_OTHER_USER ? "WORKING" : "FAILING";
    }

    /** {@code https://host[:port]}; a pasted path, query or fragment is cut, and a bare host means https. */
    static Endpoint endpoint(String url) {
        String text = url == null ? "" : url.strip();
        if (!text.contains("://")) text = "https://" + text;
        Refusal refusal = new Refusal(400, "URL_INVALID",
                "Enter the Splunk address as https://server or https://server:port (the management port, 8089).");
        int scheme = text.indexOf("://");
        if (!text.substring(0, scheme).equalsIgnoreCase("https")) throw refusal;
        String authority = text.substring(scheme + 3).split("[/?#]", 2)[0];
        URI parsed;
        try {
            parsed = new URI("https://" + authority).parseServerAuthority();
        } catch (URISyntaxException invalid) {
            throw refusal;
        }
        int port = parsed.getPort() == -1 ? DEFAULT_PORT : parsed.getPort();
        if (parsed.getUserInfo() != null || parsed.getHost() == null || !HOST.matcher(parsed.getHost()).matches()
                || port < 1 || port > 65535) {
            throw refusal;
        }
        return new Endpoint(parsed.getHost().toLowerCase(Locale.ROOT), port);
    }

    private static String name(String value, String fallback, String what) {
        String text = value == null ? "" : value.strip();
        if (text.isEmpty()) return fallback;
        if (!NAME.matcher(text).matches()) {
            throw new Refusal(400, "NAME_INVALID", "The " + what
                    + " is a plain name: letters, digits, _ - : and . only, at most 128 characters.");
        }
        return text;
    }

    /**
     * A copy of the token without the white space a paste carries at either end; empty when none was entered. Only visible
     * ASCII characters can be sent in a header.
     */
    private static char[] token(char[] entered) {
        if (entered == null) return new char[0];
        int from = 0;
        int to = entered.length;
        while (from < to && Character.isWhitespace(entered[from])) from++;
        while (to > from && Character.isWhitespace(entered[to - 1])) to--;
        if (to - from > MAX_TOKEN_LENGTH) {
            throw new Refusal(400, "TOKEN_INVALID", "A token holds at most 8,192 characters.");
        }
        for (int i = from; i < to; i++) {
            if (entered[i] < 0x21 || entered[i] > 0x7e) {
                throw new Refusal(400, "TOKEN_INVALID", "A token holds no spaces, line breaks or special characters.");
            }
        }
        return Arrays.copyOfRange(entered, from, to);
    }
}
