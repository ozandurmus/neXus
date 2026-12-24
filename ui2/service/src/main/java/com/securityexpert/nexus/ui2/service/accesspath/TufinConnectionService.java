package com.securityexpert.nexus.ui2.service.accesspath;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinConnectionLog.Event;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

/**
 * The Tufin integration card: URL, login, on/off, the connection test and the certificate a Security Admin accepts before the
 * login is ever sent. No answer holds the user name, the password or the credential reference.
 */
public final class TufinConnectionService {

    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9]([A-Za-z0-9.\\-]{0,251}[A-Za-z0-9])?");

    /** The certificates of the Tufin endpoint. */
    public interface Certificates {
        List<HttpsCertificateTrustRepository.Entry> entries(String host, int port);

        HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                HttpsCertificateTrustRepository.Certificate certificate, String actor);

        boolean accept(String host, int port, String pendingId, String actor);
    }

    record Endpoint(String host, int port) {
    }

    private final AccessPathStore store;
    private final TufinConnectionLog log;
    private final Certificates certificates;
    private final TufinLogins logins;
    private final TufinProbe probe;

    public TufinConnectionService(AccessPathStore store, TufinConnectionLog log, Certificates certificates, TufinLogins logins,
            TufinProbe probe) {
        this.store = store;
        this.log = log;
        this.certificates = certificates;
        this.logins = logins;
        this.probe = probe;
    }

    /** The production test request. */
    public static TufinProbe pinnedProbe() {
        return new PinnedTufinProbe();
    }

    Map<String, Object> view() {
        AccessPathStore.Settings settings = store.settings().orElse(null);
        TufinLogins.Login login = settings == null ? null : logins.find(settings.credentialReferenceId()).orElse(null);
        TufinConnectionLog.Entry test = login == null ? null : currentTest(login).orElse(null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", AccessPathService.SOURCE);
        body.put("url", settings == null ? "" : url(settings.host(), settings.port()));
        body.put("enabled", settings != null && settings.enabled());
        body.put("passwordSetAt", login == null ? null : login.setAt().toString());
        body.put("state", state(settings, login, test));
        body.put("lastTest", test == null ? null : Map.of("result", test.event().name(), "at", test.at().toString()));
        Map<String, Object> accepted = null;
        Map<String, Object> pending = null;
        if (settings != null) {
            for (var entry : certificates.entries(settings.host(), settings.port())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("certificateId", entry.trustEntryId());
                row.put("fingerprintSha256", entry.certificate().fingerprintSha256());
                row.put("subject", entry.certificate().subjectCn());
                row.put("issuer", entry.certificate().issuerCn());
                row.put("notAfter", entry.certificate().notAfter().toString());
                if ("ACTIVE".equals(entry.status())) accepted = row;
                else pending = row;
            }
        }
        body.put("acceptedCertificate", accepted);
        body.put("pendingCertificate", pending);
        return body;
    }

    /** An empty user name and password keep the stored login; the password alone replaces it for the stored user. */
    synchronized Map<String, Object> save(String actor, String url, String username, char[] password, boolean enabled) {
        try {
            Endpoint endpoint = endpoint(url);
            AccessPathStore.Settings before = store.settings().orElse(null);
            String reference = before == null ? null : before.credentialReferenceId();
            boolean stored = logins.find(reference).isPresent();
            String user = username == null || username.isBlank() ? null : username.trim();
            boolean newPassword = password != null && password.length > 0;
            if (user != null && !newPassword) {
                throw new AccessPathService.Refusal(400, "PASSWORD_REQUIRED", "Enter the password for this user name.");
            }
            if (user == null && newPassword && !stored) {
                throw new AccessPathService.Refusal(400, "USERNAME_REQUIRED", "Enter the user name for this password.");
            }
            if (user != null && (user.length() > 200 || user.indexOf(':') >= 0)) {
                throw new AccessPathService.Refusal(400, "USERNAME_INVALID",
                        "A user name holds no colon and at most 200 characters.");
            }
            if (enabled && !stored && !newPassword) {
                throw new AccessPathService.Refusal(400, "LOGIN_REQUIRED",
                        "Enter the user name and password before switching the connection on.");
            }
            String linked = newPassword ? logins.save(actor, reference, user, password) : stored ? reference : null;
            store.saveSettings(actor, endpoint.host(), endpoint.port(), enabled, linked);
            if (reference != null && !reference.equals(linked)) logins.release(actor, reference);
            if (newPassword || before == null || !before.host().equals(endpoint.host()) || before.port() != endpoint.port()) {
                log.record(actor, Event.CONNECTION_CHANGED);
            }
            return view();
        } finally {
            if (password != null) Arrays.fill(password, '\0');
        }
    }

    /**
     * One request with the stored login. A login Tufin refused is not sent a second time until it, or the address, is saved
     * again: repeating it can lock the account.
     */
    synchronized Map<String, Object> test(String actor) {
        AccessPathStore.Settings settings = store.settings().orElse(null);
        TufinLogins.Login login = settings == null ? null : logins.find(settings.credentialReferenceId()).orElse(null);
        if (login == null) {
            throw new AccessPathService.Refusal(409, "NOT_SET_UP", "Save the URL, user name and password first.");
        }
        if (currentTest(login).map(t -> t.event() == Event.LOGIN_REFUSED).orElse(false)) {
            return tested(new TufinProbe.Result(Event.LOGIN_REFUSED, null), false);
        }
        TufinProbe.Result result;
        try {
            result = logins.use(settings.credentialReferenceId(),
                    (user, password) -> probe.devices(settings.host(), settings.port(), user, password,
                            certificate -> certificates.observe(settings.host(), settings.port(), certificate, actor)));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new AccessPathService.Refusal(503, "TEST_INTERRUPTED", "The test was interrupted; try again.");
        } catch (RuntimeException unusable) {
            throw new AccessPathService.Refusal(409, "LOGIN_UNREADABLE",
                    "The stored login could not be read; enter the password again.");
        }
        log.record(actor, result.event());
        return tested(result, true);
    }

    synchronized Map<String, Object> accept(String actor, String certificateId) {
        AccessPathStore.Settings settings = store.settings().orElse(null);
        if (settings == null || certificateId == null || certificateId.isBlank()
                || !certificates.accept(settings.host(), settings.port(), certificateId.trim(), actor)) {
            throw new AccessPathService.Refusal(409, "CERTIFICATE_NOT_PENDING",
                    "That certificate is no longer waiting for acceptance.");
        }
        log.record(actor, Event.CONNECTION_CHANGED);
        return view();
    }

    private Map<String, Object> tested(TufinProbe.Result result, boolean sent) {
        Map<String, Object> test = new LinkedHashMap<>();
        test.put("result", result.event().name());
        test.put("devices", result.devices());
        test.put("sent", sent);
        Map<String, Object> body = view();
        body.put("test", test);
        return body;
    }

    /** The last test, unless the address, login or accepted certificate changed after it. */
    private Optional<TufinConnectionLog.Entry> currentTest(TufinLogins.Login login) {
        Instant passwordSet = login.setAt();
        return log.latest().filter(e -> e.event() != Event.CONNECTION_CHANGED && !passwordSet.isAfter(e.at()));
    }

    /** UNKNOWN is never shown as working: no current test is NOT_TESTED. */
    private static String state(AccessPathStore.Settings settings, TufinLogins.Login login, TufinConnectionLog.Entry test) {
        if (settings == null || login == null) return "NOT_SET_UP";
        if (!settings.enabled()) return "OFF";
        if (test == null) return "NOT_TESTED";
        return test.event() == Event.WORKING ? "WORKING" : "FAILING";
    }

    /** {@code https://host[:port]}; a pasted path, query or fragment is cut, and a bare host means https. */
    static Endpoint endpoint(String url) {
        String text = url == null ? "" : url.trim();
        if (!text.contains("://")) text = "https://" + text;
        AccessPathService.Refusal refusal = new AccessPathService.Refusal(400, "URL_INVALID",
                "Enter the Tufin address as https://server or https://server:port.");
        int scheme = text.indexOf("://");
        if (!text.substring(0, scheme).equalsIgnoreCase("https")) throw refusal;
        String authority = text.substring(scheme + 3).split("[/?#]", 2)[0];
        URI parsed;
        try {
            parsed = new URI("https://" + authority).parseServerAuthority();
        } catch (URISyntaxException invalid) {
            throw refusal;
        }
        int port = parsed.getPort() == -1 ? 443 : parsed.getPort();
        if (parsed.getUserInfo() != null || parsed.getHost() == null || !HOST.matcher(parsed.getHost()).matches()
                || port < 1 || port > 65535) {
            throw refusal;
        }
        return new Endpoint(parsed.getHost().toLowerCase(java.util.Locale.ROOT), port);
    }

    private static String url(String host, int port) {
        return "https://" + host + (port == 443 ? "" : ":" + port);
    }
}
