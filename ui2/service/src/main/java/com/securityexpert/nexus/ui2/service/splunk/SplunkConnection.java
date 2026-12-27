package com.securityexpert.nexus.ui2.service.splunk;

import java.time.Duration;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;

/**
 * The stored Splunk connection, and the one place that takes the token out of the credential store and sends it
 * (PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY). The settings card tests it; the rule log query sends through
 * {@link #send}. It lives in no product module, so any module may use it.
 *
 * <p>A token Splunk refused is not sent again until a token is saved again. Requests already under way when the first
 * refusal comes back are not held back.</p>
 */
public final class SplunkConnection {

    /**
     * The certificates of the Splunk endpoint. Several may be accepted: the address can be a load balancer whose servers each
     * show a certificate of their own.
     */
    public interface Certificates {
        List<HttpsCertificateTrustRepository.Entry> entries(String host, int port);

        HttpsCertificateTrustRepository.Acceptance observe(String host, int port,
                HttpsCertificateTrustRepository.Certificate certificate, String actor);

        boolean accept(String host, int port, String pendingId, String actor);
    }

    public enum Status {
        ANSWERED, NOT_SET_UP, OFF, LOGIN_REFUSED, TOKEN_UNREADABLE, CERTIFICATE_NOT_ACCEPTED, CERTIFICATE_CHANGED,
        TLS_REFUSED, UNREACHABLE
    }

    /**
     * {@code ANSWERED}: {@code httpStatus} and the bounded {@code body}. {@code LOGIN_REFUSED} with
     * {@code sent} false: the token was refused before and was not sent.
     */
    public record Answer(Status status, int httpStatus, boolean json, byte[] body, boolean truncated, boolean sent) {
        @Override public String toString() {
            return "Answer[" + status + "]";
        }

        private static Answer unsent(Status status) {
            return new Answer(status, 0, false, new byte[0], false, false);
        }
    }

    private final SplunkSettingsStore settings;
    private final SplunkConnectionLog log;
    private final Certificates certificates;
    private final SplunkLogins logins;
    private final SplunkClient client;

    public SplunkConnection(SplunkSettingsStore settings, SplunkConnectionLog log, Certificates certificates,
            SplunkLogins logins, SplunkClient client) {
        this.settings = settings;
        this.log = log;
        this.certificates = certificates;
        this.logins = logins;
        this.client = client;
    }

    /** Address, switch, user label and the Check Point index and source type; no token. */
    public Optional<SplunkSettingsStore.Settings> settings() {
        return settings.settings();
    }

    /**
     * One request: {@code GET}, or {@code POST} of {@code form} when it is not null. Nothing is sent while the connection is
     * switched off. {@code pathAndQuery} is written by the caller's code, never taken from a browser.
     */
    public Answer send(String actor, String pathAndQuery, byte[] form, Duration deadline, int maxBytes)
            throws InterruptedException {
        Optional<SplunkSettingsStore.Settings> stored = settings.settings();
        if (stored.isPresent() && !stored.get().enabled()) return Answer.unsent(Status.OFF);
        return sendEvenWhenOff(actor, pathAndQuery, form, deadline, maxBytes);
    }

    /** Switched on, with a stored token: a search can be asked. It does not say that Splunk will answer. */
    public boolean ready() {
        return settings.settings().filter(SplunkSettingsStore.Settings::enabled)
                .flatMap(stored -> logins.find(stored.credentialReferenceId())).isPresent();
    }

    /**
     * Removes what this product itself started (a search job), also when the connection was switched off in the meantime.
     * {@code pathAndQuery} is written by the caller's code.
     */
    public Answer delete(String actor, String pathAndQuery, Duration deadline) throws InterruptedException {
        return exchange(actor, (stored, token) -> client.delete(stored.host(), stored.port(), token,
                certificate -> certificates.observe(stored.host(), stored.port(), certificate, actor), pathAndQuery,
                deadline));
    }

    /** For the connection test, which a Security Admin may run before switching the connection on. */
    Answer sendEvenWhenOff(String actor, String pathAndQuery, byte[] form, Duration deadline, int maxBytes)
            throws InterruptedException {
        return exchange(actor, (stored, token) -> client.send(stored.host(), stored.port(), token,
                certificate -> certificates.observe(stored.host(), stored.port(), certificate, actor), pathAndQuery,
                form, deadline, maxBytes));
    }

    private interface Request {
        SplunkClient.Reply send(SplunkSettingsStore.Settings stored, char[] token) throws InterruptedException;
    }

    private Answer exchange(String actor, Request request) throws InterruptedException {
        SplunkSettingsStore.Settings stored = settings.settings().orElse(null);
        SplunkLogins.Login login = stored == null ? null : logins.find(stored.credentialReferenceId()).orElse(null);
        if (login == null) return Answer.unsent(Status.NOT_SET_UP);
        if (log.latestRefusal().filter(at -> !login.setAt().isAfter(at)).isPresent()) {
            return Answer.unsent(Status.LOGIN_REFUSED);
        }
        SplunkClient.Reply reply;
        try {
            reply = logins.use(stored.credentialReferenceId(), token -> request.send(stored, token));
        } catch (RuntimeException unusable) {
            return Answer.unsent(Status.TOKEN_UNREADABLE);
        }
        if (reply.failure() != null) {
            boolean unreached = reply.failure() == SplunkClient.Failure.UNREACHABLE;
            // The handshake failed, so no request byte left; only an unreached address may have had one.
            return new Answer(Status.valueOf(reply.failure().name()), 0, false, new byte[0], false, unreached);
        }
        if (reply.status() == 401) {
            log.record(actor, SplunkConnectionLog.Event.LOGIN_REFUSED);
            return new Answer(Status.LOGIN_REFUSED, 401, false, new byte[0], false, true);
        }
        return new Answer(Status.ANSWERED, reply.status(), reply.json(), reply.body(), reply.truncated(), true);
    }
}
