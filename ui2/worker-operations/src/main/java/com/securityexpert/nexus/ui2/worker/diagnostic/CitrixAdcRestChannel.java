package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;

/**
 * The NITRO channel the Citrix ADC measurement sends its rows over (docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md
 * section 2, gate item 3). The worker is wired with {@link PinnedCitrixAdcRestChannel}: trust is the endpoint's pinned
 * certificate (PO_DECISION_RECORD_2026_12_23_CITRIX_ADC_CERTIFICATE_PINNING.md). {@link #NOT_AVAILABLE} is the refusing channel.
 *
 * <p>Contract for an implementation:</p>
 * <ul>
 *   <li>{@link #available()} is true only when the channel has a way to prove the endpoint; a changed pinned certificate is
 *       {@link Failure#CERTIFICATE_CHANGED}, any other TLS failure {@link Failure#TLS_REFUSED}, and no request is sent.</li>
 *   <li>{@link #login} sends exactly the N0a literal: {@code POST} of the given path, header {@code Content-Type:
 *       application/json}, body {@code CitrixAdcCommandMeasurement.LOGIN_BODY_TEMPLATE} with {@code <USER>} and
 *       {@code <SECRET>} filled in memory from the credential-store reference (kind {@code api_password}).</li>
 *   <li>{@link #get} sends {@code GET} of the path and query byte for byte, {@link #logout} {@code POST} of the given path with
 *       the body {@code CitrixAdcCommandMeasurement.LOGOUT_BODY}; both carry the session in the {@code Cookie} header.</li>
 *   <li>No redirect is followed, no retry is made, no second connection is opened in parallel to the same endpoint.</li>
 *   <li>The answer body is held in memory, at most {@code maxBytes}; past that the exchange is {@code overCap} and the rest is
 *       not read. Neither the request body, the cookie, a header nor the answer is logged, written to a job transcript or
 *       stored.</li>
 * </ul>
 */
public interface CitrixAdcRestChannel {

    /** The management endpoint of one unit (HTTPS, port 443 unless the registration says otherwise). */
    record Target(String host, int port) {
    }

    /** How a request failed before an HTTP answer was read. */
    enum Failure { TIMEOUT, TLS_REFUSED, CERTIFICATE_CHANGED, CHANNEL_FAILED }

    /** The result of one request. */
    sealed interface Exchange {
        /**
         * An HTTP answer: status, the body held in memory (at most the cap; the caller wipes it after projecting), the number of
         * bytes read, whether more than the cap came, and, for the login only, the session the answer gave
         * ({@link CitrixAdcLoginSession}; the caller wipes its value after the run).
         */
        record Answered(int status, byte[] body, long bytes, boolean overCap, CitrixAdcLoginSession session) implements Exchange {
            public Answered {
                body = body == null ? new byte[0] : body;
                session = session == null ? CitrixAdcLoginSession.none() : session;
            }

            /** The session value of either form, sent later in the {@code Cookie} header; {@code null} when there is none. */
            public char[] sessionCookie() {
                return session.value();
            }

            /** Never prints the body or the session. */
            @Override public String toString() {
                return "Answered[status=" + status + ", bytes=" + bytes + ", overCap=" + overCap + "]";
            }
        }

        record Failed(Failure failure) implements Exchange {
        }
    }

    /** True only when this worker can prove the endpoint it talks to (the certificate pin). */
    boolean available();

    /** N0a: the session start; the credential is resolved and filled by the channel, never by the caller. */
    Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes);

    /** A read row: {@code GET} of the path and query, byte for byte, with the run's one session cookie. */
    Exchange get(Target target, String pathAndQuery, char[] sessionCookie, Duration timeout, int maxBytes);

    /** N0b: the session end. */
    Exchange logout(Target target, String path, char[] sessionCookie, Duration timeout, int maxBytes);

    /** Not available, sends nothing. */
    CitrixAdcRestChannel NOT_AVAILABLE = new CitrixAdcRestChannel() {
        @Override public boolean available() { return false; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            throw new IllegalStateException("Citrix ADC REST channel not available");
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] sessionCookie, Duration timeout, int maxBytes) {
            throw new IllegalStateException("Citrix ADC REST channel not available");
        }

        @Override public Exchange logout(Target target, String path, char[] sessionCookie, Duration timeout, int maxBytes) {
            throw new IllegalStateException("Citrix ADC REST channel not available");
        }
    };
}
