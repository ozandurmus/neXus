package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;

/**
 * The iControl REST channel the F5 BIG-IP measurement sends its rows over (docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md
 * section 2, gate item 3). A port, not a client: this build ships no implementation, so every worker is wired with
 * {@link #NOT_AVAILABLE} and the measurement job is refused before any contact.
 *
 * <p>Why there is none yet: PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md (RATIFIED) Q4 requires the BIG-IP certificate chain to
 * be validated against the bank CA installed by security_admin, with the certificate naming the endpoint, and the connection
 * refused <b>before</b> F0a sends a credential. The existing HTTPS device client trusts by endpoint pinning (trust on first use),
 * which Q4 rules out, and the bank-CA trust manager is a T2 precondition of the proposal (section 4) that does not exist. An
 * implementation is a later build with its own review.</p>
 *
 * <p>Contract for that implementation:</p>
 * <ul>
 *   <li>{@link #available()} is true only when the bank-CA trust for the target is installed; a TLS failure is
 *       {@link Failure#TLS_REFUSED} and nothing is sent.</li>
 *   <li>{@link #login} sends exactly the F0a literal: {@code POST} of the given path, header {@code Content-Type:
 *       application/json}, body {@code F5BigIpCommandMeasurement.LOGIN_BODY_TEMPLATE} with {@code <USER>} and {@code <SECRET>}
 *       filled in memory from the credential-store reference (kind {@code api_password}).</li>
 *   <li>{@link #get} sends {@code GET} of the path and query byte for byte (no re-encoding of {@code $} or commas) with the
 *       token in {@code X-F5-Auth-Token}.</li>
 *   <li>No redirect is followed, no retry is made, no second connection is opened in parallel to the same endpoint.</li>
 *   <li>The answer body is held in memory, at most {@code maxBytes}; past that the exchange is {@code overCap} and the rest is
 *       not read. Neither the request body, the token, a header nor the answer is logged, written to a job transcript or
 *       stored.</li>
 * </ul>
 */
public interface F5RestChannel {

    /** The management endpoint of one BIG-IP unit (HTTPS, port 443 unless the registration says otherwise). */
    record Target(String host, int port) {
    }

    /** How a request failed before an HTTP answer was read. */
    enum Failure { TIMEOUT, TLS_REFUSED, CHANNEL_FAILED }

    /** The result of one request. */
    sealed interface Exchange {
        /**
         * An HTTP answer: status, the body held in memory (at most the cap; the caller wipes it after projecting), the number of
         * bytes read, and whether more than the cap came.
         */
        record Answered(int status, byte[] body, long bytes, boolean overCap) implements Exchange {
            public Answered {
                body = body == null ? new byte[0] : body;
            }

            /** Never prints the body. */
            @Override public String toString() {
                return "Answered[status=" + status + ", bytes=" + bytes + ", overCap=" + overCap + "]";
            }
        }

        record Failed(Failure failure) implements Exchange {
        }
    }

    /** True only when this worker can reach the target with the bank-CA chain validation of Q4. */
    boolean available();

    /** F0a: the session start; the credential is resolved and filled by the channel, never by the caller. */
    Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes);

    /** A read row: {@code GET} of the path and query, byte for byte, with the run's one token. */
    Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes);

    /** The only channel this build has: not available, sends nothing. */
    F5RestChannel NOT_AVAILABLE = new F5RestChannel() {
        @Override public boolean available() { return false; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            throw new IllegalStateException("F5 REST channel not available: bank-CA trust is not installed");
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes) {
            throw new IllegalStateException("F5 REST channel not available: bank-CA trust is not installed");
        }
    };
}
