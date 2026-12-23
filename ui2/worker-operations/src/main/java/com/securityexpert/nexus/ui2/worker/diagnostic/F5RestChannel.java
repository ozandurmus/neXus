package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;

/**
 * The iControl REST channel the F5 BIG-IP measurement sends its rows over (docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md
 * section 2, gate item 3). The worker is wired with {@link PinnedF5RestChannel}: trust is the endpoint's pinned certificate
 * (PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md, amending 2026-11-14 Q4 for this vendor; bank-CA validation may
 * replace it later). {@link #NOT_AVAILABLE} is the refusing channel.
 *
 * <p>Contract for an implementation:</p>
 * <ul>
 *   <li>{@link #available()} is true only when the channel has a way to prove the endpoint; a changed pinned certificate is
 *       {@link Failure#CERTIFICATE_CHANGED}, any other TLS failure {@link Failure#TLS_REFUSED}, and no request is sent.</li>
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
    enum Failure { TIMEOUT, TLS_REFUSED, CERTIFICATE_CHANGED, CHANNEL_FAILED }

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

    /** True only when this worker can prove the endpoint it talks to (the certificate pin). */
    boolean available();

    /** F0a: the session start; the credential is resolved and filled by the channel, never by the caller. */
    Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes);

    /** A read row: {@code GET} of the path and query, byte for byte, with the run's one token. */
    Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes);

    /** Not available, sends nothing. */
    F5RestChannel NOT_AVAILABLE = new F5RestChannel() {
        @Override public boolean available() { return false; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            throw new IllegalStateException("F5 REST channel not available");
        }

        @Override public Exchange get(Target target, String pathAndQuery, char[] token, Duration timeout, int maxBytes) {
            throw new IllegalStateException("F5 REST channel not available");
        }
    };
}
