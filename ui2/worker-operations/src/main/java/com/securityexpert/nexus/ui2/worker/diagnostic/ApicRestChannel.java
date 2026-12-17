package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.time.Duration;

/**
 * The APIC REST channel the Cisco ACI measurement sends its rows over (docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md
 * section 1, gate items 3 and 7). A port, not a client: this build ships no implementation, so every worker is wired with
 * {@link #NOT_AVAILABLE} and the measurement job is refused before any contact.
 *
 * <p>Why there is none yet: PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md (RATIFIED) Q4 requires the APIC certificate chain to
 * be validated against the bank CA installed by security_admin as the topology-source trust anchor, the certificate naming the
 * endpoint used, and the connection refused <b>before</b> A0a sends the credential; "no TOFU pin". The existing HTTPS device
 * client trusts by endpoint pinning, which Q4 rules out, and the bank-CA trust manager is TS step T2 (proposal section 6 item 2),
 * which is not built. An implementation is a later build with its own review.</p>
 *
 * <p>Contract for that implementation:</p>
 * <ul>
 *   <li>{@link #available()} is true only when the bank-CA trust for the target is installed; a TLS failure is
 *       {@link Failure#TLS_REFUSED} and nothing is sent.</li>
 *   <li>{@link #login} sends exactly A0a: {@code POST} of the given path, body {@code ApicCommandMeasurement.LOGIN_BODY_TEMPLATE}
 *       with {@code <USER>} and {@code <SECRET>} filled in memory from the credential-store reference (kind
 *       {@code api_password}); the credential never appears in a URL, log or record.</li>
 *   <li>{@link #refresh} sends A0c: {@code GET} of the path, no body, the current token as the {@code APIC-cookie}.</li>
 *   <li>{@link #get} sends {@code GET} of the request target byte for byte as given (the caller already put the page number in
 *       and encoded {@code |} and {@code ,}; the channel encodes nothing further) with the token as the {@code APIC-cookie}.</li>
 *   <li>{@link #logout} sends A0b: {@code POST} of the path, body {@code ApicCommandMeasurement.LOGOUT_BODY_TEMPLATE} with
 *       {@code <USER>} filled from the reference, the token as the {@code APIC-cookie}.</li>
 *   <li>No redirect is followed, no retry is made, no second connection is opened in parallel to the same endpoint.</li>
 *   <li>The answer body is held in memory, at most {@code maxBytes}; past that the exchange is {@code overCap} and the rest is
 *       not read. Neither a request body, the token, a header nor the answer is logged, written to a job transcript or stored;
 *       only whether an {@code APIC-cookie} came back is reported.</li>
 * </ul>
 */
public interface ApicRestChannel {

    /** The one registered APIC endpoint of the run (HTTPS, port 443 unless the registration says otherwise). */
    record Target(String host, int port) {
    }

    /** How a request failed before an HTTP answer was read. */
    enum Failure { TIMEOUT, TLS_REFUSED, CHANNEL_FAILED }

    /** The result of one request. */
    sealed interface Exchange {
        /**
         * An HTTP answer: status, the body held in memory (at most the cap; the caller wipes it after projecting), the number of
         * bytes read, whether more than the cap came, and whether the answer set an {@code APIC-cookie} (presence only).
         */
        record Answered(int status, byte[] body, long bytes, boolean overCap, boolean sessionCookiePresent) implements Exchange {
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

    /** A0a: the session start; the credential is resolved and filled by the channel, never by the caller. */
    Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes);

    /** A0c: the session refresh with the current token. */
    Exchange refresh(Target target, String path, char[] token, Duration timeout, int maxBytes);

    /** A read row page: {@code GET} of the request target, byte for byte, with the run's current token. */
    Exchange get(Target target, String requestTarget, char[] token, Duration timeout, int maxBytes);

    /** A0b: the session end; the user name is filled by the channel from the reference. */
    Exchange logout(Target target, String path, String credentialReferenceId, char[] token, Duration timeout, int maxBytes);

    /** The only channel this build has: not available, sends nothing. */
    ApicRestChannel NOT_AVAILABLE = new ApicRestChannel() {
        @Override public boolean available() { return false; }

        @Override public Exchange login(Target target, String path, String credentialReferenceId, Duration timeout, int maxBytes) {
            throw new IllegalStateException("APIC REST channel not available: bank-CA trust is not installed");
        }

        @Override public Exchange refresh(Target target, String path, char[] token, Duration timeout, int maxBytes) {
            throw new IllegalStateException("APIC REST channel not available: bank-CA trust is not installed");
        }

        @Override public Exchange get(Target target, String requestTarget, char[] token, Duration timeout, int maxBytes) {
            throw new IllegalStateException("APIC REST channel not available: bank-CA trust is not installed");
        }

        @Override public Exchange logout(Target target, String path, String credentialReferenceId, char[] token, Duration timeout,
                int maxBytes) {
            throw new IllegalStateException("APIC REST channel not available: bank-CA trust is not installed");
        }
    };
}
