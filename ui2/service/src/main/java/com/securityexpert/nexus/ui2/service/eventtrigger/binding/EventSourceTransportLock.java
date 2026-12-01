package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.BindingProfile;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.EnrolledEventSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.SecurityGrade;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;

/**
 * Per-source anti-downgrade, Cisco ASA {@code permit-hostdown} safety gate, and dual-pin
 * SHA-256 client certificate verification ({@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md}
 * Q2; {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §§2.4, 4.3, 4.6).
 *
 * <p>Fail-closed order of enforcement:</p>
 * <ol>
 *   <li>Unconditional rejection of plain TCP ({@link Transport#TCP_PLAIN_REJECTED}, RFC 6587 Historic).</li>
 *   <li>Exact {@code requiredTransport} anti-downgrade lock ({@link Reason#TRANSPORT_DOWNGRADE_REFUSED}).</li>
 *   <li>Hard Cisco ASA availability prohibition for direct {@code TLS_MUTUAL} / {@code TLS_SERVER_ONLY}
 *       without verified {@code logging permit-hostdown} ({@link Reason#ASA_PERMIT_HOSTDOWN_UNVERIFIED}).</li>
 *   <li>Profile-to-transport compatibility verification ({@link Reason#PROFILE_TRANSPORT_INCOMPATIBLE}).</li>
 *   <li>Constant-time dual-pin SHA-256 client certificate verification for {@code TLS_MUTUAL}, honoring
 *       {@code certNextValidUntil} expiry.</li>
 * </ol>
 */
public final class EventSourceTransportLock {

    private final Clock clock;

    public EventSourceTransportLock() {
        this(Clock.systemUTC());
    }

    public EventSourceTransportLock(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Closed decision reason vocabulary for transport and certificate lock evaluation.
     */
    public enum Reason {
        ALLOWED,
        PLAIN_TCP_PROHIBITED,
        TRANSPORT_DOWNGRADE_REFUSED,
        ASA_PERMIT_HOSTDOWN_UNVERIFIED,
        PROFILE_TRANSPORT_INCOMPATIBLE,
        ENROLLMENT_CERT_PIN_INVALID,
        CLIENT_CERT_REQUIRED,
        CLIENT_CERT_INVALID_FORMAT,
        CLIENT_CERT_NEXT_EXPIRED,
        CLIENT_CERT_PIN_MISMATCH,
        RELAY_AUTH_NOT_VERIFIED
    }

    /**
     * Which enrolled SHA-256 pin matched on an admitted {@link Transport#TLS_MUTUAL} connection.
     */
    public enum MatchedPin {
        NONE,
        CURRENT,
        NEXT
    }

    /**
     * Immutable transport lock decision.
     */
    public record Decision(
            boolean allowed,
            Reason reason,
            SecurityGrade securityGrade,
            MatchedPin matchedPin
    ) {
        public Decision {
            Objects.requireNonNull(reason, "reason");
            Objects.requireNonNull(matchedPin, "matchedPin");
        }

        public static Decision allow(SecurityGrade grade, MatchedPin matchedPin) {
            return new Decision(true, Reason.ALLOWED, Objects.requireNonNull(grade, "grade"), matchedPin);
        }

        public static Decision reject(Reason reason) {
            Objects.requireNonNull(reason, "reason");
            if (reason == Reason.ALLOWED) {
                throw new IllegalArgumentException("Rejection reason cannot be ALLOWED");
            }
            return new Decision(false, reason, null, MatchedPin.NONE);
        }
    }

    /**
     * Evaluates transport lock rules using this lock's configured {@link Clock}.
     */
    public Decision evaluate(EnrolledEventSource source, Transport actualTransport, String presentedCertSha256) {
        return evaluate(source, actualTransport, presentedCertSha256, clock.instant(), false);
    }

    /**
     * As {@link #evaluate(EnrolledEventSource, Transport, String)} with the relay HMAC/nonce outcome:
     * {@code relayAuthVerified} must be {@code true} only after the caller verified the request HMAC
     * and nonce for a {@link Transport#RELAY_HTTPS} request.
     */
    public Decision evaluate(
            EnrolledEventSource source,
            Transport actualTransport,
            String presentedCertSha256,
            boolean relayAuthVerified
    ) {
        return evaluate(source, actualTransport, presentedCertSha256, clock.instant(), relayAuthVerified);
    }

    /**
     * Evaluates transport lock rules at an explicit instant {@code now}.
     *
     * @param source              enrolled event source definition
     * @param actualTransport     the ingress transport on which the frame/request actually arrived
     * @param presentedCertSha256 presented client certificate SHA-256 fingerprint (required for {@code TLS_MUTUAL},
     *                            must be exact 64 lowercase hex characters; nullable for non-mTLS transports)
     * @param now                 evaluation instant for {@code certNextValidUntil} expiry checks
     * @return immutable fail-closed {@link Decision}
     */
    public Decision evaluate(
            EnrolledEventSource source,
            Transport actualTransport,
            String presentedCertSha256,
            Instant now
    ) {
        return evaluate(source, actualTransport, presentedCertSha256, now, false);
    }

    /**
     * Full evaluation. {@code relayAuthVerified} is the caller's verified HMAC/nonce outcome; without it a
     * {@link Transport#RELAY_HTTPS} request is rejected (never granted {@code HMAC_STRONG} on assertion alone).
     */
    public Decision evaluate(
            EnrolledEventSource source,
            Transport actualTransport,
            String presentedCertSha256,
            Instant now,
            boolean relayAuthVerified
    ) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(actualTransport, "actualTransport");
        Objects.requireNonNull(now, "now");

        // 1. Plain TCP (RFC 6587 Historic) is unconditionally prohibited.
        if (actualTransport == Transport.TCP_PLAIN_REJECTED
                || source.requiredTransport() == Transport.TCP_PLAIN_REJECTED) {
            return Decision.reject(Reason.PLAIN_TCP_PROHIBITED);
        }

        // 2. Per-source required_transport anti-downgrade lock: exact transport match required.
        if (actualTransport != source.requiredTransport()) {
            return Decision.reject(Reason.TRANSPORT_DOWNGRADE_REFUSED);
        }

        // 3. Hard Cisco ASA safety prohibition (Q2 item 4, §2.4):
        //    Direct ASA TLS_MUTUAL or TLS_SERVER_ONLY is prohibited unless logging permit-hostdown
        //    is verified in stored running-config. Multiplexed relays (Profile B) are exempt because
        //    the relay, not the ASA data plane, holds the TCP/TLS socket to Overwatch.
        if (isCiscoAsa(source.vendor())
                && (actualTransport == Transport.TLS_MUTUAL || actualTransport == Transport.TLS_SERVER_ONLY)
                && source.bindingProfile() != BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER
                && !source.asaPermitHostdownVerified()) {
            return Decision.reject(Reason.ASA_PERMIT_HOSTDOWN_UNVERIFIED);
        }

        // 4. Enforce binding-profile <-> transport compatibility (§4.6).
        if (!isProfileTransportCompatible(source.bindingProfile(), actualTransport)) {
            return Decision.reject(Reason.PROFILE_TRANSPORT_INCOMPATIBLE);
        }

        SecurityGrade grade = EventSourceProfile.securityGradeFor(actualTransport)
                .orElseThrow(() -> new IllegalStateException("No security grade for " + actualTransport));

        // 5. Dual-pin SHA-256 client certificate validation for TLS_MUTUAL.
        if (actualTransport == Transport.TLS_MUTUAL) {
            return verifyDualPinCertificate(source, presentedCertSha256, now, grade);
        }

        if (actualTransport == Transport.RELAY_HTTPS && !relayAuthVerified) {
            return Decision.reject(Reason.RELAY_AUTH_NOT_VERIFIED);
        }

        return Decision.allow(grade, MatchedPin.NONE);
    }

    private static Decision verifyDualPinCertificate(
            EnrolledEventSource source,
            String presentedCertSha256,
            Instant now,
            SecurityGrade grade
    ) {
        if (!EventSourceProfile.isValidLowercaseSha256Hex(source.certSha256Current())) {
            return Decision.reject(Reason.ENROLLMENT_CERT_PIN_INVALID);
        }
        if (presentedCertSha256 == null || presentedCertSha256.isEmpty()) {
            return Decision.reject(Reason.CLIENT_CERT_REQUIRED);
        }
        if (!EventSourceProfile.isValidLowercaseSha256Hex(presentedCertSha256)) {
            return Decision.reject(Reason.CLIENT_CERT_INVALID_FORMAT);
        }

        byte[] presentedBytes = presentedCertSha256.getBytes(StandardCharsets.US_ASCII);
        byte[] currentBytes = source.certSha256Current().getBytes(StandardCharsets.US_ASCII);
        boolean matchesCurrent = MessageDigest.isEqual(presentedBytes, currentBytes);

        boolean nextConfigured = EventSourceProfile.isValidLowercaseSha256Hex(source.certSha256Next());
        boolean matchesNext = false;
        if (nextConfigured) {
            byte[] nextBytes = source.certSha256Next().getBytes(StandardCharsets.US_ASCII);
            matchesNext = MessageDigest.isEqual(presentedBytes, nextBytes);
        }

        if (matchesCurrent) {
            return Decision.allow(grade, MatchedPin.CURRENT);
        }
        if (matchesNext) {
            Instant validUntil = source.certNextValidUntil();
            if (validUntil == null || !now.isAfter(validUntil)) {
                return Decision.allow(grade, MatchedPin.NEXT);
            }
            return Decision.reject(Reason.CLIENT_CERT_NEXT_EXPIRED);
        }
        return Decision.reject(Reason.CLIENT_CERT_PIN_MISMATCH);
    }

    private static boolean isProfileTransportCompatible(BindingProfile profile, Transport transport) {
        return switch (profile) {
            case MTLS_PINNED_1_TO_1 -> transport == Transport.TLS_MUTUAL;
            case MULTIPLEXED_RELAY_OR_MANAGER ->
                    transport == Transport.TLS_MUTUAL || transport == Transport.RELAY_HTTPS;
            case IP_ALLOWLIST_REDUCED_GRADE ->
                    transport == Transport.UDP_LEGACY || transport == Transport.TLS_SERVER_ONLY;
        };
    }

    static boolean isCiscoAsa(String vendor) {
        String normalized = vendor.toLowerCase(Locale.ROOT);
        return normalized.equals("asa")
                || normalized.equals("cisco_asa")
                || normalized.equals("cisco-asa")
                || normalized.equals("cisco asa");
    }
}
