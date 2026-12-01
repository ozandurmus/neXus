package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable enrollment, transport, security-grade, and identity-outcome models for
 * policy-change event triggers ({@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md}
 * Q1/Q2/Q3/Q8, {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.3, §4.6).
 *
 * <p>All inventory and vendor identifiers carried in these models are treated as opaque tokens
 * ({@code AGENTS.md} Identity law): no normalization, case folding, trimming, or numeric casting
 * is performed.</p>
 */
public final class EventSourceProfile {

    private static final int SHA256_HEX_LENGTH = 64;

    private EventSourceProfile() {
    }

    /**
     * Allowed and prohibited ingress transports for event-trigger sources ({@code Q2}, §4.3).
     */
    public enum Transport {
        /** RFC 5425 mutual TLS ({@code ClientAuth.REQUIRE}) on dedicated TCP 6514. */
        TLS_MUTUAL,
        /** Signed HTTPS webhook POST on 443 (HMAC-SHA256 + nonce). */
        RELAY_HTTPS,
        /** One-way server-only TLS on a dedicated separate listener port (reduced-grade opt-in). */
        TLS_SERVER_ONLY,
        /** RFC 5426 UDP syslog (unauthenticated, spoofable, reduced-grade opt-in). */
        UDP_LEGACY,
        /** RFC 6587 plain TCP (Historic) — unconditionally prohibited. */
        TCP_PLAIN_REJECTED
    }

    /**
     * Explicit per-source sender-binding profile configured by {@code security_admin} (§4.6).
     */
    public enum BindingProfile {
        /** Profile A: 1:1 mTLS client-cert-pinned source bound to one inventory entity. */
        MTLS_PINNED_1_TO_1,
        /** Profile B: multiplexed relay or manager requiring an opaque non-hostname discriminator. */
        MULTIPLEXED_RELAY_OR_MANAGER,
        /** Profile C: reduced-grade 1:1 non-SNAT peer IP allowlist binding. */
        IP_ALLOWLIST_REDUCED_GRADE
    }

    /**
     * Cryptographic / operational security grade of an authenticated event source (§4.6, §4.7).
     */
    public enum SecurityGrade {
        MTLS_STRONG,
        HMAC_STRONG,
        REDUCED_IP_ONLY
    }

    /**
     * Closed fail-closed identity resolution vocabulary ({@code AGENTS.md} Sensitive identity reporting law).
     */
    public enum IdentityOutcome {
        MATCH,
        MISMATCH,
        NOT_EVALUABLE,
        AMBIGUOUS
    }

    /**
     * Immutable enrollment record for one event source.
     *
     * @param eventSourceId              opaque enrolled event source identifier (non-blank)
     * @param vendor                     vendor family token (e.g. {@code checkpoint}, {@code cisco_asa},
     *                                   {@code paloalto}, {@code fortinet})
     * @param bindingProfile             explicit sender-binding profile (A, B, or C)
     * @param requiredTransport          mandatory transport enforced by anti-downgrade lock
     * @param certSha256Current          lowercase 64-hex SHA-256 client cert pin (nullable unless {@code TLS_MUTUAL})
     * @param certSha256Next             optional staged rotation SHA-256 client cert pin (nullable)
     * @param certNextValidUntil         optional expiry instant for {@code certSha256Next} (nullable)
     * @param pinnedTargetRef            nullable opaque inventory ref for Profile A/C (e.g. domain/device ref)
     * @param allowedPeerAddress         nullable literal peer IP address for Profile C 1:1 allowlist
     * @param asaPermitHostdownVerified  whether {@code logging permit-hostdown} is verified in stored running-config
     */
    public record EnrolledEventSource(
            String eventSourceId,
            String vendor,
            BindingProfile bindingProfile,
            Transport requiredTransport,
            String certSha256Current,
            String certSha256Next,
            Instant certNextValidUntil,
            String pinnedTargetRef,
            String allowedPeerAddress,
            boolean asaPermitHostdownVerified
    ) {
        public EnrolledEventSource {
            Objects.requireNonNull(eventSourceId, "eventSourceId");
            if (eventSourceId.isBlank()) {
                throw new IllegalArgumentException("eventSourceId must not be blank");
            }
            Objects.requireNonNull(vendor, "vendor");
            if (vendor.isBlank()) {
                throw new IllegalArgumentException("vendor must not be blank");
            }
            Objects.requireNonNull(bindingProfile, "bindingProfile");
            Objects.requireNonNull(requiredTransport, "requiredTransport");
        }

        /**
         * Derives the security grade implied by {@link #requiredTransport()}, or empty if the
         * transport is prohibited.
         */
        public Optional<SecurityGrade> securityGrade() {
            return securityGradeFor(requiredTransport);
        }

        @Override
        public String toString() {
            // Never echo raw peer addresses or raw certificate pin material in logs/strings
            // (AGENTS.md Sensitive identity reporting law).
            return "EnrolledEventSource["
                    + "eventSourceId=" + eventSourceId
                    + ", vendor=" + vendor
                    + ", bindingProfile=" + bindingProfile
                    + ", requiredTransport=" + requiredTransport
                    + ", certSha256Current=" + (certSha256Current != null ? "[PRESENT]" : "null")
                    + ", certSha256Next=" + (certSha256Next != null ? "[PRESENT]" : "null")
                    + ", certNextValidUntil=" + certNextValidUntil
                    + ", pinnedTargetRef=" + pinnedTargetRef
                    + ", allowedPeerAddress=" + (allowedPeerAddress != null ? "[REDACTED]" : "null")
                    + ", asaPermitHostdownVerified=" + asaPermitHostdownVerified
                    + "]";
        }
    }

    /**
     * Maps an admitted transport to its security grade; returns empty for {@link Transport#TCP_PLAIN_REJECTED}.
     */
    public static Optional<SecurityGrade> securityGradeFor(Transport transport) {
        Objects.requireNonNull(transport, "transport");
        return switch (transport) {
            case TLS_MUTUAL -> Optional.of(SecurityGrade.MTLS_STRONG);
            case RELAY_HTTPS -> Optional.of(SecurityGrade.HMAC_STRONG);
            case TLS_SERVER_ONLY, UDP_LEGACY -> Optional.of(SecurityGrade.REDUCED_IP_ONLY);
            case TCP_PLAIN_REJECTED -> Optional.empty();
        };
    }

    /**
     * Returns {@code true} iff {@code value} is an exact 64-character lowercase hexadecimal SHA-256 string.
     * No case folding, prefix stripping, or whitespace trimming is performed.
     */
    public static boolean isValidLowercaseSha256Hex(String value) {
        if (value == null || value.length() != SHA256_HEX_LENGTH) {
            return false;
        }
        for (int i = 0; i < SHA256_HEX_LENGTH; i++) {
            char c = value.charAt(i);
            boolean digit = c >= '0' && c <= '9';
            boolean lowerHex = c >= 'a' && c <= 'f';
            if (!digit && !lowerHex) {
                return false;
            }
        }
        return true;
    }
}
