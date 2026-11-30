package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.BindingProfile;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.EnrolledEventSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.IdentityOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.SecurityGrade;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Fail-closed sender-identity resolver for policy-change event triggers
 * ({@code AGENTS.md} Identity law; {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md}
 * Q1/Q3; {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §4.6).
 *
 * <p>Constitutional invariants enforced here:</p>
 * <ul>
 *   <li>Presentation identity ({@code host}, {@code dvc}, {@code orig_host}, syslog {@code HOSTNAME},
 *       Check Point {@code Device Name}, Palo Alto {@code device_name}) is never accepted or joined.</li>
 *   <li>All opaque identifiers ({@code opaqueEmitterKey}, {@code serial}, {@code devid}, {@code dg_id},
 *       inventory refs) are compared byte-for-byte with zero case folding, zero whitespace stripping,
 *       zero leading-zero stripping, and zero numeric casting.</li>
 *   <li>Profile A ({@link BindingProfile#MTLS_PINNED_1_TO_1}) binds via pinned mTLS cert without
 *       requiring a payload ID, but fails closed ({@link IdentityOutcome#MISMATCH}) if an allowlisted
 *       payload {@code opaqueTargetId} disagrees byte-for-byte with the pinned entity's opaque ID.</li>
 *   <li>Profile B ({@link BindingProfile#MULTIPLEXED_RELAY_OR_MANAGER}) requires an enrolled
 *       {@code (eventSourceId, opaqueEmitterKey) -> targetRef} mapping or an inventory-proven opaque ID;
 *       absent discriminator yields {@link IdentityOutcome#NOT_EVALUABLE} and multiple matching targets
 *       yield {@link IdentityOutcome#AMBIGUOUS}.</li>
 *   <li>Profile C ({@link BindingProfile#IP_ALLOWLIST_REDUCED_GRADE}) requires an exact 1:1 non-shared
 *       literal peer IP match (shared IP across two enrolled sources -> {@link IdentityOutcome#AMBIGUOUS})
 *       and also enforces payload {@code opaqueTargetId} consistency if present.</li>
 * </ul>
 */
public final class SenderIdentityResolver {

    /**
     * Closed diagnostic reason code for identity resolution outcomes. Never contains raw IPs or raw IDs.
     */
    public enum Reason {
        PROFILE_A_MTLS_PINNED_MATCH,
        PROFILE_A_MTLS_PINNED_WITH_PAYLOAD_ID_MATCH,
        PROFILE_A_TRANSPORT_NOT_AUTHENTICATED,
        PROFILE_A_PINNED_TARGET_MISSING,
        PROFILE_A_PAYLOAD_ID_MISMATCH,
        PROFILE_B_EMITTER_KEY_MATCH,
        PROFILE_B_OPAQUE_ID_MATCH,
        PROFILE_B_COMBINED_MATCH,
        PROFILE_B_TRANSPORT_NOT_AUTHENTICATED,
        PROFILE_B_DISCRIMINATOR_ABSENT,
        PROFILE_B_DISCRIMINATOR_UNMATCHED,
        PROFILE_B_EMITTER_AND_PAYLOAD_CONFLICT,
        PROFILE_B_MULTIPLE_TARGETS,
        PROFILE_C_IP_ALLOWLIST_MATCH,
        PROFILE_C_IP_ALLOWLIST_WITH_PAYLOAD_ID_MATCH,
        PROFILE_C_TRANSPORT_NOT_AUTHENTICATED,
        PROFILE_C_PINNED_TARGET_MISSING,
        PROFILE_C_PEER_IP_MISSING_OR_INVALID,
        PROFILE_C_SHARED_IP_AMBIGUOUS,
        PROFILE_C_PEER_IP_MISMATCH,
        PROFILE_C_PAYLOAD_ID_MISMATCH,
        SOURCE_NOT_ENROLLED
    }

    /**
     * Incoming binding evidence extracted after transport validation.
     *
     * @param transportDecision  decision returned by {@link EventSourceTransportLock}
     * @param opaqueEmitterKey   nullable relay-stamped opaque emitter key (Profile B)
     * @param opaqueTargetId     nullable allowlisted opaque target identifier ({@code serial}, {@code devid},
     *                           {@code dg_id}, {@code uid})
     * @param peerAddress        nullable literal peer IP address string (required for Profile C; never a hostname)
     */
    public record IncomingEvidence(
            EventSourceTransportLock.Decision transportDecision,
            String opaqueEmitterKey,
            String opaqueTargetId,
            String peerAddress
    ) {
        public IncomingEvidence {
            Objects.requireNonNull(transportDecision, "transportDecision");
        }

        /** Redacted: never emits the raw peer address or opaque identifiers (AGENTS.md Raw-evidence law). */
        @Override
        public String toString() {
            return "IncomingEvidence[transportDecision=" + transportDecision
                    + ", opaqueEmitterKey=" + (opaqueEmitterKey == null ? "absent" : "<redacted>")
                    + ", opaqueTargetId=" + (opaqueTargetId == null ? "absent" : "<redacted>")
                    + ", peerAddress=" + (peerAddress == null ? "absent" : "<redacted>") + "]";
        }
    }

    /**
     * Immutable fail-closed identity resolution outcome.
     */
    public record Resolution(
            IdentityOutcome outcome,
            String resolvedTargetRef,
            BindingProfile bindingProfile,
            SecurityGrade securityGrade,
            Reason reason
    ) {
        public Resolution {
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(bindingProfile, "bindingProfile");
            Objects.requireNonNull(reason, "reason");
            if (outcome == IdentityOutcome.MATCH && (resolvedTargetRef == null || resolvedTargetRef.isEmpty())) {
                throw new IllegalArgumentException("MATCH resolution must carry a non-empty resolvedTargetRef");
            }
            if (outcome != IdentityOutcome.MATCH && resolvedTargetRef != null) {
                throw new IllegalArgumentException("Non-MATCH resolution must not carry a resolvedTargetRef");
            }
        }

        public static Resolution match(
                String targetRef,
                BindingProfile profile,
                SecurityGrade grade,
                Reason reason
        ) {
            return new Resolution(
                    IdentityOutcome.MATCH,
                    Objects.requireNonNull(targetRef, "targetRef"),
                    profile,
                    Objects.requireNonNull(grade, "grade"),
                    reason
            );
        }

        public static Resolution failed(
                IdentityOutcome outcome,
                BindingProfile profile,
                SecurityGrade grade,
                Reason reason
        ) {
            if (outcome == IdentityOutcome.MATCH) {
                throw new IllegalArgumentException("Use match(...) for MATCH outcome");
            }
            return new Resolution(outcome, null, profile, grade, reason);
        }
    }

    /**
     * Composite key for source-scoped opaque mappings (exact byte-for-byte String semantics).
     */
    private record ScopedKey(String eventSourceId, String opaqueKey) {
    }

    /**
     * Immutable directory of enrolled sources, emitter-key mappings, and inventory-proven opaque IDs.
     */
    public static final class IdentityDirectory {

        private final Map<String, EnrolledEventSource> enrolledSources;
        private final Map<ScopedKey, Set<String>> emitterKeyToTargets;
        private final Map<ScopedKey, Set<String>> scopedOpaqueIdToTargets;
        private final Map<String, Set<String>> targetRefToOpaqueIds;
        private final Map<ScopedKey, Set<String>> scopedTargetRefToOpaqueIds;
        private final Map<String, Set<String>> canonicalIpToSourceIds;

        private IdentityDirectory(Builder builder) {
            this.enrolledSources = Map.copyOf(builder.enrolledSources);
            this.emitterKeyToTargets = deepFreeze(builder.emitterKeyToTargets);
            this.scopedOpaqueIdToTargets = deepFreeze(builder.scopedOpaqueIdToTargets);
            this.scopedTargetRefToOpaqueIds = deepFreeze(builder.scopedTargetRefToOpaqueIds);
            this.targetRefToOpaqueIds = deepFreeze(builder.targetRefToOpaqueIds);

            Map<String, Set<String>> ipToSources = new HashMap<>();
            for (EnrolledEventSource src : builder.enrolledSources.values()) {
                if (src.allowedPeerAddress() != null && !src.allowedPeerAddress().isEmpty()) {
                    String canonical = canonicalizeLiteralIp(src.allowedPeerAddress());
                    if (canonical != null) {
                        ipToSources.computeIfAbsent(canonical, k -> new LinkedHashSet<>()).add(src.eventSourceId());
                    }
                }
            }
            this.canonicalIpToSourceIds = deepFreeze(ipToSources);
        }

        public static Builder builder() {
            return new Builder();
        }

        public static final class Builder {
            private final Map<String, EnrolledEventSource> enrolledSources = new LinkedHashMap<>();
            private final Map<ScopedKey, Set<String>> emitterKeyToTargets = new HashMap<>();
            private final Map<ScopedKey, Set<String>> scopedOpaqueIdToTargets = new HashMap<>();
            private final Map<String, Set<String>> targetRefToOpaqueIds = new HashMap<>();
            private final Map<ScopedKey, Set<String>> scopedTargetRefToOpaqueIds = new HashMap<>();

            private Builder() {
            }

            /** Registers an enrolled event source (used for Profile C shared-IP ambiguity detection). */
            public Builder addEnrolledSource(EnrolledEventSource source) {
                Objects.requireNonNull(source, "source");
                enrolledSources.put(source.eventSourceId(), source);
                return this;
            }

            /** Enrolls a Profile B {@code (eventSourceId, opaqueEmitterKey) -> targetRef} mapping. */
            public Builder bindEmitterKey(String eventSourceId, String opaqueEmitterKey, String targetRef) {
                requireNonEmpty(eventSourceId, "eventSourceId");
                requireNonEmpty(opaqueEmitterKey, "opaqueEmitterKey");
                requireNonEmpty(targetRef, "targetRef");
                emitterKeyToTargets
                        .computeIfAbsent(new ScopedKey(eventSourceId, opaqueEmitterKey), k -> new LinkedHashSet<>())
                        .add(targetRef);
                return this;
            }

            /**
             * Registers a source-scoped opaque ID (e.g. Panorama {@code (sourceId, dg_id) -> containerRef}
             * or FortiManager {@code (fmgSourceId, dev_oid) -> deviceId}) and records the reverse association
             * for Profile A/C conflict checks.
             */
            public Builder bindScopedOpaqueId(String eventSourceId, String opaqueTargetId, String targetRef) {
                requireNonEmpty(eventSourceId, "eventSourceId");
                requireNonEmpty(opaqueTargetId, "opaqueTargetId");
                requireNonEmpty(targetRef, "targetRef");
                scopedOpaqueIdToTargets
                        .computeIfAbsent(new ScopedKey(eventSourceId, opaqueTargetId), k -> new LinkedHashSet<>())
                        .add(targetRef);
                // Reverse association stays scoped to this source so another source's ID is never accepted.
                scopedTargetRefToOpaqueIds
                        .computeIfAbsent(new ScopedKey(eventSourceId, targetRef), k -> new LinkedHashSet<>())
                        .add(opaqueTargetId);
                return this;
            }

            /**
             * Registers an inventory-proven opaque target ID (e.g. exact hardware {@code serial} or
             * proven FortiGate {@code devid}) for {@code targetRef}. Used only to cross-check the payload
             * ID of a pinned Profile A/C entity; it never resolves a Profile B target (those IDs must be
             * bound to their manager/relay scope through {@link #bindScopedOpaqueId}).
             */
            public Builder registerInventoryOpaqueId(String opaqueTargetId, String targetRef) {
                requireNonEmpty(opaqueTargetId, "opaqueTargetId");
                requireNonEmpty(targetRef, "targetRef");
                targetRefToOpaqueIds
                        .computeIfAbsent(targetRef, k -> new LinkedHashSet<>())
                        .add(opaqueTargetId);
                return this;
            }

            public IdentityDirectory build() {
                return new IdentityDirectory(this);
            }
        }

        private static <K> Map<K, Set<String>> deepFreeze(Map<K, Set<String>> source) {
            Map<K, Set<String>> frozen = new HashMap<>(source.size());
            for (Map.Entry<K, Set<String>> entry : source.entrySet()) {
                frozen.put(entry.getKey(), Collections.unmodifiableSet(new LinkedHashSet<>(entry.getValue())));
            }
            return Collections.unmodifiableMap(frozen);
        }
    }

    private final IdentityDirectory directory;

    public SenderIdentityResolver(IdentityDirectory directory) {
        this.directory = Objects.requireNonNull(directory, "directory");
    }

    /**
     * Resolves an authenticated event's target entity fail-closed according to {@code source.bindingProfile()}.
     */
    public Resolution resolve(EnrolledEventSource source, IncomingEvidence evidence) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(evidence, "evidence");

        EnrolledEventSource enrolled = directory.enrolledSources.get(source.eventSourceId());
        if (enrolled == null || !enrolled.equals(source)) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    source.bindingProfile(),
                    evidence.transportDecision().securityGrade(),
                    Reason.SOURCE_NOT_ENROLLED
            );
        }

        return switch (source.bindingProfile()) {
            case MTLS_PINNED_1_TO_1 -> resolveProfileA(source, evidence);
            case MULTIPLEXED_RELAY_OR_MANAGER -> resolveProfileB(source, evidence);
            case IP_ALLOWLIST_REDUCED_GRADE -> resolveProfileC(source, evidence);
        };
    }

    private Resolution resolveProfileA(EnrolledEventSource source, IncomingEvidence evidence) {
        EventSourceTransportLock.Decision decision = evidence.transportDecision();
        if (!decision.allowed()
                || decision.securityGrade() != SecurityGrade.MTLS_STRONG
                || !gradeMatchesSource(source, decision)
                || decision.matchedPin() == EventSourceTransportLock.MatchedPin.NONE) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MTLS_PINNED_1_TO_1,
                    decision.securityGrade(),
                    Reason.PROFILE_A_TRANSPORT_NOT_AUTHENTICATED
            );
        }
        String pinnedTargetRef = source.pinnedTargetRef();
        if (pinnedTargetRef == null || pinnedTargetRef.isEmpty()) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MTLS_PINNED_1_TO_1,
                    SecurityGrade.MTLS_STRONG,
                    Reason.PROFILE_A_PINNED_TARGET_MISSING
            );
        }

        String payloadOpaqueId = evidence.opaqueTargetId();
        if (payloadOpaqueId == null) {
            return Resolution.match(
                    pinnedTargetRef,
                    BindingProfile.MTLS_PINNED_1_TO_1,
                    SecurityGrade.MTLS_STRONG,
                    Reason.PROFILE_A_MTLS_PINNED_MATCH
            );
        }

        if (matchesPinnedEntityOpaqueId(source, pinnedTargetRef, payloadOpaqueId)) {
            return Resolution.match(
                    pinnedTargetRef,
                    BindingProfile.MTLS_PINNED_1_TO_1,
                    SecurityGrade.MTLS_STRONG,
                    Reason.PROFILE_A_MTLS_PINNED_WITH_PAYLOAD_ID_MATCH
            );
        }
        return Resolution.failed(
                IdentityOutcome.MISMATCH,
                BindingProfile.MTLS_PINNED_1_TO_1,
                SecurityGrade.MTLS_STRONG,
                Reason.PROFILE_A_PAYLOAD_ID_MISMATCH
        );
    }

    private Resolution resolveProfileB(EnrolledEventSource source, IncomingEvidence evidence) {
        EventSourceTransportLock.Decision decision = evidence.transportDecision();
        boolean mtlsWithoutPin = decision.securityGrade() == SecurityGrade.MTLS_STRONG
                && decision.matchedPin() == EventSourceTransportLock.MatchedPin.NONE;
        if (!decision.allowed()
                || (decision.securityGrade() != SecurityGrade.MTLS_STRONG
                && decision.securityGrade() != SecurityGrade.HMAC_STRONG)
                || !gradeMatchesSource(source, decision)
                || mtlsWithoutPin) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    decision.securityGrade(),
                    Reason.PROFILE_B_TRANSPORT_NOT_AUTHENTICATED
            );
        }

        SecurityGrade grade = decision.securityGrade();
        String emitterKey = evidence.opaqueEmitterKey();
        String payloadOpaqueId = evidence.opaqueTargetId();
        boolean hasEmitterKey = emitterKey != null && !emitterKey.isEmpty();
        boolean hasPayloadOpaqueId = payloadOpaqueId != null && !payloadOpaqueId.isEmpty();

        if (!hasEmitterKey && !hasPayloadOpaqueId) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    grade,
                    Reason.PROFILE_B_DISCRIMINATOR_ABSENT
            );
        }

        Set<String> emitterTargets = hasEmitterKey
                ? directory.emitterKeyToTargets.getOrDefault(
                        new ScopedKey(source.eventSourceId(), emitterKey), Set.of())
                : Set.of();
        Set<String> opaqueIdTargets = hasPayloadOpaqueId
                ? lookupProfileBOpaqueIdTargets(source.eventSourceId(), payloadOpaqueId)
                : Set.of();

        if (emitterTargets.size() > 1 || opaqueIdTargets.size() > 1) {
            return Resolution.failed(
                    IdentityOutcome.AMBIGUOUS,
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    grade,
                    Reason.PROFILE_B_MULTIPLE_TARGETS
            );
        }

        if (hasEmitterKey && hasPayloadOpaqueId) {
            if (emitterTargets.size() == 1 && opaqueIdTargets.size() == 1) {
                String emitterTarget = emitterTargets.iterator().next();
                String idTarget = opaqueIdTargets.iterator().next();
                if (exactOpaqueEquals(emitterTarget, idTarget)) {
                    return Resolution.match(
                            emitterTarget,
                            BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                            grade,
                            Reason.PROFILE_B_COMBINED_MATCH
                    );
                }
                return Resolution.failed(
                        IdentityOutcome.MISMATCH,
                        BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                        grade,
                        Reason.PROFILE_B_EMITTER_AND_PAYLOAD_CONFLICT
                );
            }
            if (emitterTargets.size() == 1) {
                // Emitter key resolved a concrete target, but the payload also asserted an opaque ID
                // that does not match that target -> fail closed as MISMATCH.
                return Resolution.failed(
                        IdentityOutcome.MISMATCH,
                        BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                        grade,
                        Reason.PROFILE_B_EMITTER_AND_PAYLOAD_CONFLICT
                );
            }
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    grade,
                    Reason.PROFILE_B_DISCRIMINATOR_UNMATCHED
            );
        }

        if (hasEmitterKey) {
            if (emitterTargets.size() == 1) {
                return Resolution.match(
                        emitterTargets.iterator().next(),
                        BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                        grade,
                        Reason.PROFILE_B_EMITTER_KEY_MATCH
                );
            }
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    grade,
                    Reason.PROFILE_B_DISCRIMINATOR_UNMATCHED
            );
        }

        // Only payloadOpaqueId was supplied.
        if (opaqueIdTargets.size() == 1) {
            return Resolution.match(
                    opaqueIdTargets.iterator().next(),
                    BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                    grade,
                    Reason.PROFILE_B_OPAQUE_ID_MATCH
            );
        }
        return Resolution.failed(
                IdentityOutcome.NOT_EVALUABLE,
                BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                grade,
                Reason.PROFILE_B_DISCRIMINATOR_UNMATCHED
        );
    }

    private Resolution resolveProfileC(EnrolledEventSource source, IncomingEvidence evidence) {
        EventSourceTransportLock.Decision decision = evidence.transportDecision();
        if (!decision.allowed()
                || decision.securityGrade() != SecurityGrade.REDUCED_IP_ONLY
                || !gradeMatchesSource(source, decision)) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    decision.securityGrade(),
                    Reason.PROFILE_C_TRANSPORT_NOT_AUTHENTICATED
            );
        }

        String pinnedTargetRef = source.pinnedTargetRef();
        if (pinnedTargetRef == null || pinnedTargetRef.isEmpty()) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_PINNED_TARGET_MISSING
            );
        }

        String canonicalAllowed = canonicalizeLiteralIp(source.allowedPeerAddress());
        String canonicalPeer = canonicalizeLiteralIp(evidence.peerAddress());
        if (canonicalAllowed == null || canonicalPeer == null) {
            return Resolution.failed(
                    IdentityOutcome.NOT_EVALUABLE,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_PEER_IP_MISSING_OR_INVALID
            );
        }

        // Reject any IP shared across two or more enrolled sources as AMBIGUOUS (§4.6).
        Set<String> sourcesSharingAllowedIp = directory.canonicalIpToSourceIds.getOrDefault(canonicalAllowed, Set.of());
        Set<String> sourcesSharingPeerIp = directory.canonicalIpToSourceIds.getOrDefault(canonicalPeer, Set.of());
        if (sourcesSharingAllowedIp.size() > 1 || sourcesSharingPeerIp.size() > 1) {
            return Resolution.failed(
                    IdentityOutcome.AMBIGUOUS,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_SHARED_IP_AMBIGUOUS
            );
        }

        if (!exactOpaqueEquals(canonicalAllowed, canonicalPeer)) {
            return Resolution.failed(
                    IdentityOutcome.MISMATCH,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_PEER_IP_MISMATCH
            );
        }

        String payloadOpaqueId = evidence.opaqueTargetId();
        if (payloadOpaqueId == null) {
            return Resolution.match(
                    pinnedTargetRef,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_IP_ALLOWLIST_MATCH
            );
        }

        if (matchesPinnedEntityOpaqueId(source, pinnedTargetRef, payloadOpaqueId)) {
            return Resolution.match(
                    pinnedTargetRef,
                    BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                    SecurityGrade.REDUCED_IP_ONLY,
                    Reason.PROFILE_C_IP_ALLOWLIST_WITH_PAYLOAD_ID_MATCH
            );
        }
        return Resolution.failed(
                IdentityOutcome.MISMATCH,
                BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                SecurityGrade.REDUCED_IP_ONLY,
                Reason.PROFILE_C_PAYLOAD_ID_MISMATCH
        );
    }

    /** The transport decision's grade must be exactly the grade the enrolled source's transport implies. */
    private static boolean gradeMatchesSource(EnrolledEventSource source, EventSourceTransportLock.Decision decision) {
        return source.securityGrade().isPresent() && source.securityGrade().get() == decision.securityGrade();
    }

    /** Profile B opaque IDs resolve only through mappings bound to this source's own scope. */
    private Set<String> lookupProfileBOpaqueIdTargets(String eventSourceId, String payloadOpaqueId) {
        return directory.scopedOpaqueIdToTargets.getOrDefault(
                new ScopedKey(eventSourceId, payloadOpaqueId), Set.of());
    }

    private boolean matchesPinnedEntityOpaqueId(
            EnrolledEventSource source, String pinnedTargetRef, String payloadOpaqueId) {
        if (payloadOpaqueId.isEmpty()) {
            return false;
        }
        Set<String> knownIds = new LinkedHashSet<>(
                directory.targetRefToOpaqueIds.getOrDefault(pinnedTargetRef, Set.of()));
        knownIds.addAll(directory.scopedTargetRefToOpaqueIds.getOrDefault(
                new ScopedKey(source.eventSourceId(), pinnedTargetRef), Set.of()));
        if (!knownIds.isEmpty()) {
            for (String candidate : knownIds) {
                if (exactOpaqueEquals(candidate, payloadOpaqueId)) {
                    return true;
                }
            }
            return false;
        }
        return exactOpaqueEquals(pinnedTargetRef, payloadOpaqueId);
    }

    /**
     * Exact byte-for-byte UTF-8 comparison with zero normalization (AGENTS.md Identity law).
     */
    static boolean exactOpaqueEquals(String left, String right) {
        if (left == null || right == null) {
            return false;
        }
        return Arrays.equals(
                left.getBytes(StandardCharsets.UTF_8),
                right.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Parses a strict numeric IPv4 or IPv6 literal with a local parser and never issues a DNS lookup
     * ({@link InetAddress#getByAddress(byte[])} only wraps bytes). Returns the canonical host-address string
     * or {@code null} if the input is null, empty, or not a numeric IP literal (e.g. a hostname).
     */
    static String canonicalizeLiteralIp(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        byte[] bytes = raw.indexOf(':') >= 0 ? parseIpv6(raw) : parseIpv4(raw);
        if (bytes == null) {
            return null;
        }
        try {
            return InetAddress.getByAddress(bytes).getHostAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /** Strict dotted quad: four decimal octets 0..255, no leading zeros, no other characters. */
    private static byte[] parseIpv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3 || (part.length() > 1 && part.charAt(0) == '0')) {
                return null;
            }
            int v = 0;
            for (int k = 0; k < part.length(); k++) {
                char c = part.charAt(k);
                if (c < '0' || c > '9') {
                    return null;
                }
                v = v * 10 + (c - '0');
            }
            if (v > 255) {
                return null;
            }
            out[i] = (byte) v;
        }
        return out;
    }

    /** Strict RFC 4291 text form: hex groups, at most one "::", optional trailing dotted quad; no zone or brackets. */
    private static byte[] parseIpv6(String s) {
        int dbl = s.indexOf("::");
        if (dbl >= 0 && s.indexOf("::", dbl + 1) >= 0) {
            return null;
        }
        String head = dbl >= 0 ? s.substring(0, dbl) : s;
        String tail = dbl >= 0 ? s.substring(dbl + 2) : "";
        java.util.List<byte[]> headGroups = parseIpv6Groups(head, dbl < 0);
        java.util.List<byte[]> tailGroups = dbl >= 0 ? parseIpv6Groups(tail, true) : java.util.List.of();
        if (headGroups == null || tailGroups == null) {
            return null;
        }
        int total = headGroups.size() + tailGroups.size();
        if (dbl >= 0 ? total > 7 : total != 8) {
            return null;
        }
        byte[] out = new byte[16];
        int pos = 0;
        for (byte[] g : headGroups) {
            out[pos++] = g[0];
            out[pos++] = g[1];
        }
        pos = 16 - tailGroups.size() * 2;
        for (byte[] g : tailGroups) {
            out[pos++] = g[0];
            out[pos++] = g[1];
        }
        return out;
    }

    /** Parses colon-separated groups; an IPv4 tail (only when {@code allowV4Tail}) counts as two groups. */
    private static java.util.List<byte[]> parseIpv6Groups(String part, boolean allowV4Tail) {
        java.util.List<byte[]> groups = new java.util.ArrayList<>();
        if (part.isEmpty()) {
            return groups;
        }
        String[] items = part.split(":", -1);
        for (int i = 0; i < items.length; i++) {
            String item = items[i];
            if (item.isEmpty()) {
                return null;
            }
            if (item.indexOf('.') >= 0) {
                if (!allowV4Tail || i != items.length - 1) {
                    return null;
                }
                byte[] v4 = parseIpv4(item);
                if (v4 == null) {
                    return null;
                }
                groups.add(new byte[] {v4[0], v4[1]});
                groups.add(new byte[] {v4[2], v4[3]});
                continue;
            }
            if (item.length() > 4) {
                return null;
            }
            int v = 0;
            for (int k = 0; k < item.length(); k++) {
                int d = Character.digit(item.charAt(k), 16);
                if (d < 0 || item.charAt(k) > 'f') {
                    return null;
                }
                v = v * 16 + d;
            }
            groups.add(new byte[] {(byte) (v >> 8), (byte) v});
        }
        return groups;
    }

    private static void requireNonEmpty(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isEmpty()) {
            throw new IllegalArgumentException(name + " must not be empty");
        }
    }
}
