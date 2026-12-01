package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.BindingProfile;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.EnrolledEventSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.SecurityGrade;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.MatchedPin;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.Reason;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventSourceTransportLockTest {

    private static final Instant BASE_TIME = Instant.parse("2026-11-27T10:00:00Z");
    private static final String CERT_CURRENT = "a".repeat(64);
    private static final String CERT_NEXT = "b".repeat(64);
    private static final String CERT_OTHER = "c".repeat(64);

    private final EventSourceTransportLock lock =
            new EventSourceTransportLock(Clock.fixed(BASE_TIME, ZoneOffset.UTC));

    @Test
    void rejectsPlainTcpUnconditionallyOnArrivalAndEnrollment() {
        EnrolledEventSource mtlsSource = new EnrolledEventSource(
                "src-cp-01", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, null, null, "dom-alpha-01", null, false);

        Decision arrivingPlainTcp = lock.evaluate(mtlsSource, Transport.TCP_PLAIN_REJECTED, CERT_CURRENT);
        assertFalse(arrivingPlainTcp.allowed());
        assertEquals(Reason.PLAIN_TCP_PROHIBITED, arrivingPlainTcp.reason());
        assertNull(arrivingPlainTcp.securityGrade());
        assertEquals(MatchedPin.NONE, arrivingPlainTcp.matchedPin());

        EnrolledEventSource misconfiguredPlainSource = new EnrolledEventSource(
                "src-legacy-tcp", "fortinet", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.TCP_PLAIN_REJECTED, null, null, null, "dev-fgt-01", "192.0.2.10", false);

        Decision enrolledPlainTcp = lock.evaluate(misconfiguredPlainSource, Transport.TCP_PLAIN_REJECTED, null);
        assertFalse(enrolledPlainTcp.allowed());
        assertEquals(Reason.PLAIN_TCP_PROHIBITED, enrolledPlainTcp.reason());
    }

    @Test
    void refusesAnyTransportDowngradeOrMismatch() {
        EnrolledEventSource mtlsSource = new EnrolledEventSource(
                "src-cp-01", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, null, null, "dom-alpha-01", null, false);

        for (Transport wrongTransport : new Transport[] {
                Transport.TLS_SERVER_ONLY, Transport.UDP_LEGACY, Transport.RELAY_HTTPS
        }) {
            Decision decision = lock.evaluate(mtlsSource, wrongTransport, CERT_CURRENT);
            assertFalse(decision.allowed(), "Expected downgrade refusal for " + wrongTransport);
            assertEquals(Reason.TRANSPORT_DOWNGRADE_REFUSED, decision.reason());
        }

        EnrolledEventSource webhookSource = new EnrolledEventSource(
                "src-splunk-01", "checkpoint", BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                Transport.RELAY_HTTPS, null, null, null, null, null, false);

        Decision webhookOverMtls = lock.evaluate(webhookSource, Transport.TLS_MUTUAL, CERT_CURRENT);
        assertFalse(webhookOverMtls.allowed());
        assertEquals(Reason.TRANSPORT_DOWNGRADE_REFUSED, webhookOverMtls.reason());

        Decision webhookUnverified = lock.evaluate(webhookSource, Transport.RELAY_HTTPS, null);
        assertFalse(webhookUnverified.allowed());
        assertEquals(Reason.RELAY_AUTH_NOT_VERIFIED, webhookUnverified.reason());

        Decision webhookAllowed = lock.evaluate(webhookSource, Transport.RELAY_HTTPS, null, true);
        assertTrue(webhookAllowed.allowed());
        assertEquals(Reason.ALLOWED, webhookAllowed.reason());
        assertEquals(SecurityGrade.HMAC_STRONG, webhookAllowed.securityGrade());
        assertEquals(MatchedPin.NONE, webhookAllowed.matchedPin());
    }

    @Test
    void blocksDirectCiscoAsaTlsWithoutPermitHostdownVerification() {
        EnrolledEventSource directAsaMtlsUnverified = new EnrolledEventSource(
                "src-asa-01", "cisco_asa", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, null, null, "dev-asa-01", null, false);

        Decision mtlsBlocked = lock.evaluate(directAsaMtlsUnverified, Transport.TLS_MUTUAL, CERT_CURRENT);
        assertFalse(mtlsBlocked.allowed());
        assertEquals(Reason.ASA_PERMIT_HOSTDOWN_UNVERIFIED, mtlsBlocked.reason());

        EnrolledEventSource directAsaServerOnlyUnverified = new EnrolledEventSource(
                "src-asa-02", "ASA", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.TLS_SERVER_ONLY, null, null, null, "dev-asa-02", "192.0.2.20", false);

        Decision serverOnlyBlocked = lock.evaluate(directAsaServerOnlyUnverified, Transport.TLS_SERVER_ONLY, null);
        assertFalse(serverOnlyBlocked.allowed());
        assertEquals(Reason.ASA_PERMIT_HOSTDOWN_UNVERIFIED, serverOnlyBlocked.reason());
    }

    @Test
    void allowsCiscoAsaWhenPermitHostdownVerifiedOrViaRelayOrUdp() {
        EnrolledEventSource directAsaMtlsVerified = new EnrolledEventSource(
                "src-asa-01", "cisco_asa", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, null, null, "dev-asa-01", null, true);
        Decision verifiedMtls = lock.evaluate(directAsaMtlsVerified, Transport.TLS_MUTUAL, CERT_CURRENT);
        assertTrue(verifiedMtls.allowed());
        assertEquals(SecurityGrade.MTLS_STRONG, verifiedMtls.securityGrade());
        assertEquals(MatchedPin.CURRENT, verifiedMtls.matchedPin());

        EnrolledEventSource directAsaServerOnlyVerified = new EnrolledEventSource(
                "src-asa-02", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.TLS_SERVER_ONLY, null, null, null, "dev-asa-02", "192.0.2.20", true);
        Decision verifiedServerOnly = lock.evaluate(directAsaServerOnlyVerified, Transport.TLS_SERVER_ONLY, null);
        assertTrue(verifiedServerOnly.allowed());
        assertEquals(SecurityGrade.REDUCED_IP_ONLY, verifiedServerOnly.securityGrade());

        // Relay exception: Profile B multiplexed relay carrying ASA logs is not direct ASA TCP/TLS.
        EnrolledEventSource relayAsaSource = new EnrolledEventSource(
                "src-relay-asa", "cisco_asa", BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                Transport.TLS_MUTUAL, CERT_CURRENT, null, null, null, null, false);
        Decision relayAllowed = lock.evaluate(relayAsaSource, Transport.TLS_MUTUAL, CERT_CURRENT);
        assertTrue(relayAllowed.allowed());
        assertEquals(SecurityGrade.MTLS_STRONG, relayAllowed.securityGrade());
        assertEquals(MatchedPin.CURRENT, relayAllowed.matchedPin());

        // Direct ASA UDP does not trigger the TCP permit-hostdown data-plane stall hazard.
        EnrolledEventSource directAsaUdp = new EnrolledEventSource(
                "src-asa-udp", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-03", "192.0.2.21", false);
        Decision udpAllowed = lock.evaluate(directAsaUdp, Transport.UDP_LEGACY, null);
        assertTrue(udpAllowed.allowed());
        assertEquals(SecurityGrade.REDUCED_IP_ONLY, udpAllowed.securityGrade());
    }

    @Test
    void enforcesDualPinRotationValidityWindowAndExactLowercaseHex() {
        Instant validUntil = BASE_TIME.plusSeconds(3600);
        EnrolledEventSource rotatingSource = new EnrolledEventSource(
                "src-cp-rot", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, CERT_NEXT, validUntil, "dom-alpha-01", null, false);

        // Current pin matches.
        Decision currentOk = lock.evaluate(rotatingSource, Transport.TLS_MUTUAL, CERT_CURRENT, BASE_TIME);
        assertTrue(currentOk.allowed());
        assertEquals(MatchedPin.CURRENT, currentOk.matchedPin());
        assertEquals(SecurityGrade.MTLS_STRONG, currentOk.securityGrade());

        // Next pin matches before and at exact validUntil boundary.
        Decision nextBeforeExpiry = lock.evaluate(rotatingSource, Transport.TLS_MUTUAL, CERT_NEXT, BASE_TIME);
        assertTrue(nextBeforeExpiry.allowed());
        assertEquals(MatchedPin.NEXT, nextBeforeExpiry.matchedPin());

        Decision nextAtBoundary = lock.evaluate(rotatingSource, Transport.TLS_MUTUAL, CERT_NEXT, validUntil);
        assertTrue(nextAtBoundary.allowed());
        assertEquals(MatchedPin.NEXT, nextAtBoundary.matchedPin());

        // Next pin rejected 1 nanosecond after validUntil.
        Decision nextExpired = lock.evaluate(
                rotatingSource, Transport.TLS_MUTUAL, CERT_NEXT, validUntil.plusNanos(1));
        assertFalse(nextExpired.allowed());
        assertEquals(Reason.CLIENT_CERT_NEXT_EXPIRED, nextExpired.reason());

        // Current pin continues to work even after next pin expires.
        Decision currentStillOk = lock.evaluate(
                rotatingSource, Transport.TLS_MUTUAL, CERT_CURRENT, validUntil.plusSeconds(60));
        assertTrue(currentStillOk.allowed());
        assertEquals(MatchedPin.CURRENT, currentStillOk.matchedPin());

        // Next pin with null certNextValidUntil stays valid indefinitely until removed/promoted.
        EnrolledEventSource openEndedNext = new EnrolledEventSource(
                "src-cp-open", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_CURRENT, CERT_NEXT, null, "dom-alpha-01", null, false);
        Decision openEndedDecision = lock.evaluate(
                openEndedNext, Transport.TLS_MUTUAL, CERT_NEXT, BASE_TIME.plusSeconds(86_400 * 30L));
        assertTrue(openEndedDecision.allowed());
        assertEquals(MatchedPin.NEXT, openEndedDecision.matchedPin());

        // Unknown pin rejected.
        Decision wrongPin = lock.evaluate(rotatingSource, Transport.TLS_MUTUAL, CERT_OTHER, BASE_TIME);
        assertFalse(wrongPin.allowed());
        assertEquals(Reason.CLIENT_CERT_PIN_MISMATCH, wrongPin.reason());

        // Uppercase hex or malformed fingerprints are rejected without case-folding or prefix stripping.
        Decision uppercaseCert = lock.evaluate(
                rotatingSource, Transport.TLS_MUTUAL, "A".repeat(64), BASE_TIME);
        assertFalse(uppercaseCert.allowed());
        assertEquals(Reason.CLIENT_CERT_INVALID_FORMAT, uppercaseCert.reason());

        Decision prefixedCert = lock.evaluate(
                rotatingSource, Transport.TLS_MUTUAL, "sha256:" + CERT_CURRENT, BASE_TIME);
        assertFalse(prefixedCert.allowed());
        assertEquals(Reason.CLIENT_CERT_INVALID_FORMAT, prefixedCert.reason());

        Decision missingCert = lock.evaluate(rotatingSource, Transport.TLS_MUTUAL, null, BASE_TIME);
        assertFalse(missingCert.allowed());
        assertEquals(Reason.CLIENT_CERT_REQUIRED, missingCert.reason());
    }

    @Test
    void failsClosedWhenEnrolledPinMissingOrProfileTransportIncompatible() {
        EnrolledEventSource missingPin = new EnrolledEventSource(
                "src-cp-nopin", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, null, null, null, "dom-alpha-01", null, false);
        Decision noPinDecision = lock.evaluate(missingPin, Transport.TLS_MUTUAL, CERT_CURRENT, BASE_TIME);
        assertFalse(noPinDecision.allowed());
        assertEquals(Reason.ENROLLMENT_CERT_PIN_INVALID, noPinDecision.reason());

        EnrolledEventSource incompatibleProfile = new EnrolledEventSource(
                "src-bad-profile", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.UDP_LEGACY, null, null, null, "dom-alpha-01", "192.0.2.30", false);
        Decision incompatible = lock.evaluate(incompatibleProfile, Transport.UDP_LEGACY, null, BASE_TIME);
        assertFalse(incompatible.allowed());
        assertEquals(Reason.PROFILE_TRANSPORT_INCOMPATIBLE, incompatible.reason());
    }
}
