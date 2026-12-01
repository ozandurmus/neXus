package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.BindingProfile;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.EnrolledEventSource;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.IdentityOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.SecurityGrade;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.Decision;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.MatchedPin;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceTransportLock.Reason;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.SenderIdentityResolver.IdentityDirectory;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.SenderIdentityResolver.IncomingEvidence;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.SenderIdentityResolver.Resolution;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class SenderIdentityResolverTest {

    private static final String CERT_PIN = "1".repeat(64);

    @Test
    void profileAMatchesPinnedTargetWithoutPayloadIdAndFailsClosedOnPayloadConflict() {
        EnrolledEventSource source = new EnrolledEventSource(
                "src-cp-dom1", "checkpoint", BindingProfile.MTLS_PINNED_1_TO_1,
                Transport.TLS_MUTUAL, CERT_PIN, null, null, "dom-alpha-01", null, false);

        IdentityDirectory dir = IdentityDirectory.builder()
                .addEnrolledSource(source)
                .registerInventoryOpaqueId("00987654AB", "dom-alpha-01")
                .build();
        SenderIdentityResolver resolver = new SenderIdentityResolver(dir);
        Decision mtlsAllowed = Decision.allow(SecurityGrade.MTLS_STRONG, MatchedPin.CURRENT);

        // No payload ID needed for Profile A.
        Resolution noPayloadId = resolver.resolve(source, new IncomingEvidence(mtlsAllowed, null, null, null));
        assertEquals(IdentityOutcome.MATCH, noPayloadId.outcome());
        assertEquals("dom-alpha-01", noPayloadId.resolvedTargetRef());
        assertEquals(SecurityGrade.MTLS_STRONG, noPayloadId.securityGrade());

        // Payload carries exact byte-for-byte matching opaque ID -> MATCH.
        Resolution matchingPayloadId = resolver.resolve(
                source, new IncomingEvidence(mtlsAllowed, null, "00987654AB", null));
        assertEquals(IdentityOutcome.MATCH, matchingPayloadId.outcome());
        assertEquals("dom-alpha-01", matchingPayloadId.resolvedTargetRef());

        // Conflicting payload ID -> MISMATCH (no trigger).
        Resolution differentSerial = resolver.resolve(
                source, new IncomingEvidence(mtlsAllowed, null, "00987654ZZ", null));
        assertEquals(IdentityOutcome.MISMATCH, differentSerial.outcome());
        assertNull(differentSerial.resolvedTargetRef());

        // Case folding or leading-zero stripping is forbidden -> MISMATCH.
        Resolution wrongCase = resolver.resolve(
                source, new IncomingEvidence(mtlsAllowed, null, "00987654ab", null));
        assertEquals(IdentityOutcome.MISMATCH, wrongCase.outcome());

        Resolution strippedZero = resolver.resolve(
                source, new IncomingEvidence(mtlsAllowed, null, "987654AB", null));
        assertEquals(IdentityOutcome.MISMATCH, strippedZero.outcome());

        // Unauthenticated transport fails closed as NOT_EVALUABLE.
        Decision rejected = Decision.reject(Reason.CLIENT_CERT_PIN_MISMATCH);
        Resolution unauth = resolver.resolve(source, new IncomingEvidence(rejected, null, null, null));
        assertEquals(IdentityOutcome.NOT_EVALUABLE, unauth.outcome());
        assertNull(unauth.resolvedTargetRef());
    }

    @Test
    void profileBMatchesEmitterKeyAndExactOpaqueIdWithoutNormalization() {
        EnrolledEventSource relayMtls = new EnrolledEventSource(
                "src-relay-01", "checkpoint", BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                Transport.TLS_MUTUAL, CERT_PIN, null, null, null, null, false);
        EnrolledEventSource webhookSource = new EnrolledEventSource(
                "src-splunk-01", "fortinet", BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                Transport.RELAY_HTTPS, null, null, null, null, null, false);

        IdentityDirectory dir = IdentityDirectory.builder()
                .addEnrolledSource(relayMtls)
                .addEnrolledSource(webhookSource)
                .bindEmitterKey("src-relay-01", "emitter-port-15141", "dom-alpha-01")
                .bindScopedOpaqueId("src-splunk-01", "FG100F00001234", "dev-fgt-01")
                .bindScopedOpaqueId("src-splunk-01", "0042", "dg-pan-01")
                .build();
        SenderIdentityResolver resolver = new SenderIdentityResolver(dir);

        Decision mtlsAllowed = Decision.allow(SecurityGrade.MTLS_STRONG, MatchedPin.CURRENT);
        Decision hmacAllowed = Decision.allow(SecurityGrade.HMAC_STRONG, MatchedPin.NONE);

        // Enrolled opaque_emitter_key matches exact target.
        Resolution emitterMatch = resolver.resolve(
                relayMtls, new IncomingEvidence(mtlsAllowed, "emitter-port-15141", null, null));
        assertEquals(IdentityOutcome.MATCH, emitterMatch.outcome());
        assertEquals("dom-alpha-01", emitterMatch.resolvedTargetRef());
        assertEquals(SecurityGrade.MTLS_STRONG, emitterMatch.securityGrade());

        // Exact inventory opaque ID (devid / serial) matches.
        Resolution serialMatch = resolver.resolve(
                webhookSource, new IncomingEvidence(hmacAllowed, null, "FG100F00001234", null));
        assertEquals(IdentityOutcome.MATCH, serialMatch.outcome());
        assertEquals("dev-fgt-01", serialMatch.resolvedTargetRef());
        assertEquals(SecurityGrade.HMAC_STRONG, serialMatch.securityGrade());

        // Exact source-scoped opaque ID (dg_id) matches.
        Resolution dgMatch = resolver.resolve(
                webhookSource, new IncomingEvidence(hmacAllowed, null, "0042", null));
        assertEquals(IdentityOutcome.MATCH, dgMatch.outcome());
        assertEquals("dg-pan-01", dgMatch.resolvedTargetRef());

        // Zero case folding, zero leading-zero stripping, zero whitespace trimming -> NOT_EVALUABLE.
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(webhookSource, new IncomingEvidence(hmacAllowed, null, "fg100f00001234", null)).outcome());
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(webhookSource, new IncomingEvidence(hmacAllowed, null, "42", null)).outcome());
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(webhookSource, new IncomingEvidence(hmacAllowed, null, " 0042", null)).outcome());
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(relayMtls, new IncomingEvidence(mtlsAllowed, "EMITTER-PORT-15141", null, null)).outcome());

        // Absent discriminator -> NOT_EVALUABLE.
        Resolution absent = resolver.resolve(
                relayMtls, new IncomingEvidence(mtlsAllowed, null, null, null));
        assertEquals(IdentityOutcome.NOT_EVALUABLE, absent.outcome());
        assertNull(absent.resolvedTargetRef());

        // Another source's scoped opaque ID must not resolve here (cross-source isolation).
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(relayMtls, new IncomingEvidence(mtlsAllowed, null, "FG100F00001234", null)).outcome());
        assertEquals(IdentityOutcome.NOT_EVALUABLE,
                resolver.resolve(webhookSource, new IncomingEvidence(mtlsAllowed, null, "FG100F00001234", null)).outcome(),
                "MTLS grade on a RELAY_HTTPS source must not be accepted");

        // Conflicting emitter key + payload opaque ID -> MISMATCH.
        Resolution conflict = resolver.resolve(
                relayMtls, new IncomingEvidence(mtlsAllowed, "emitter-port-15141", "FG100F00001234", null));
        assertEquals(IdentityOutcome.MISMATCH, conflict.outcome());
        assertNull(conflict.resolvedTargetRef());
    }

    @Test
    void profileBReportsAmbiguousWhenMultipleTargetsMatch() {
        EnrolledEventSource relay = new EnrolledEventSource(
                "src-relay-01", "paloalto", BindingProfile.MULTIPLEXED_RELAY_OR_MANAGER,
                Transport.TLS_MUTUAL, CERT_PIN, null, null, null, null, false);

        IdentityDirectory dir = IdentityDirectory.builder()
                .addEnrolledSource(relay)
                .bindEmitterKey("src-relay-01", "shared-emitter", "dom-alpha-01")
                .bindEmitterKey("src-relay-01", "shared-emitter", "dom-bravo-02")
                .bindScopedOpaqueId("src-relay-01", "DUP-SERIAL-01", "dev-pan-01")
                .bindScopedOpaqueId("src-relay-01", "DUP-SERIAL-01", "dev-pan-02")
                .build();
        SenderIdentityResolver resolver = new SenderIdentityResolver(dir);
        Decision mtlsAllowed = Decision.allow(SecurityGrade.MTLS_STRONG, MatchedPin.CURRENT);

        Resolution ambEmitter = resolver.resolve(
                relay, new IncomingEvidence(mtlsAllowed, "shared-emitter", null, null));
        assertEquals(IdentityOutcome.AMBIGUOUS, ambEmitter.outcome());
        assertNull(ambEmitter.resolvedTargetRef());

        Resolution ambOpaqueId = resolver.resolve(
                relay, new IncomingEvidence(mtlsAllowed, null, "DUP-SERIAL-01", null));
        assertEquals(IdentityOutcome.AMBIGUOUS, ambOpaqueId.outcome());
        assertNull(ambOpaqueId.resolvedTargetRef());
    }

    @Test
    void profileCRequiresUniqueOneToOneIpAndRejectsSharedIpAsAmbiguous() {
        EnrolledEventSource uniqueAsa = new EnrolledEventSource(
                "src-asa-unique", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-01", "192.0.2.50", false);
        EnrolledEventSource sharedIpFirst = new EnrolledEventSource(
                "src-asa-shared-1", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-02", "192.0.2.60", false);
        EnrolledEventSource sharedIpSecond = new EnrolledEventSource(
                "src-asa-shared-2", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-03", "192.0.2.60", false);
        EnrolledEventSource sharedIpv6First = new EnrolledEventSource(
                "src-asa-v6-1", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-04", "2001:db8::10", false);
        EnrolledEventSource sharedIpv6Second = new EnrolledEventSource(
                "src-asa-v6-2", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-05", "2001:0db8:0000:0000:0000:0000:0000:0010", false);

        IdentityDirectory dir = IdentityDirectory.builder()
                .addEnrolledSource(uniqueAsa)
                .addEnrolledSource(sharedIpFirst)
                .addEnrolledSource(sharedIpSecond)
                .addEnrolledSource(sharedIpv6First)
                .addEnrolledSource(sharedIpv6Second)
                .registerInventoryOpaqueId("ASA-SN-001", "dev-asa-01")
                .build();
        SenderIdentityResolver resolver = new SenderIdentityResolver(dir);
        Decision udpAllowed = Decision.allow(SecurityGrade.REDUCED_IP_ONLY, MatchedPin.NONE);

        // Unique 1:1 IP match -> MATCH.
        Resolution match = resolver.resolve(
                uniqueAsa, new IncomingEvidence(udpAllowed, null, null, "192.0.2.50"));
        assertEquals(IdentityOutcome.MATCH, match.outcome());
        assertEquals("dev-asa-01", match.resolvedTargetRef());
        assertEquals(SecurityGrade.REDUCED_IP_ONLY, match.securityGrade());

        // Matching IP + matching opaque payload ID -> MATCH.
        Resolution matchWithId = resolver.resolve(
                uniqueAsa, new IncomingEvidence(udpAllowed, null, "ASA-SN-001", "192.0.2.50"));
        assertEquals(IdentityOutcome.MATCH, matchWithId.outcome());

        // Source not enrolled in the directory, even with an enrolled owner of the same IP -> NOT_EVALUABLE.
        EnrolledEventSource stale = new EnrolledEventSource(
                "src-asa-stale", "cisco_asa", BindingProfile.IP_ALLOWLIST_REDUCED_GRADE,
                Transport.UDP_LEGACY, null, null, null, "dev-asa-01", "192.0.2.50", false);
        Resolution unenrolled = resolver.resolve(
                stale, new IncomingEvidence(udpAllowed, null, null, "192.0.2.50"));
        assertEquals(IdentityOutcome.NOT_EVALUABLE, unenrolled.outcome());
        assertEquals(SenderIdentityResolver.Reason.SOURCE_NOT_ENROLLED, unenrolled.reason());

        // Transport grade that does not match the source's transport -> NOT_EVALUABLE.
        Resolution wrongGrade = resolver.resolve(uniqueAsa, new IncomingEvidence(
                Decision.allow(SecurityGrade.HMAC_STRONG, MatchedPin.NONE), null, null, "192.0.2.50"));
        assertEquals(IdentityOutcome.NOT_EVALUABLE, wrongGrade.outcome());

        // Matching IP + conflicting opaque payload ID -> MISMATCH.
        Resolution payloadConflict = resolver.resolve(
                uniqueAsa, new IncomingEvidence(udpAllowed, null, "ASA-SN-999", "192.0.2.50"));
        assertEquals(IdentityOutcome.MISMATCH, payloadConflict.outcome());
        assertNull(payloadConflict.resolvedTargetRef());

        // Wrong peer IP -> MISMATCH.
        Resolution wrongIp = resolver.resolve(
                uniqueAsa, new IncomingEvidence(udpAllowed, null, null, "192.0.2.51"));
        assertEquals(IdentityOutcome.MISMATCH, wrongIp.outcome());

        // Shared IPv4 across two enrolled sources -> AMBIGUOUS.
        Resolution sharedV4 = resolver.resolve(
                sharedIpFirst, new IncomingEvidence(udpAllowed, null, null, "192.0.2.60"));
        assertEquals(IdentityOutcome.AMBIGUOUS, sharedV4.outcome());
        assertNull(sharedV4.resolvedTargetRef());

        // Shared IPv6 across expanded/compressed syntax -> AMBIGUOUS.
        Resolution sharedV6 = resolver.resolve(
                sharedIpv6First, new IncomingEvidence(udpAllowed, null, null, "2001:db8::10"));
        assertEquals(IdentityOutcome.AMBIGUOUS, sharedV6.outcome());

        // Hostile literal-looking peers never reach a DNS lookup and are NOT_EVALUABLE.
        for (String hostile : new String[] {".a:b", ".:", "1:2", ":::", "1::2::3", "[::1]", "::1%eth0",
                "192.0.2.050", "192.0.2.256", "1:2:3:4:5:6:7:8:9"}) {
            assertNull(SenderIdentityResolver.canonicalizeLiteralIp(hostile), hostile);
        }
        assertEquals("2001:db8:0:0:0:0:0:10", SenderIdentityResolver.canonicalizeLiteralIp("2001:db8::10"));
        assertEquals("192.0.2.9", SenderIdentityResolver.canonicalizeLiteralIp("::ffff:192.0.2.9"));
        assertEquals(0, new IncomingEvidence(udpAllowed, "k", "SECRET-ID", "192.0.2.50").toString()
                .indexOf("IncomingEvidence[") );
        assertEquals(false, new IncomingEvidence(udpAllowed, "k", "SECRET-ID", "192.0.2.50").toString()
                .contains("SECRET-ID") || new IncomingEvidence(udpAllowed, "k", "SECRET-ID", "192.0.2.50")
                .toString().contains("192.0.2.50"));

        // Non-literal hostname peer -> NOT_EVALUABLE (never DNS resolved).
        Resolution hostnamePeer = resolver.resolve(
                uniqueAsa, new IncomingEvidence(udpAllowed, null, null, "fw-tango-04.invalid"));
        assertEquals(IdentityOutcome.NOT_EVALUABLE, hostnamePeer.outcome());
    }
}
