package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalDouble;

import org.junit.jupiter.api.Test;
import org.springframework.http.server.ServletServerHttpRequest;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Upload;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RuleUsageLedgerCalendarController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import jakarta.servlet.http.HttpServletRequest;

/** The calendar as a masked (aiview) viewer receives it: the real service and controller over an in-memory ledger, written through the real masking advice. */
class RouLedgerCalendarMaskingTest {
    static final String POLICY = "pol-synth-1";

    @Test @SuppressWarnings("unchecked") void aMaskedViewerGetsPseudonymsDatesCountsAndClosedWordsAndNoRealLookingGatewayName() {
        String planted = "fw-planted-real-edge01.corp.example.invalid";
        var policies = mock(PolicyQueryService.class);
        var snapshot = mock(PolicySnapshot.class);
        var targets = List.of(new Target("device-1", planted, "vsys1", "IN_SYNC"), new Target("device-2", "FW-TANGO-05", "vsys1", "IN_SYNC"));
        when(snapshot.metadata()).thenReturn(new Metadata(POLICY, "src-1", "MGR-SYNTH", "PAN", "container-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-20T00:00:00Z", "a1", targets));
        when(policies.find(POLICY)).thenReturn(Optional.of(snapshot));
        var clock = Clock.fixed(Instant.parse("2026-11-25T10:00:00Z"), ZoneOffset.UTC);
        LocalDate today = LocalDate.now(clock);
        var ledger = new InMemoryRouLedger();
        ledger.putUpload("actor-synth", new Upload("up-1", POLICY, today.minusDays(1), List.of("device-1"), "S1", "", "q1", "UTC", "0".repeat(64),
            Instant.parse("2026-11-24T10:00:00Z"), 40, 36, 4, 0, Map.of()), List.of(), List.of(), today);
        var controller = new RuleUsageLedgerCalendarController(policies, new RouLedgerCalendar(ledger, clock, java.time.ZoneId.of("UTC"), OptionalDouble.empty()));
        var response = controller.calendar(POLICY, 35);
        var raw = ((PolicyResponse) response.getBody()).body();
        assertTrue(raw.toString().contains(planted), "the unmasked body is what an administrator sees");

        byte[] key = "01234567890123456789012345678901".getBytes(StandardCharsets.UTF_8);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        var http = mock(HttpServletRequest.class);
        when(http.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE)).thenReturn(true);
        var server = mock(ServletServerHttpRequest.class);
        when(server.getServletRequest()).thenReturn(http);
        var masked = (Map<String, Object>) advice.beforeBodyWrite(response.getBody(), null, null, null, server, null);

        String text = masked.toString();
        assertFalse(text.contains(planted));
        assertFalse(text.contains("corp.example"));
        var gateways = (List<Map<String, Object>>) masked.get("gateways");
        // The calendar lists gateways in presentation order; a word follows the position of its gateway.
        int first = gateways.get(0).get("deviceId").equals("device-1") ? 0 : 1;
        assertEquals("device-1", gateways.get(first).get("deviceId"));
        assertTrue(gateways.stream().allMatch(g -> !String.valueOf(g.get("name")).isBlank() && !String.valueOf(g.get("name")).equals(planted)));
        var days = (List<Map<String, Object>>) masked.get("ledgerDays");
        assertEquals(today.toString(), days.get(0).get("ledgerDay"));
        assertEquals("NO_UPLOAD", days.get(0).get("dayState"));
        var yesterday = days.get(1);
        assertEquals(today.minusDays(1).toString(), yesterday.get("ledgerDay"));
        assertEquals("UPLOADED", yesterday.get("dayState"));
        assertEquals(first == 0 ? List.of("COVERED", "UNKNOWN") : List.of("UNKNOWN", "COVERED"), yesterday.get("gatewayWords"));
        assertEquals(40L, yesterday.get("rows")); assertEquals(4L, yesterday.get("unattributableRows"));
        assertEquals(0.1, (Double) yesterday.get("unattributableRatio"), 1e-12);
        assertEquals("MEASURED", yesterday.get("dayQuality"));
        assertEquals("UTC", masked.get("timezone"));
    }
}
