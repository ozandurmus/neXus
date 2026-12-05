package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.PolicyQueryService;
import com.securityexpert.nexus.ui2.service.policy.PolicyResponse;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerCalendar;

/** The calendar route: unknown policy, the day window it passes on, and the shape of a masked viewer's body. Synthetic values only. */
class RuleUsageLedgerCalendarControllerTest {
    static final String POLICY = "pol-synth-1";
    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final RouLedgerCalendar calendar = mock(RouLedgerCalendar.class);
    final RuleUsageLedgerCalendarController controller = new RuleUsageLedgerCalendarController(policies, calendar);

    @SuppressWarnings("unchecked")
    static Map<String, Object> body(org.springframework.http.ResponseEntity<?> response) {
        Object body = response.getBody();
        return body instanceof PolicyResponse p ? p.body() : (Map<String, Object>) body;
    }

    @Test void anUnknownPolicyIs404WithTheClosedErrorWord() {
        when(policies.find("no-such-policy")).thenReturn(Optional.empty());
        var response = controller.calendar("no-such-policy", null);
        assertEquals(404, response.getStatusCode().value());
        assertEquals("POLICY_NOT_FOUND", body(response).get("error"));
    }

    @Test void theDaysParameterIsClampedAndTheTargetsOfThePolicyAreHandedOn() {
        var snapshot = mock(PolicySnapshot.class);
        var targets = List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "IN_SYNC"));
        var meta = new Metadata(POLICY, "src-1", "MGR-SYNTH", "PAN", "container-1", "DOM-TANGO-01", "POL-ALPHA-01", "2026-11-20T00:00:00Z", "a1", targets);
        when(snapshot.metadata()).thenReturn(meta);
        when(policies.find(POLICY)).thenReturn(Optional.of(snapshot));
        when(calendar.calendar(anyString(), anyList(), anyInt())).thenReturn(new LinkedHashMap<>(Map.of("daysRequested", 90)));
        var response = controller.calendar(POLICY, 500);
        assertEquals(200, response.getStatusCode().value());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verify(calendar).calendar(POLICY, targets, 90);
        controller.calendar(POLICY, null);
        verify(calendar).calendar(POLICY, targets, RouLedgerCalendar.DEFAULT_DAYS);
    }
}
