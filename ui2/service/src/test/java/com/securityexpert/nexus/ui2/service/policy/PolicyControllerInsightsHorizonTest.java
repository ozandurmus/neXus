package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** The Insights page body carries the expiring horizon (days) the page was analysed with, so a page with no expiring row can still word its filter. */
class PolicyControllerInsightsHorizonTest {
    private static Map<String, Object> bodyOf(PolicyQueryService query, boolean supported, int horizon) {
        var snapshot = mock(PolicySnapshot.class);
        when(query.find("pkg-1")).thenReturn(Optional.of(snapshot));
        when(query.expiringHorizonDays()).thenReturn(horizon);
        var page = new LinkedHashMap<String, Object>();
        page.put("supported", supported);
        page.put("total", 0);
        when(query.insights(snapshot, 0, "", "", 90)).thenReturn(new PolicyResponse(page));
        var response = new PolicyController(query).insights("pkg-1", 0, "", "", 90);
        @SuppressWarnings("unchecked") Map<String, Object> body = ((PolicyResponse) response.getBody()).body();
        return body;
    }

    @Test void aSupportedPageNamesTheStoredHorizon() {
        for (int days : new int[] {1, 14, 30, 90}) assertEquals(days, bodyOf(mock(PolicyQueryService.class), true, days).get("expiringHorizonDays"));
    }
    @Test void anUnsupportedVendorOrAnImplausibleHorizonAddsNothing() {
        assertFalse(bodyOf(mock(PolicyQueryService.class), false, 30).containsKey("expiringHorizonDays"));
        assertFalse(bodyOf(mock(PolicyQueryService.class), true, 0).containsKey("expiringHorizonDays"));
        assertFalse(bodyOf(mock(PolicyQueryService.class), true, 91).containsKey("expiringHorizonDays"));
    }
}
