package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * The policy read routes start from the stored "unused for N days" setting when the request names no {@code days}; an explicit
 * {@code days} wins and keeps its 1 to 36500 validation. Synthetic data only.
 */
class PolicyControllerUnusedDaysTest {
    private PolicyQueryService query;
    private PolicyController controller;
    /** The days each analysis call received, in call order. */
    private final List<Integer> seen = new ArrayList<>();

    private PolicyResponse answer(int days) {
        seen.add(days);
        return new PolicyResponse(new LinkedHashMap<>(Map.of("days", days)));
    }

    @BeforeEach
    void setUp() {
        query = mock(PolicyQueryService.class);
        var snapshot = mock(PolicySnapshot.class);
        when(query.find(anyString())).thenReturn(Optional.of(snapshot));
        when(query.unusedDays()).thenReturn(180);
        when(query.hygiene(any(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> answer(call.getArgument(4)));
        when(query.insights(any(), anyInt(), anyString(), anyString(), anyInt())).thenAnswer(call -> answer(call.getArgument(4)));
        when(query.rule(any(), anyString(), anyInt())).thenAnswer(call -> Optional.of(answer(call.getArgument(2))));
        when(query.insightDetail(any(), anyString(), anyInt())).thenAnswer(call -> Optional.of(answer(call.getArgument(2))));
        when(query.proposal(any(), anyInt())).thenAnswer(call -> answer(call.getArgument(1)));
        when(query.proposalPreview(any(), any(), any(), anyBoolean(), anyInt())).thenAnswer(call -> answer(call.getArgument(4)));
        when(query.page(any(), anyInt(), anyString(), anyBoolean(), anyString(), anyInt())).thenAnswer(call -> answer(call.getArgument(5)));
        when(query.hygieneCsv(any(), anyString(), anyString(), anyInt(), anyBoolean())).thenAnswer(call -> ("days=" + call.getArgument(3)).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(query.insightsCsv(any(), anyString(), anyString(), anyInt(), anyBoolean())).thenAnswer(call -> ("days=" + call.getArgument(3)).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        controller = new PolicyController(query);
    }

    private static String csv(org.springframework.http.ResponseEntity<?> response) {
        return new String((byte[]) response.getBody(), java.nio.charset.StandardCharsets.UTF_8);
    }

    private static final String INSIGHT_ID = "00000000-0000-0000-0000-000000000001";

    @Test void anAbsentDaysFollowsTheStoredSettingOnEveryRoute() {
        controller.hygiene("pkg-1", 0, "", "", null);
        controller.insights("pkg-1", 0, "", "", null);
        controller.insight("pkg-1", INSIGHT_ID, null);
        controller.proposal("pkg-1", null, "false");
        controller.rule("pkg-1", "rule-1", null);
        controller.filteredPage("pkg-1", 0, "", "inactive", null, "", "", "", new MockHttpServletRequest());
        controller.proposalPreview("pkg-1", new LinkedHashMap<>());
        assertEquals(List.of(180, 180, 180, 180, 180, 180, 180), seen);
        assertEquals("days=180", csv(controller.hygieneCsv("pkg-1", "", "", null, new MockHttpServletRequest())));
        assertEquals("days=180", csv(controller.insightsCsv("pkg-1", "", "", null, new MockHttpServletRequest())));
    }

    @Test void anExplicitDaysWinsOverTheStoredSetting() {
        controller.hygiene("pkg-1", 0, "", "", 30);
        controller.insights("pkg-1", 0, "", "", 36500);
        controller.insight("pkg-1", INSIGHT_ID, 1);
        controller.proposal("pkg-1", 45, "false");
        controller.rule("pkg-1", "rule-1", 7);
        controller.filteredPage("pkg-1", 0, "", "inactive", 90, "", "", "", new MockHttpServletRequest());
        controller.proposalPreview("pkg-1", new LinkedHashMap<>(Map.of("days", 60)));
        assertEquals(List.of(30, 36500, 1, 45, 7, 90, 60), seen, "an explicit 90 is a request value, not the default");
        assertEquals("days=30", csv(controller.hygieneCsv("pkg-1", "", "", 30, new MockHttpServletRequest())));
    }

    @Test void anInvalidDaysIsStillBadRequestWhateverTheSetting() {
        for (int bad : new int[] {0, -1, 36501}) {
            assertEquals(400, controller.hygiene("pkg-1", 0, "", "", bad).getStatusCode().value(), String.valueOf(bad));
            assertEquals(400, controller.insights("pkg-1", 0, "", "", bad).getStatusCode().value());
            assertEquals(400, controller.insight("pkg-1", INSIGHT_ID, bad).getStatusCode().value());
            assertEquals(400, controller.proposal("pkg-1", bad, "false").getStatusCode().value());
            assertEquals(400, controller.rule("pkg-1", "rule-1", bad).getStatusCode().value());
            assertEquals(400, controller.hygieneCsv("pkg-1", "", "", bad, new MockHttpServletRequest()).getStatusCode().value());
            assertEquals(400, controller.filteredPage("pkg-1", 0, "", "inactive", bad, "", "", "", new MockHttpServletRequest()).getStatusCode().value());
            assertEquals(400, controller.proposalPreview("pkg-1", new LinkedHashMap<>(Map.of("days", bad))).getStatusCode().value());
        }
        assertEquals(List.of(), seen, "nothing was analysed");
    }

    @Test void anImplausibleStoredValueIsTheDefaultNinety() {
        when(query.unusedDays()).thenReturn(0);
        controller.hygiene("pkg-1", 0, "", "", null);
        assertEquals(List.of(90), seen);
    }
}
