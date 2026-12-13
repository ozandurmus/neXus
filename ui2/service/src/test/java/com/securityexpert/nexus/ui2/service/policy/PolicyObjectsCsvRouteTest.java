package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * The objects CSV route (backlog policy_collection_gaps__policy_objects_csv): the headers of the file, the same 400 as the paged
 * route for an invalid filter, 404 for an unknown container, the capped header, the replay viewer flag handed on, and that the
 * literal {@code objects.csv} segment is its own route (not an {@code {id}} of the paged route). Synthetic names only.
 */
class PolicyObjectsCsvRouteTest {
    private final PolicyQueryService service = mock(PolicyQueryService.class);
    private final PolicyController controller = new PolicyController(service);

    private static String text(org.springframework.http.ResponseEntity<?> response) { return new String((byte[]) response.getBody(), StandardCharsets.UTF_8); }

    @Test void theRouteAnswersTheFileWithItsHeaders() {
        var file = PolicyObjectsCsv.render(Map.of("objects", java.util.List.of()), 0, PolicyObjectsCsv.MAX_ROWS);
        when(service.domainObjectsCsv(eq("src-1"), eq("dom-1"), eq("a"), eq("time"), eq("unused"), eq(false), eq("name"), eq("asc"), eq("expired")))
            .thenReturn(Optional.of(new PolicyQueryService.ObjectsCsv(file.body(), false)));
        var response = controller.objectsCsv("dom-1", "src-1", "a", "time", "unused", "name", "asc", "expired", new MockHttpServletRequest());
        assertEquals(200, response.getStatusCode().value());
        assertEquals("attachment; filename=policy-objects.csv", response.getHeaders().getFirst("Content-Disposition"));
        assertEquals("text/csv;charset=UTF-8", response.getHeaders().getContentType().toString());
        assertTrue(response.getHeaders().getCacheControl().contains("no-store"));
        assertNull(response.getHeaders().getFirst("X-Rows-Capped"));
        assertEquals(PolicyObjectsCsv.HEADER, text(response));
    }

    @Test void aCappedFileCarriesTheRowsCappedHeaderAndAReplayViewerIsMasked() {
        when(service.domainObjectsCsv(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any()))
            .thenReturn(Optional.of(new PolicyQueryService.ObjectsCsv(new byte[0], true)));
        var viewer = new MockHttpServletRequest(); viewer.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        var response = controller.objectsCsv("dom-1", "src-1", "", "", "", "", "", "", viewer);
        assertEquals("true", response.getHeaders().getFirst("X-Rows-Capped"));
        verify(service).domainObjectsCsv("src-1", "dom-1", "", "", "", true, "", "", "");
    }

    @Test void anUnknownContainerIs404AndAnInvalidFilterIs400AsThePagedRouteAnswers() {
        when(service.domainObjectsCsv(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any())).thenReturn(Optional.empty());
        var request = new MockHttpServletRequest();
        assertEquals(404, controller.objectsCsv("nope", "src-1", "", "", "", "", "", "", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "", "bogus", "", "", "", "", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "", "", "bogus", "", "", "", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "", "", "", "colour", "", "", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "", "", "", "", "", "always", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "x".repeat(1001), "", "", "", "", "", request).getStatusCode().value());
        assertEquals(400, controller.objectsCsv("dom-1", "", "", "", "", "", "", "", request).getStatusCode().value());
        // The service refusing a sort or state it validates itself is a 400 too, never a 500.
        when(service.domainObjectsCsv(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any())).thenThrow(new IllegalArgumentException("Invalid object sort"));
        assertEquals(400, controller.objectsCsv("dom-1", "src-1", "", "", "", "", "", "", request).getStatusCode().value());
    }

    @Test void theLiteralObjectsCsvSegmentIsItsOwnRoute() throws Exception {
        when(service.domainObjectsCsv(any(), any(), any(), any(), any(), anyBoolean(), any(), any(), any()))
            .thenReturn(Optional.of(new PolicyQueryService.ObjectsCsv("x".getBytes(StandardCharsets.UTF_8), false)));
        when(service.domainObjects(any(), any(), anyInt(), any(), any(), any(), anyBoolean())).thenReturn(Optional.of(new PolicyResponse(Map.of("total", 0))));
        var mvc = MockMvcBuilders.standaloneSetup(controller).build();
        mvc.perform(get("/api/v2/policy/domains/dom-1/objects.csv").param("source", "src-1").param("type", "time").param("scheduleState", "expired"))
            .andExpect(status().isOk()).andExpect(header().string("Content-Disposition", "attachment; filename=policy-objects.csv")).andExpect(content().string("x"));
        verify(service).domainObjectsCsv("src-1", "dom-1", "", "time", "", false, "", "", "expired");
        verify(service, never()).domainObjects(any(), eq("objects.csv"), anyInt(), any(), any(), any(), anyBoolean());
        mvc.perform(get("/api/v2/policy/domains/dom-1/objects").param("source", "src-1")).andExpect(status().isOk()).andExpect(content().string(org.hamcrest.Matchers.containsString("\"total\"")));
        mvc.perform(get("/api/v2/policy/domains/dom-1/objects.csv").param("source", "src-1").param("type", "bogus")).andExpect(status().isBadRequest());
    }

    private static final Instant NOW = Instant.parse("2026-12-01T12:00:00Z");
    private static String local(Duration fromNow) { return NOW.plus(fromNow).toString().replace("Z", "").substring(0, 16); }
    private static final com.securityexpert.nexus.ui2.policy.PolicySchedule.Window ALL_DAY = new com.securityexpert.nexus.ui2.policy.PolicySchedule.Window(List.of(), List.of(), "00:00", "23:59");
    private static final com.securityexpert.nexus.ui2.policy.PolicySchedule.Window OUTSIDE = new com.securityexpert.nexus.ui2.policy.PolicySchedule.Window(List.of(), List.of(), "01:00", "02:00");

    private static Map<String, Object> object(String name, Object schedule) {
        var row = new LinkedHashMap<String, Object>();
        row.put("name", name); row.put("type", "time"); row.put("status", "RESOLVED"); row.put("usageComplete", true);
        row.put("scheduleState", schedule == null ? null : PolicyScheduleState.of(schedule, NOW));
        return row;
    }
    private static List<List<String>> rows(List<Map<String, Object>> objects) {
        var file = PolicyObjectsCsv.render(Map.of("containerName", "Synthetic domain", "objects", objects), objects.size(), PolicyObjectsCsv.MAX_ROWS);
        return com.securityexpert.nexus.ui2.service.export.CsvGuardCases.readRecords(new String(file.body(), StandardCharsets.UTF_8));
    }
    private static String cell(List<List<String>> rows, String name, String header) {
        int column = rows.get(0).indexOf(header);
        assertTrue(column >= 0, header);
        return rows.stream().skip(1).filter(r -> r.get(1).equals(name)).findFirst().orElseThrow().get(column);
    }

    @Test void theRecurringAndBasisColumnsAreTheLastTwoAndNoOldColumnMoved() {
        var header = rows(List.of()).get(0);
        assertEquals(20, header.size());
        assertEquals(List.of("Schedule recurring", "Schedule status basis"), header.subList(18, 20));
        assertEquals(List.of("Schedule", "Schedule state", "Expiring", "Days left", "Time zone known", "Schedule evaluated at"), header.subList(12, 18));
    }
    @Test void aRecurringObjectPrintsYesAndAOneTimeObjectPrintsNo() {
        var rows = rows(List.of(object("TIME-SYNTH-rec", new com.securityexpert.nexus.ui2.policy.PolicySchedule("recurring", null, null, List.of(ALL_DAY), "UTC", true)),
            object("TIME-SYNTH-out", new com.securityexpert.nexus.ui2.policy.PolicySchedule("recurring", null, null, List.of(OUTSIDE), "UTC", true)),
            object("TIME-SYNTH-once", new com.securityexpert.nexus.ui2.policy.PolicySchedule("one-time", "2026-01-01T00:00", local(Duration.ofDays(100)), List.of(), "UTC", true))));
        assertEquals("YES", cell(rows, "TIME-SYNTH-rec", "Schedule recurring"));
        assertEquals("active", cell(rows, "TIME-SYNTH-rec", "Schedule state"));
        assertEquals("YES", cell(rows, "TIME-SYNTH-out", "Schedule recurring"));
        assertEquals("upcoming", cell(rows, "TIME-SYNTH-out", "Schedule state"));
        assertEquals("NO", cell(rows, "TIME-SYNTH-once", "Schedule recurring"));
        assertEquals("", cell(rows, "TIME-SYNTH-once", "Schedule status basis"));
    }
    @Test void anUnreadableScheduleIsUnknownAndAnObjectWithoutAScheduleLeavesBothCellsEmpty() {
        var rows = rows(List.of(object("TIME-SYNTH-bad", com.securityexpert.nexus.ui2.policy.PolicySchedule.unknown()), object("HOST-SYNTH-1", null)));
        assertEquals("UNKNOWN", cell(rows, "TIME-SYNTH-bad", "Schedule recurring"));
        assertEquals("unknown", cell(rows, "TIME-SYNTH-bad", "Schedule state"));
        assertEquals("", cell(rows, "TIME-SYNTH-bad", "Schedule status basis"));
        assertEquals("", cell(rows, "HOST-SYNTH-1", "Schedule recurring"));
        assertEquals("", cell(rows, "HOST-SYNTH-1", "Schedule status basis"));
        assertEquals("none", cell(rows, "HOST-SYNTH-1", "Schedule"));
    }
    @Test void aStateUnknownOnlyBecauseTheZoneIsMissingPrintsTheClosedBasisWord() {
        var rows = rows(List.of(object("TIME-SYNTH-nozone", new com.securityexpert.nexus.ui2.policy.PolicySchedule("recurring", null, null, List.of(OUTSIDE), "UTC", false))));
        assertEquals("unknown", cell(rows, "TIME-SYNTH-nozone", "Schedule state"));
        assertEquals("ZONE_UNKNOWN", cell(rows, "TIME-SYNTH-nozone", "Schedule status basis"));
        assertEquals("YES", cell(rows, "TIME-SYNTH-nozone", "Schedule recurring"));
    }
    @Test void aMissingRecurringKeyInAStoredStateIsUnknownNeverNo() {
        var row = object("TIME-SYNTH-old", new com.securityexpert.nexus.ui2.policy.PolicySchedule("recurring", null, null, List.of(ALL_DAY), "UTC", true));
        @SuppressWarnings("unchecked") var state = new LinkedHashMap<>((Map<String, Object>) row.get("scheduleState"));
        state.remove("recurring"); state.put("statusBasis", "SOMETHING_ELSE");
        row.put("scheduleState", state);
        var rows = rows(List.of(row));
        assertEquals("UNKNOWN", cell(rows, "TIME-SYNTH-old", "Schedule recurring"));
        assertEquals("", cell(rows, "TIME-SYNTH-old", "Schedule status basis"), "only the closed word prints");
    }
}
