package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;
import java.nio.charset.StandardCharsets;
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
}
