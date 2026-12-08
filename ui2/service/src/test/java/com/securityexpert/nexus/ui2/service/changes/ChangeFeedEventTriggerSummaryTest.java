package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/**
 * {@code GET /api/v2/changes/feed} carries the identity-free {@code event_trigger_summary} (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md
 * section 4.5 item 3, module structure step 2): exactly three fields, so Policy Manager shows the intake badge without
 * calling the event-trigger route; a summary the server could not read is null fields (UNKNOWN), never "enabled".
 */
class ChangeFeedEventTriggerSummaryTest {

    private static ChangeFeedService feed() {
        var feed = mock(ChangeFeedService.class);
        when(feed.feed(any(), anyBoolean(), any())).thenReturn(new ChangeFeedResponse(false, Map.of("events", List.of())));
        return feed;
    }

    @Test
    void theFeedCarriesTheThreeFieldSummary() {
        var eventTrigger = mock(EventTriggerStatusService.class);
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("enabled", true);
        summary.put("halted", false);
        summary.put("active_sources_count", 2);
        when(eventTrigger.changeFeedSummary()).thenReturn(summary);
        var controller = new ChangeFeedController(feed(), new ActionRegistry(), mock(RbacEvaluator.class), eventTrigger);
        var body = controller.feed("", "", "", "", "", "", 0, "", new MockHttpServletRequest()).getBody().body();
        assertEquals(List.of("events"), body.keySet().stream().filter(k -> !k.equals("event_trigger_summary")).toList());
        assertEquals(summary, body.get("event_trigger_summary"));
        assertEquals(List.of("enabled", "halted", "active_sources_count"),
                List.copyOf(((Map<?, ?>) body.get("event_trigger_summary")).keySet()));
    }

    @Test
    void withoutTheStatusServiceTheSummaryIsUnknownNotEnabled() {
        var controller = new ChangeFeedController(feed(), new ActionRegistry(), mock(RbacEvaluator.class));
        var summary = (Map<?, ?>) controller.feed("", "", "", "", "", "", 0, "", new MockHttpServletRequest()).getBody().body()
                .get("event_trigger_summary");
        Map<String, Object> unknown = new LinkedHashMap<>();
        unknown.put("enabled", null);
        unknown.put("halted", null);
        unknown.put("active_sources_count", null);
        assertEquals(unknown, summary);
    }
}
