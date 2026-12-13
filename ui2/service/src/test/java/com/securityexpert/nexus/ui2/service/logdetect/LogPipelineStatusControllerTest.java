package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexProgress;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.SourceLines;
import com.securityexpert.nexus.ui2.service.logdetect.LogPipelineStatusService;

/**
 * The pipeline status answer is never cached, its fields are a closed set and it carries no device id (the aiview projection
 * therefore has nothing to mask). The role gate is {@code LogPipelineSecurityRouteTest} and the route golden. Synthetic counts.
 */
class LogPipelineStatusControllerTest {
    private static final Instant NOW = Instant.parse("2026-12-02T09:00:00Z");

    private static final Set<String> TOP = Set.of("marker_list_version", "masking_rule_set", "pass_chunks", "pass_minutes", "unparsed_share_limit_bp", "enabled",
            "shadow", "shadow_until", "switch_sentence", "state", "headline", "chunks", "estimate", "sources", "newest_indexed_at",
            "newest_indexed_age_minutes", "findings", "findings_sentence", "collection");

    private static LogPipelineStatusController controller(LogDetectionRepository repo) {
        return new LogPipelineStatusController(new LogPipelineStatusService(repo, Clock.fixed(NOW, ZoneOffset.UTC)));
    }

    private static LogDetectionRepository repo(boolean enabled) {
        LogDetectionRepository repo = org.mockito.Mockito.mock(LogDetectionRepository.class);
        org.mockito.Mockito.when(repo.settings()).thenReturn(new Settings(enabled, NOW.plusSeconds(86_400), NOW, "x"));
        org.mockito.Mockito.when(repo.indexProgress(org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString()))
                .thenReturn(new IndexProgress(10, 3, Map.of("INDEXED", 7L), List.of(new SourceLines("cp_messages", 100, 10, 2)),
                        NOW.minusSeconds(300), Map.of("ATTENTION", 2L), 1));
        org.mockito.Mockito.when(repo.collectionRuns(org.mockito.ArgumentMatchers.any()))
                .thenReturn(new LogDetectionRepository.CollectionRuns(List.of(), 0, 0, Map.of(), 0));
        return repo;
    }

    @Test
    void theAnswerIsNoStoreAndItsFieldsAreTheClosedSetWithNoDeviceId() {
        ResponseEntity<Map<String, Object>> answer = controller(repo(true)).pipeline();
        assertEquals(200, answer.getStatusCode().value());
        assertTrue(answer.getHeaders().getCacheControl().contains("no-store"));
        Map<String, Object> body = answer.getBody();
        assertNotNull(body);
        assertEquals(TOP, new LinkedHashSet<>(body.keySet()));
        String flat = body.toString();
        assertFalse(flat.contains("device_id"), "counts only: no device id in the answer");
        assertFalse(flat.contains("deviceId"));
    }

    @Test
    void theOffAnswerHasTheSameClosedFields() {
        Map<String, Object> body = controller(repo(false)).pipeline().getBody();
        assertEquals(TOP, new LinkedHashSet<>(body.keySet()));
        assertEquals("OFF", body.get("state"));
    }
}
