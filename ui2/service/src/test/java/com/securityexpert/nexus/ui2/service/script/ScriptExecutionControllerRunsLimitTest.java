package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.ScriptDetails;

/**
 * The run history of a script says when it is cut (contract 3.3, 3.6; amendment 2026-12-09 section 3): the optional
 * {@code limit} (1-499, default 100), one probe row read beyond it, {@code truncated} and {@code limit} in the answer.
 */
class ScriptExecutionControllerRunsLimitTest {

    private static final String SCRIPT_ID = "scr-limit-0001";
    private static final byte[] KEY = "runs-limit-test-key-0123456789!!".getBytes(StandardCharsets.UTF_8);
    private static final Instant T0 = Instant.parse("2026-12-01T09:00:00Z");

    private static ScriptRunRecord run(int n) {
        return new ScriptRunRecord("job-limit-" + n, SCRIPT_ID, 1, "COMPLETED", Optional.of("SUCCESS"), "MANUAL",
                Optional.empty(), "role:operator", "system:scheduler", T0, Optional.of(T0), Optional.of(T0.plusSeconds(5)),
                Optional.of(5000L), Optional.of(0), 1, 1, false, false, Optional.empty(), Optional.empty(), null,
                Optional.empty(), Optional.empty(), Optional.empty(), List.of(), List.of(), List.of(), Optional.empty(),
                Optional.empty());
    }

    private static ScriptDetails details() {
        ScriptRecord script = new ScriptRecord(SCRIPT_ID, "limit-check", "sh", 1, true, Optional.empty(), 300,
                List.of("192.0.2.10:443"), List.of(), List.of(), "syslog", "role:operator", "actor-synthetic", T0, T0);
        return new ScriptDetails(script, List.of(), List.of(), List.of());
    }

    /** A service whose store holds {@code stored} runs and answers a listRuns(id, n) with the newest min(n, stored). */
    private static ScriptExecutionService service(int stored) {
        ScriptExecutionService service = mock(ScriptExecutionService.class);
        when(service.findById(anyString())).thenReturn(Optional.of(details()));
        when(service.listRuns(anyString(), anyInt())).thenAnswer(inv -> {
            int asked = inv.getArgument(1);
            List<ScriptRunRecord> rows = new ArrayList<>();
            for (int i = 0; i < Math.min(asked, stored); i++) {
                rows.add(run(i));
            }
            return rows;
        });
        return service;
    }

    private static ScriptExecutionController controller(ScriptExecutionService service) {
        return new ScriptExecutionController(service, new TopologyNamePseudonymizer(KEY), new SubnetPreservingIpMasker(KEY));
    }

    private static MockHttpServletRequest request(String limit) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (limit != null) {
            request.setParameter("limit", limit);
        }
        return request;
    }

    private static ResponseEntity<Map<String, Object>> list(ScriptExecutionService service, String limit) {
        return controller(service).listRuns(SCRIPT_ID, request(limit));
    }

    @Test
    void theDefaultCutIs100AndFewerRowsAreNotTruncated() {
        ScriptExecutionService service = service(3);
        ResponseEntity<Map<String, Object>> answer = list(service, null);

        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        assertThat(answer.getBody()).containsEntry("limit", 100).containsEntry("truncated", false);
        assertThat((List<?>) answer.getBody().get("runs")).hasSize(3);
        assertThat(answer.getBody()).containsKeys("script_id", "runs");
        verify(service).listRuns(SCRIPT_ID, 101);
    }

    @Test
    void exactlyTheLimitStoredIsNotTruncated() {
        ResponseEntity<Map<String, Object>> answer = list(service(100), null);

        assertThat(answer.getBody()).containsEntry("limit", 100).containsEntry("truncated", false);
        assertThat((List<?>) answer.getBody().get("runs")).hasSize(100);
    }

    @Test
    void moreRowsThanTheLimitAnswerExactlyTheLimitAndTruncated() {
        ResponseEntity<Map<String, Object>> answer = list(service(150), null);

        assertThat(answer.getBody()).containsEntry("limit", 100).containsEntry("truncated", true);
        assertThat((List<?>) answer.getBody().get("runs")).hasSize(100);
    }

    @Test
    void aWiderLimitReadsMoreAndTheLargestLimitIs499() {
        ScriptExecutionService service = service(600);
        ResponseEntity<Map<String, Object>> answer = list(service, "499");

        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        assertThat(answer.getBody()).containsEntry("limit", 499).containsEntry("truncated", true);
        assertThat((List<?>) answer.getBody().get("runs")).hasSize(499);
        verify(service).listRuns(SCRIPT_ID, 500);

        ResponseEntity<Map<String, Object>> one = list(service(2), "1");
        assertThat(one.getBody()).containsEntry("limit", 1).containsEntry("truncated", true);
        assertThat((List<?>) one.getBody().get("runs")).hasSize(1);
    }

    @Test
    void anInvalidLimitIsRefusedWithInvalidLimit() {
        for (String bad : List.of("0", "500", "abc", "-1", "", "1.5", "10000", "00000001000")) {
            ScriptExecutionService service = service(3);
            ResponseEntity<Map<String, Object>> answer = list(service, bad);
            assertThat(answer.getStatusCode().value()).as("limit=" + bad).isEqualTo(400);
            assertThat(answer.getBody()).as("limit=" + bad).containsEntry("code", "INVALID_LIMIT");
            assertThat(String.valueOf(answer.getBody().get("message"))).contains("1 to 499");
            org.mockito.Mockito.verify(service, org.mockito.Mockito.never()).listRuns(anyString(), anyInt());
        }
    }
}
