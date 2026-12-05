package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository.OutputAuditReads;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.service.device.ActionAffordanceView;
import com.securityexpert.nexus.ui2.service.device.DeviceWorkspaceAffordanceEvaluator;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Run detail reports {@code output_audit_reads: {count, last_at}} (the per-run count the real-environment check R09
 * needs): taken before this request writes its own audit row, present only for a caller who may read output, and
 * {@code null} (UNKNOWN, never 0) when the count cannot be read, without failing the read. Real service and controller
 * over a stateful repository stand-in that counts {@code auditOutputDownload} calls.
 */
class ScriptExecutionControllerOutputAuditReadsTest {

    private static final String RUN_ID = "job-oar-0001";
    private static final byte[] KEY = "audit-reads-test-key-0123456789!".getBytes(StandardCharsets.UTF_8);
    private static final Instant T0 = Instant.parse("2026-11-30T09:00:00Z");

    private final AtomicLong rows = new AtomicLong();
    private final AtomicLong lastEpoch = new AtomicLong();
    private boolean countFails;
    private Optional<String> tail = Optional.of("synthetic tail");
    private Instant finishedAt = T0.plusSeconds(5);

    private ScriptRepository repository() {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.findRunByJobId(RUN_ID)).thenAnswer(inv -> Optional.of(run()));
        doAnswer(inv -> {
            rows.incrementAndGet();
            lastEpoch.set(T0.plusSeconds(60L * rows.get()).getEpochSecond());
            return null;
        }).when(repo).auditOutputDownload(anyString(), anyString());
        when(repo.outputAuditReads(anyString())).thenAnswer(inv -> {
            if (countFails) {
                throw new IllegalStateException("audit_log unreadable");
            }
            long n = rows.get();
            return new OutputAuditReads(n, n == 0 ? Optional.empty() : Optional.of(Instant.ofEpochSecond(lastEpoch.get())));
        });
        return repo;
    }

    private ScriptRunRecord run() {
        return new ScriptRunRecord(RUN_ID, "scr-oar-0001", 1, "COMPLETED", Optional.of("SUCCESS"), "MANUAL",
                Optional.empty(), "role:operator", "system:scheduler", T0, Optional.of(T0), Optional.of(finishedAt),
                Optional.of(5000L), Optional.of(0), 1, 1, false, false, Optional.empty(), Optional.empty(), null,
                Optional.empty(), Optional.empty(), tail, List.of(), List.of(), List.of(), Optional.empty(),
                Optional.empty());
    }

    private ScriptExecutionController controller() {
        ScriptExecutionService service = new ScriptExecutionService(repository(), mock(CredentialReferenceRepository.class),
                null, null, Clock.fixed(T0, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);
        ScriptExecutionController controller = new ScriptExecutionController(service,
                new TopologyNamePseudonymizer(KEY), new SubnetPreservingIpMasker(KEY));
        DeviceWorkspaceAffordanceEvaluator evaluator = mock(DeviceWorkspaceAffordanceEvaluator.class);
        ActionAffordanceView permitted = new ActionAffordanceView(AuthzOutcome.PERMITTED, Optional.empty(), Optional.empty());
        Map<String, ActionAffordanceView> all = new LinkedHashMap<>();
        all.put(ActionRegistry.SCRIPT_WRITE, permitted);
        all.put(ActionRegistry.SCRIPT_RUN, permitted);
        all.put(ActionRegistry.SCRIPT_OUTPUT_READ, permitted);
        when(evaluator.evaluate(anyList(), any(), anyString(), anyString(), any())).thenReturn(all);
        controller.useAffordances(evaluator);
        return controller;
    }

    private static MockHttpServletRequest request(boolean viewer) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-reader-synthetic");
        if (viewer) {
            request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        }
        return request;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> reads(ResponseEntity<Map<String, Object>> answer) {
        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        return (Map<String, Object>) answer.getBody().get("output_audit_reads");
    }

    @Test
    void theCountIsTakenBeforeTheRequestsOwnRowAndASecondReadSeesTheFirstOne() {
        ScriptExecutionController controller = controller();

        ResponseEntity<Map<String, Object>> first = controller.getRun(RUN_ID, request(false));
        assertThat(reads(first)).containsEntry("count", 0L).containsEntry("last_at", null);
        assertThat(rows.get()).as("the first read wrote its own row").isEqualTo(1);

        ResponseEntity<Map<String, Object>> second = controller.getRun(RUN_ID, request(false));
        assertThat(reads(second)).containsEntry("count", 1L)
                .containsEntry("last_at", Instant.ofEpochSecond(T0.plusSeconds(60).getEpochSecond()).toString());
        assertThat(rows.get()).isEqualTo(2);
    }

    @Test
    void aRunWithoutATailWritesNoRowButStillReportsTheCount() {
        tail = Optional.empty();
        ScriptExecutionController controller = controller();
        rows.set(2);
        lastEpoch.set(T0.getEpochSecond());

        assertThat(reads(controller.getRun(RUN_ID, request(false)))).containsEntry("count", 2L);
        assertThat(rows.get()).isEqualTo(2);
    }

    @Test
    void theReplayViewersAnswerHasNoKeyAndNoValue() {
        ScriptExecutionController controller = controller();
        rows.set(5);

        ResponseEntity<Map<String, Object>> answer = controller.getRun(RUN_ID, request(true));
        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        assertThat(answer.getBody()).doesNotContainKey("output_audit_reads");
        assertThat(answer.getBody().toString()).doesNotContain("output_audit_reads");
        assertThat(rows.get()).as("the viewer's read wrote no row and counted none").isEqualTo(5);
    }

    @Test
    void aCountThatCannotBeReadIsNullNotZeroAndTheReadStillSucceeds() {
        ScriptExecutionController controller = controller();
        countFails = true;

        ResponseEntity<Map<String, Object>> answer = controller.getRun(RUN_ID, request(false));
        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        assertThat(answer.getBody()).containsKey("output_audit_reads");
        assertThat(answer.getBody().get("output_audit_reads")).isNull();
        assertThat(answer.getBody().get("output_tail")).isEqualTo("synthetic tail");
    }

    @Test
    void anExpiredOutputIsNotServedAsTailAndItsReadWritesNoRow() {
        finishedAt = T0.minus(java.time.Duration.ofDays(31));
        ScriptExecutionController controller = controller();

        ResponseEntity<Map<String, Object>> answer = controller.getRun(RUN_ID, request(false));
        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        assertThat(answer.getBody()).containsEntry("output_tail", null);
        assertThat(answer.getBody()).as("an explicit flag, not a silent empty tail").containsEntry("output_expired", true);
        assertThat(answer.getBody().toString()).doesNotContain("synthetic tail");
        assertThat(rows.get()).as("an expired output's read is not audited").isZero();
    }

    @Test
    void aFreshOutputKeepsItsTail() {
        finishedAt = T0.minus(java.time.Duration.ofDays(29));
        ScriptExecutionController controller = controller();

        ResponseEntity<Map<String, Object>> answer = controller.getRun(RUN_ID, request(false));
        assertThat(answer.getBody()).containsEntry("output_tail", "synthetic tail");
        assertThat(answer.getBody()).containsEntry("output_expired", false);
        assertThat(rows.get()).isEqualTo(1);
    }

    @Test
    void theTailIsServedAtExactlyThirtyDaysAndWithheldOneSecondLater() {
        finishedAt = T0.minus(java.time.Duration.ofDays(30));
        ScriptExecutionController controller = controller();
        ResponseEntity<Map<String, Object>> atLimit = controller.getRun(RUN_ID, request(false));
        assertThat(atLimit.getBody()).containsEntry("output_tail", "synthetic tail").containsEntry("output_expired", false);
        assertThat(rows.get()).isEqualTo(1);

        finishedAt = T0.minus(java.time.Duration.ofDays(30)).minusSeconds(1);
        ResponseEntity<Map<String, Object>> past = controller.getRun(RUN_ID, request(false));
        assertThat(past.getBody()).containsEntry("output_tail", null).containsEntry("output_expired", true);
        assertThat(rows.get()).as("no further row for the expired read").isEqualTo(1);
    }
}
