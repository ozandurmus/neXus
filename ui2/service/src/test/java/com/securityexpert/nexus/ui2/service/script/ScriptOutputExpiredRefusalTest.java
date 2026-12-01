package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.OutputOutcome;

/**
 * Output older than the 30-day retention is refused on the download before the pruner has cleared it (PO decision
 * 2026-11-30, B2; contract {@code SCRIPT_EXECUTION_CONTRACT.md} sections 2 and 4.3). Fixed clock, recording fakes for
 * the repository and the artefact store: a refused expired download never opens the store and never writes an audit row.
 */
class ScriptOutputExpiredRefusalTest {

    private static final Instant NOW = Instant.parse("2026-11-30T09:00:00Z");
    private static final String ACTOR = "actor-reader-synthetic";
    private static final byte[] WRAPPED_KEY = "synthetic-wrapped-key".getBytes(StandardCharsets.UTF_8);
    private static final String BODY = "synthetic output line\n";

    /** Recording lists: every audit write and every store open is kept, so "never opened" is checkable. */
    private static final class Recorder {
        final List<String> audits = new ArrayList<>();
        final List<String> retrievals = new ArrayList<>();
    }

    private static ScriptRunRecord run(Optional<Instant> finishedAt) {
        return new ScriptRunRecord("job-exp-0001", "scr-exp-0001", 1, "COMPLETED", Optional.of("SUCCESS"), "MANUAL",
                Optional.empty(), "role:operator", "system:scheduler", NOW.minus(Duration.ofDays(40)),
                finishedAt.map(t -> t.minusSeconds(5)), finishedAt, Optional.of(5000L), Optional.of(0), 1, 1, false,
                false, Optional.of("script_output/synthetic-ref"), Optional.of("key-1"), WRAPPED_KEY, Optional.empty(),
                Optional.empty(), Optional.of("synthetic tail"), List.of(), List.of(), List.of(), Optional.empty(),
                Optional.empty());
    }

    private static OutputOutcome download(ScriptRunRecord run, Recorder recorder) throws Exception {
        ScriptRepository repo = mock(ScriptRepository.class, invocation -> {
            switch (invocation.getMethod().getName()) {
                case "findRunByJobId":
                    return Optional.of(run);
                case "auditOutputDownload":
                    recorder.audits.add(invocation.getArgument(0) + "|" + invocation.getArgument(1));
                    return null;
                default:
                    return null;
            }
        });
        ArtefactStore store = mock(ArtefactStore.class, invocation -> {
            recorder.retrievals.add(String.valueOf((Object) invocation.getArgument(0)));
            return new ByteArrayInputStream(BODY.getBytes(StandardCharsets.UTF_8));
        });
        ScriptExecutionService service = new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class),
                null, store, Clock.fixed(NOW, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);
        return service.downloadRunOutput(run.jobId(), ACTOR);
    }

    @Test
    void aRunFinishedThirtyOneDaysAgoIsRefusedWithoutOpeningTheStoreOrAuditing() throws Exception {
        ScriptRunRecord expired = run(Optional.of(NOW.minus(Duration.ofDays(31))));
        Recorder recorder = new Recorder();

        OutputOutcome outcome = download(expired, recorder);

        assertThat(outcome).isInstanceOf(OutputOutcome.Refused.class);
        OutputOutcome.Refused refused = (OutputOutcome.Refused) outcome;
        assertThat(refused.status()).isEqualTo(410);
        assertThat(refused.code()).isEqualTo("SCRIPT_OUTPUT_EXPIRED");
        assertThat(refused.message()).doesNotContain(expired.jobId());
        assertThat(recorder.retrievals).as("the artefact store is never opened").isEmpty();
        assertThat(recorder.audits).as("no audit row for a refused expired download").isEmpty();
    }

    @Test
    void aRunFinishedTwentyNineDaysAgoStillDownloads() throws Exception {
        ScriptRunRecord fresh = run(Optional.of(NOW.minus(Duration.ofDays(29))));
        Recorder recorder = new Recorder();

        OutputOutcome outcome = download(fresh, recorder);

        assertThat(outcome).isInstanceOf(OutputOutcome.OutputReady.class);
        assertThat(recorder.retrievals).hasSize(1);
        assertThat(recorder.audits).hasSize(1);
    }

    @Test
    void aRunWithoutFinishedAtIsNotRefusedByTheNewRule() {
        ScriptRunRecord noFinish = run(Optional.empty());
        ScriptExecutionService service = new ScriptExecutionService(mock(ScriptRepository.class),
                mock(CredentialReferenceRepository.class), null, mock(ArtefactStore.class),
                Clock.fixed(NOW, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);

        assertThat(service.expiredByRetention(noFinish, NOW)).isFalse();
        assertThat(service.outputExpired(noFinish)).isFalse();
    }

    @Test
    void theHelperIsStrictlyOlderThanThirtyDays() {
        ScriptExecutionService service = new ScriptExecutionService(mock(ScriptRepository.class),
                mock(CredentialReferenceRepository.class), null, mock(ArtefactStore.class),
                Clock.fixed(NOW, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);

        assertThat(service.expiredByRetention(run(Optional.of(NOW.minus(Duration.ofDays(30)))), NOW)).isFalse();
        assertThat(service.expiredByRetention(
                run(Optional.of(NOW.minus(Duration.ofDays(30)).minusSeconds(1))), NOW)).isTrue();
    }
}
