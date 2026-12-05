package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.script.ScriptSchedule;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * {@code GET /api/v2/scripts/schedule-preview} (contract section 3.6): the same {@link ScriptSchedule} parser as the save
 * path, answered at the injected clock; the replay viewer and an anonymous caller are refused; nothing is stored.
 */
class ScriptExecutionControllerSchedulePreviewTest {

    private static final byte[] KEY = "schedule-preview-test-key-01234!".getBytes(StandardCharsets.UTF_8);
    private static final Instant T0 = Instant.parse("2026-11-30T09:00:00Z");

    private final ScriptRepository repository = mock(ScriptRepository.class);

    private ScriptExecutionController controller() {
        ScriptExecutionService service = new ScriptExecutionService(repository, mock(CredentialReferenceRepository.class),
                null, null, Clock.fixed(T0, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);
        return new ScriptExecutionController(service, new TopologyNamePseudonymizer(KEY), new SubnetPreservingIpMasker(KEY));
    }

    private static MockHttpServletRequest request(boolean viewer, boolean anonymous) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        if (!anonymous) {
            request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-admin-synthetic");
        }
        if (viewer) {
            request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        }
        return request;
    }

    private ResponseEntity<Map<String, Object>> preview(String schedule) {
        return controller().schedulePreview(schedule, request(false, false));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aValidScheduleAnswersFiveAscendingFiresAfterTheInjectedNowInTheSchedulerZone() {
        ResponseEntity<Map<String, Object>> answer = preview("0 3 * * *");

        assertThat(answer.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> body = answer.getBody();
        assertThat(body).containsEntry("valid", true).containsEntry("timezone", ScriptSchedule.zone().getId());
        List<String> fires = (List<String>) body.get("next_five_fires");
        assertThat(fires).hasSize(5);
        List<Instant> instants = fires.stream().map(Instant::parse).toList();
        assertThat(instants.get(0)).isAfter(T0);
        for (int i = 1; i < instants.size(); i++) {
            assertThat(instants.get(i)).isAfter(instants.get(i - 1));
        }
        assertThat(instants).allSatisfy(fire -> assertThat(fire.atZone(ScriptSchedule.zone()).getHour()).isEqualTo(3));
        assertThat(instants).isEqualTo(ScriptSchedule.nextFiveFires("0 3 * * *", T0, ScriptSchedule.zone()));
        assertThat(body).doesNotContainKey("reason");
    }

    @Test
    void extraWhitespaceIsNormalisedLikeTheSavePath() {
        Map<String, Object> body = preview("  */15   *  * * * ").getBody();

        assertThat(body).containsEntry("valid", true);
        assertThat((List<?>) body.get("next_five_fires")).hasSize(5);
    }

    @Test
    void anUnreadableScheduleAnswersTheClosedReasonWithTheFieldCountDetail() {
        for (String text : List.of("every day", "0 3 * *", "0 0 3 * * *")) {
            Map<String, Object> body = preview(text).getBody();
            assertThat(body).as(text).containsEntry("valid", false).containsEntry("reason", "INVALID_SCHEDULE")
                    .containsEntry("detail", "FIELD_COUNT_NOT_FIVE").doesNotContainKey("next_five_fires");
        }
    }

    @Test
    void fiveFieldsThatAreNotACronAnswerTheFieldDetail() {
        for (String text : List.of("61 3 * * *", "0 25 * * *", "a b c d e")) {
            Map<String, Object> body = preview(text).getBody();
            assertThat(body).as(text).containsEntry("valid", false).containsEntry("reason", "INVALID_SCHEDULE")
                    .containsEntry("detail", "FIELD_NOT_UNDERSTOOD");
        }
    }

    @Test
    void theSavePathRefusesExactlyWhatThePreviewRefuses() {
        for (String text : List.of("every day", "0 3 * *", "61 3 * * *", "0 3 * * *", "*/5 * * * *")) {
            boolean valid = ScriptSchedule.normalizeFiveFieldCron(text).isPresent();
            assertThat(preview(text).getBody()).as(text).containsEntry("valid", valid);
        }
    }

    @Test
    void anEmptyScheduleIsValidWithNoFiresAndTheByHandSentence() {
        for (String text : new String[] {null, "", "   "}) {
            Map<String, Object> body = preview(text).getBody();
            assertThat(body).containsEntry("valid", true)
                    .containsEntry("message", "No schedule: the script runs only when started by hand.");
            assertThat((List<?>) body.get("next_five_fires")).isEmpty();
        }
    }

    @Test
    void theReplayViewerAndAnAnonymousCallerAreRefused() {
        ScriptExecutionController controller = controller();

        ResponseEntity<Map<String, Object>> viewer = controller.schedulePreview("0 3 * * *", request(true, false));
        assertThat(viewer.getStatusCode().value()).isEqualTo(403);
        assertThat(viewer.getBody()).containsEntry("code", "FORBIDDEN_FOR_VIEWER").doesNotContainKey("next_five_fires");

        ResponseEntity<Map<String, Object>> anonymous = controller.schedulePreview("0 3 * * *", request(false, true));
        assertThat(anonymous.getStatusCode().value()).isEqualTo(403);
        assertThat(anonymous.getBody()).containsEntry("code", "AUTHENTICATION_REQUIRED");
    }

    @Test
    void theRouteStoresAndRunsNothing() {
        preview("0 3 * * *");
        preview("garbage");
        preview("");

        verifyNoInteractions(repository);
    }
}
