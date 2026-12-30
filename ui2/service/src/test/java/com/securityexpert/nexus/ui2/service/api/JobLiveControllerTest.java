package com.securityexpert.nexus.ui2.service.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.stream.LongStream;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

class JobLiveControllerTest {
    private static final String JOB = "00000000-0000-4000-8000-000000000002";
    private static final OffsetDateTime AT = OffsetDateTime.parse("2026-09-27T10:00:00Z");
    private static final Instant NOW = Instant.parse("2026-09-27T10:00:42Z");

    private final JobLiveEventRepository events = mock(JobLiveEventRepository.class);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final JobLiveController controller = new JobLiveController(events, null, null,
            new SubnetPreservingIpMasker(new byte[32]), names, Clock.fixed(NOW, ZoneOffset.UTC));

    private static JobLiveEventRepository.Line note(long seq, String text) {
        return new JobLiveEventRepository.Line(seq, AT, "note", null, null, null, null, null, text);
    }

    private static MockHttpServletRequest masked() {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    @Test
    void buildsTheTextFromTheTypedFieldsAndSaysWhenTheJobEnded() {
        when(events.jobState(JOB)).thenReturn(Optional.of("COMPLETED"));
        when(events.after(JOB, 3, JobLiveController.PAGE + 1)).thenReturn(List.of(
                new JobLiveEventRepository.Line(4, AT, "sent", "show-synthetic", "ref-1", null, null, null, null),
                new JobLiveEventRepository.Line(5, AT, "answer", "show-synthetic", "ref-1", "Completed", 12L, 1500L, null),
                new JobLiveEventRepository.Line(6, AT, "answer", "show-synthetic", null, "TimedOut", null, 200L, null)));
        var response = controller.live(JOB, 3, new MockHttpServletRequest()).getBody();
        assertFalse(response.masked());
        assertTrue(response.body().ended());
        assertFalse(response.body().more());
        assertEquals(NOW, response.body().serverTime());
        assertEquals(List.of("→ show-synthetic  [ref-1]", "← Completed · show-synthetic · 12 bytes · 1.5 s",
                "← TimedOut · show-synthetic · size unknown · 0.2 s"),
                response.body().lines().stream().map(JobLiveResponse.Line::text).toList());
    }

    @Test
    void theMaskedPersonaGetsNoAddressOrKnownName() {
        String pseudonym = names.maskDeviceName("synth-edge-fw-01", null);
        when(events.jobState(JOB)).thenReturn(Optional.of("EXECUTING"));
        when(events.after(JOB, 0, JobLiveController.PAGE + 1)).thenReturn(List.of(note(1, "synth-edge-fw-01 at 198.51.100.7")));
        var response = controller.live(JOB, 0, masked()).getBody();
        assertTrue(response.masked());
        assertFalse(response.body().ended());
        String text = response.body().lines().get(0).text();
        assertFalse(text.contains("synth-edge-fw-01"), "the device name is masked");
        assertFalse(text.contains("198.51.100.7"), "the address is masked");
        assertTrue(text.contains(pseudonym));
    }

    @Test
    void theManagersWarningIsShownToNoMaskedPerson() {
        String warning = RuleChangeLiveLines.MANAGER_WARNING + "warnings: rule SYNTH-RULE-1 is used by SYNTH-OBJECT-2";
        when(events.jobState(JOB)).thenReturn(Optional.of("COMPLETED"));
        when(events.after(JOB, 0, JobLiveController.PAGE + 1)).thenReturn(List.of(note(1, warning)));
        assertEquals(RuleChangeLiveLines.MANAGER_WARNING + "not shown in the masked view",
                controller.live(JOB, 0, masked()).getBody().body().lines().get(0).text());
        assertEquals(warning,
                controller.live(JOB, 0, new MockHttpServletRequest()).getBody().body().lines().get(0).text());
    }

    @Test
    void theManagersRefusalTextIsShownToNoMaskedPerson() {
        String refusal = RuleChangeLiveLines.refusal("item-3", "SYNTH-OBJECT-2 uses the port");
        when(events.jobState(JOB)).thenReturn(Optional.of("COMPLETED"));
        when(events.after(JOB, 0, JobLiveController.PAGE + 1)).thenReturn(List.of(note(1, refusal)));
        assertEquals(RuleChangeLiveLines.MANAGER_REFUSAL + "not shown in the masked view",
                controller.live(JOB, 0, masked()).getBody().body().lines().get(0).text());
        assertEquals(refusal,
                controller.live(JOB, 0, new MockHttpServletRequest()).getBody().body().lines().get(0).text());
    }

    @Test
    void aValidationDetailLineIsShownToNoMaskedPersonAndTheJudgementIs() {
        String detail = RuleChangeLiveLines.VALIDATION_DETAIL + "rule SYNTH-RULE-1 was checked";
        String about = RuleChangeLiveLines.VALIDATION_WARNING_ABOUT + "1 of 1: it names a new rule of this job";
        when(events.jobState(JOB)).thenReturn(Optional.of("COMPLETED"));
        when(events.after(JOB, 0, JobLiveController.PAGE + 1)).thenReturn(List.of(note(1, detail), note(2, about)));
        var lines = controller.live(JOB, 0, masked()).getBody().body().lines();
        assertEquals(RuleChangeLiveLines.VALIDATION_DETAIL + "not shown in the masked view", lines.get(0).text());
        assertEquals(about, lines.get(1).text());
    }

    @Test
    void aFullPageSaysThatMoreLinesAreStored() {
        when(events.jobState(JOB)).thenReturn(Optional.of("EXECUTING"));
        when(events.after(JOB, 0, JobLiveController.PAGE + 1)).thenReturn(
                LongStream.rangeClosed(1, JobLiveController.PAGE + 1).mapToObj(seq -> note(seq, "line")).toList());
        var view = controller.live(JOB, -5, new MockHttpServletRequest()).getBody().body();
        assertEquals(JobLiveController.PAGE, view.lines().size());
        assertTrue(view.more());
    }

    @Test
    void anUnknownJobIsAbsent() {
        when(events.jobState(JOB)).thenReturn(Optional.empty());
        assertEquals(HttpStatus.NOT_FOUND, controller.live(JOB, 0, new MockHttpServletRequest()).getStatusCode());
    }

    @Test
    void theRolesAreTheTranscriptRolesAndTheMaskedPersona() {
        var registry = new ActionRegistry();
        var expected = new java.util.HashSet<>(registry.find(ActionRegistry.JOB_TRANSCRIPT_READ).orElseThrow().requiredRoleTokens());
        expected.add(RoleToken.REPLAY_VIEWER);
        assertEquals(expected, registry.find(ActionRegistry.JOB_LIVE_READ).orElseThrow().requiredRoleTokens());
    }
}
