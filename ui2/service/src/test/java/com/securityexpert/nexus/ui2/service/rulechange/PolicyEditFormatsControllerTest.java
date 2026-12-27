package com.securityexpert.nexus.ui2.service.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.rulechange.PolicyEditFormatSettingsRepository;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/** The policy editing formats routes: defaults without a row, a bad format is never stored, a stale write is refused. */
class PolicyEditFormatsControllerTest {

    private final PolicyEditFormatSettingsRepository repository = mock(PolicyEditFormatSettingsRepository.class);
    private final PolicyEditFormatsController controller = new PolicyEditFormatsController(repository, a -> "Person");

    private static PolicyEditFormatsController.FormatsRequest request(String host, int revision, String reason) {
        return new PolicyEditFormatsController.FormatsRequest(new PolicyEditFormatsController.Names(host,
                "N_{network}s{mask}", "{protocol}{port}", "{protocol}{port}-{portEnd}", "R_{address}-{addressEnd}",
                "OCO-{ruleUidStart}-{n}"), "TO-NARROW", List.of(),
                List.of(new PolicyEditFormatsController.Entry("WORD", "TO-NARROW")), revision, reason);
    }

    private static MockHttpServletRequest actor() {
        var request = new MockHttpServletRequest();
        request.setAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE, "actor-1");
        return request;
    }

    @Test
    void withoutARowTheDefaultsAreShownWithNoLastChange() {
        when(repository.current()).thenReturn(Optional.empty());

        var body = controller.read().getBody();

        assertEquals(0, body.get("revision"));
        assertNull(body.get("changed_by"));
        assertEquals("TO-NARROW", ((Map<?, ?>) body.get("settings")).get("label_text"));
    }

    @Test
    void aBadFormatIsNamedAndNeverStored() {
        var response = controller.write(request("H_fixed", 0, "test"), actor());

        assertEquals(422, response.getStatusCode().value());
        assertEquals("FORMAT_REFUSED", response.getBody().get("error"));
        verify(repository, never()).save(any(), anyInt(), anyString(), anyString());
    }

    @Test
    void aReasonIsNeededAndAStaleRevisionIsRefused() {
        assertEquals("REASON_REQUIRED", controller.write(request("H_{address}", 0, " "), actor()).getBody()
                .get("reason_code"));
        when(repository.save(any(EditFormats.class), eq(3), eq("why"), eq("actor-1"))).thenReturn(false);

        var response = controller.write(request("H_{address}", 3, "why"), actor());

        assertEquals(409, response.getStatusCode().value());
        assertEquals("CHANGED_MEANWHILE", response.getBody().get("error"));
    }
}
