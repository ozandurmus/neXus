package com.securityexpert.nexus.ui2.service.device;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.switchread.SwitchConfigRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * The stored configuration's three routes against two synthetic versions: the masked text by section with search and pages, the
 * comparison, the section names and counts that are all the replay viewer gets, and no secret value on any of them.
 */
class GenericDeviceConfigurationControllerTest {

    private static final String SECRET = NxosConfigMaskerTest.SECRET;
    private static final String OLD = "!Command: show running-config\n!Time: one\nsnmp-server community " + SECRET
            + " group network-operator\ninterface Ethernet1/1\n  description SYNTH-OLD\nip route 198.51.100.0/24 192.0.2.1\n";
    private static final String NEW = NxosConfigMaskerTest.secretConfiguration()
            + "interface Ethernet1/1\n  description SYNTH-NEW\nip route 198.51.100.0/24 192.0.2.1\n";

    private final DeviceRepository devices = mock(DeviceRepository.class);
    private final SwitchConfigRepository versions = mock(SwitchConfigRepository.class);
    private final ArtefactStore artefacts = mock(ArtefactStore.class);
    private static final String APPROVED = UUID.randomUUID().toString();
    private final GenericDeviceConfigurationController controller =
            new GenericDeviceConfigurationController(devices, versions, artefacts, APPROVED);

    private static SwitchConfigRepository.Version version(String id, String at) {
        return new SwitchConfigRepository.Version(id, "sw-1", "job-" + id, "ref-" + id, new byte[] {1}, "key-1", "hash-" + id,
                10, 5, Instant.parse(at), Instant.parse(at));
    }

    private void device(String id, String vendor) {
        when(devices.find(id)).thenReturn(Optional.of(new DeviceRecord(id, "gateway", vendor, "manual_registration",
                Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "cred-1")));
    }

    @BeforeEach
    void stored() throws IOException {
        device("sw-1", "cisco_nxos");
        when(versions.versions("sw-1")).thenReturn(List.of(version("v2", "2026-12-24T11:00:00Z"),
                version("v1", "2026-12-24T10:00:00Z")));
        when(versions.lastJob(any(), any())).thenReturn(Optional.of(new SwitchConfigRepository.LastJob("nxos_configuration_read",
                "COMPLETED", Optional.of("NXOS_CONFIGURATION_STORED"))));
        when(artefacts.retrieve(any(), any(), anyBoolean())).thenAnswer(call -> new ByteArrayInputStream(
                (call.getArgument(0, ArtefactRef.class).value().equals("ref-v1") ? OLD : NEW).getBytes(StandardCharsets.UTF_8)));
    }

    private static MockHttpServletRequest request(boolean aiview) {
        var request = new MockHttpServletRequest();
        if (aiview) request.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);
        return request;
    }

    private static Map<String, Object> body(ResponseEntity<GenericDeviceResponse> answer) {
        return answer.getBody().body();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> body, String key) {
        return (List<Map<String, Object>>) body.get(key);
    }

    @Test
    void theOverviewGivesTheVersionsSectionsReadTimeAndWithheldCounts() {
        Map<String, Object> body = body(controller.overview("sw-1", null, request(false)));

        assertEquals(List.of("v2", "v1"), list(body, "versions").stream().map(v -> v.get("version_id")).toList());
        assertEquals(List.of("interfaces", "vrfs", "routes", "access_lists", "other"),
                list(body, "sections").stream().map(s -> s.get("section")).toList());
        assertTrue((Integer) body.get("withheld_values") > 0);
        assertTrue((Integer) body.get("withheld_lines") > 0);
        assertEquals("APPROVAL_COVERS_ONE_SWITCH", body.get("read_blocked"));
        assertFalse(body.toString().contains(SECRET));
    }

    @Test
    void onlyTheSwitchTheApprovalNamesIsNotBlocked() {
        device(APPROVED, "cisco_nxos");
        assertEquals(null, body(controller.overview(APPROVED, null, request(false))).get("read_blocked"));
        var unset = new GenericDeviceConfigurationController(devices, versions, artefacts, null);
        assertEquals("APPROVAL_COVERS_ONE_SWITCH", body(unset.overview(APPROVED, null, request(false))).get("read_blocked"));
    }

    @Test
    void theTextIsMaskedOnEveryPageAndASearchCannotFindAWithheldValue() {
        ResponseEntity<GenericDeviceResponse> all = controller.text("sw-1", null, null, null, null, 100_000, request(false));
        assertEquals("no-store", all.getHeaders().getCacheControl());
        assertFalse(body(all).toString().contains(SECRET));
        assertFalse(body(all).toString().contains(NxosConfigMaskerTest.HEX));
        assertFalse(body(all).toString().contains(NxosConfigMaskerTest.LOCAL_NAME));

        Map<String, Object> searched = body(controller.text("sw-1", null, null, SECRET, null, null, request(false)));
        assertEquals(0, searched.get("total"));

        Map<String, Object> routes = body(controller.text("sw-1", "v1", "routes", null, null, null, request(false)));
        assertEquals(List.of("ip route 198.51.100.0/24 192.0.2.1"), list(routes, "lines").stream().map(l -> l.get("text")).toList());
        assertEquals(6, list(routes, "lines").get(0).get("n"));

        Map<String, Object> page = body(controller.text("sw-1", "v1", null, null, 2, 1, request(false)));
        assertEquals(6, page.get("total"));
        assertEquals(1, list(page, "lines").size());
    }

    @Test
    void theComparisonOfTwoVersionsCarriesMaskedLinesOnly() {
        Map<String, Object> body = body(controller.compare("sw-1", "v1", "v2", request(false)));

        assertTrue(list(body, "changes").stream().anyMatch(c -> "  description SYNTH-NEW".equals(c.get("text"))
                && "added".equals(c.get("change"))));
        assertTrue(list(body, "changes").stream().anyMatch(c -> "  description SYNTH-OLD".equals(c.get("text"))
                && "removed".equals(c.get("change"))));
        assertFalse(body.toString().contains(SECRET));
        assertFalse(body.toString().contains(NxosConfigMaskerTest.HEX));
    }

    @Test
    void theReplayViewerGetsSectionNamesAndLineCountsOnly() throws IOException {
        Map<String, Object> overview = body(controller.overview("sw-1", null, request(true)));
        assertEquals(Set.of("sections"), overview.keySet());
        assertEquals(Set.of("section", "line_count"), list(overview, "sections").get(0).keySet());

        for (ResponseEntity<GenericDeviceResponse> refused : List.of(
                controller.text("sw-1", null, null, null, null, null, request(true)),
                controller.compare("sw-1", "v1", "v2", request(true)))) {
            assertEquals(403, refused.getStatusCode().value());
            assertEquals(Set.of("error"), body(refused).keySet());
        }
    }

    @Test
    void anotherDeviceAnUnknownVersionOrSectionAndAMissingStoreGiveNoText() {
        device("apic-1", "cisco_apic");
        assertEquals(404, controller.overview("apic-1", null, request(false)).getStatusCode().value());
        assertEquals("UNKNOWN_VERSION", body(controller.text("sw-1", "v9", null, null, null, null, request(false))).get("error"));
        assertEquals("UNKNOWN_SECTION",
                body(controller.text("sw-1", null, "secrets", null, null, null, request(false))).get("error"));
        verifyNoInteractions(artefacts);

        var noStore = new GenericDeviceConfigurationController(devices, versions, null, APPROVED);
        assertEquals(503, noStore.text("sw-1", null, null, null, null, null, request(false)).getStatusCode().value());
    }

    @Test
    void aSwitchNeverReadHasNoSectionsRatherThanZeroLines() {
        device("sw-2", "cisco_nxos");
        Map<String, Object> body = body(controller.overview("sw-2", null, request(false)));

        assertEquals(List.of(), body.get("sections"));
        assertEquals(null, body.get("version"));
        assertEquals(null, body.get("withheld_values"));
    }
}
