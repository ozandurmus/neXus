package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipInputStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository.Delivery;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** The one sentence of a policy its manager no longer delivers, on the views, rules.csv and index.csv, masked or not. */
class PolicyDeliveryWordsTest {
    private static final Instant NOW = Instant.parse("2026-12-26T09:00:00Z");
    private static final String COLLECTED = "2026-12-03T06:00:00Z";
    private static final String SENTENCE = "The manager no longer delivers this policy (last read 3 Dec)";

    private static Map<String, Object> withdrawn() {
        return PolicyQueryService.deliveryFields(new Delivery(Delivery.NOT_DELIVERED, "2026-12-04T00:00:00Z"), COLLECTED, NOW);
    }

    @Test
    void onlyNotDeliveredCarriesTheSentence() {
        assertEquals(SENTENCE, withdrawn().get("deliveryNote"));
        assertEquals("2026-12-04T00:00:00Z", withdrawn().get("notDeliveredSince"));
        assertEquals(Map.of("delivery", "DELIVERED"),
                PolicyQueryService.deliveryFields(new Delivery(Delivery.DELIVERED, null), COLLECTED, NOW));
        assertEquals(Map.of("delivery", "NOT_KNOWN"),
                PolicyQueryService.deliveryFields(new Delivery(Delivery.NOT_KNOWN, null), COLLECTED, NOW));
        assertEquals("The manager no longer delivers this policy (last read 3 Dec 2025)", PolicyQueryService.deliveryFields(
                new Delivery(Delivery.NOT_DELIVERED, "2026-01-01T00:00:00Z"), "2025-12-03T06:00:00Z", NOW).get("deliveryNote"));
    }

    @Test
    void theMaskedCallerReadsTheSameSentence() {
        var masked = (Map<?, ?>) PolicyPrivacy.mask(withdrawn(), "", new TopologyNamePseudonymizer(new byte[32]),
                new SubnetPreservingIpMasker(new byte[32]));
        assertEquals(SENTENCE, masked.get("deliveryNote"));
        assertEquals("NOT_DELIVERED", masked.get("delivery"));
    }

    @Test
    void rulesCsvGetsOneLastColumnOnlyWhenNotDelivered() {
        Map<String, Object> rule = Map.of("id", "r1", "number", 1, "name", "R-ONE");
        List<Object> sections = List.of(Map.of("name", "Access", "rulebase", "ACCESS", "rules", List.of(rule)));
        Map<String, Object> metadata = new LinkedHashMap<>(Map.of("name", "FW-TANGO-04", "collectedAt", COLLECTED));
        String delivered = csv(metadata, sections);
        metadata.putAll(withdrawn());
        String[] lines = csv(metadata, sections).split("\r\n");
        assertFalse(delivered.contains("Manager delivery"));
        assertTrue(lines[0].endsWith(",Manager delivery"));
        assertTrue(lines[1].endsWith(",\"" + SENTENCE + "\""));
        assertEquals(delivered.split("\r\n")[1] + ",\"" + SENTENCE + "\"", lines[1]);
    }

    private static String csv(Map<String, Object> metadata, List<Object> sections) {
        return new String(PolicyRulesCsv.render(Map.of("metadata", metadata, "sections", sections, "objects", List.of()), 1, 10, null).body(),
                StandardCharsets.UTF_8);
    }

    @Test
    void theZipIndexSaysItInTheNote() throws Exception {
        var metadata = new PolicySnapshot.Metadata("p1", "s1", "PANORAMA-01", "PAN", "c1", "DG-01", "DG-01", COLLECTED, "", List.of());
        var snapshot = new PolicySnapshot(metadata, List.of(), Map.of());
        var policies = mock(PolicyQueryService.class);
        Map<String, Object> view = new LinkedHashMap<>(Map.of("sourceName", "PANORAMA-01", "containerName", "DG-01", "name", "DG-01"));
        view.putAll(withdrawn());
        when(policies.metadata(metadata)).thenReturn(view);
        when(policies.find("p1")).thenReturn(Optional.of(snapshot));
        when(policies.rulesCsv(any(), anyString(), anyBoolean(), anyString(), anyInt(), anyString(), anyString(), any(), anyString(), anyBoolean()))
                .thenReturn(new PolicyQueryService.RulesCsv(new byte[0], false, false));
        var out = new ByteArrayOutputStream();
        new PolicyExportZip(policies, null).write(out, List.of(metadata), false, false, 180);
        String index = null;
        try (var zip = new ZipInputStream(new ByteArrayInputStream(out.toByteArray()))) {
            for (var entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry())
                if (entry.getName().equals(PolicyExportZip.INDEX)) index = new String(zip.readAllBytes(), StandardCharsets.UTF_8);
        }
        assertNotNull(index);
        assertTrue(index.split("\r\n")[1].endsWith(",\"" + SENTENCE + "\""), index);
    }
}
