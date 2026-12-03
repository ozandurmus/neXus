package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The acknowledgement of a log finding as the aiview persona reads it: the operator's note is free text from a person and goes
 * through the same free-text masking as a suppression reason, and the acknowledging principal becomes the user token. Neither a
 * planted name, a planted address nor the raw principal appears in the masked body; the closed shape and the time are kept.
 */
class LogFindingAcknowledgementMaskingTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String RAW_NAME = "synth-gw-payments-01";
    private static final String RAW_ADDRESS = "198.51.100.77";
    private static final String RAW_PRINCIPAL = "synthetic.operator.one";

    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final LogFindingReadService service = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC));

    @SuppressWarnings("unchecked")
    private Map<String, Object> acknowledged(String note) {
        String id = "a".repeat(32);
        repo.findings.put(id, new FindingRow(id, "FW-TANGO-04", "cp_messages", "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "", DAY,
                DAY.atTime(1, 0), DAY.atTime(2, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false,
                List.of(), "0123456789abcdef", "NOT_EVALUABLE", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1",
                "OPEN", null, null, NOW, NOW));
        repo.acknowledgeAt = Instant.parse("2026-11-24T10:15:00Z");
        service.acknowledge(RAW_PRINCIPAL, id, note);
        return (Map<String, Object>) service.findings("FW-TANGO-04", null, null, 7, 50).body();
    }

    private static PrivacyMaskingResponseBodyAdvice advice(TopologyNamePseudonymizer pseudonymizer) {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "ack", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        return new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), pseudonymizer);
    }

    @Test
    @SuppressWarnings("unchecked")
    void aPlantedNameAndAddressInTheNoteAndTheRawPrincipalNeverReachTheMaskedView() {
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "ack", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        TopologyNamePseudonymizer pseudonymizer = new TopologyNamePseudonymizer(key);
        pseudonymizer.maskDeviceName(RAW_NAME, null); // the name is registered, as every device name is before a text is masked
        Map<String, Object> raw = acknowledged("moved traffic off " + RAW_NAME + " via " + RAW_ADDRESS + ", ticket 42");
        var rawAck = (Map<String, Object>) ((List<Map<String, Object>>) raw.get("findings")).get(0).get("acknowledgement");
        assertEquals(RAW_PRINCIPAL, rawAck.get("by"), "the normal view shows the principal as stored");
        assertTrue(String.valueOf(rawAck.get("note")).contains(RAW_NAME));

        var masked = (Map<String, Object>) advice(pseudonymizer).maskObject(raw, null);
        var maskedAck = (Map<String, Object>) ((List<Map<String, Object>>) masked.get("findings")).get(0).get("acknowledgement");
        assertEquals(rawAck.keySet(), maskedAck.keySet(), "aiview gets the same closed shape");
        assertEquals("2026-11-24T10:15:00Z", maskedAck.get("at"), "the time is a product fact");
        assertNotEquals(RAW_PRINCIPAL, maskedAck.get("by"));
        assertFalse(masked.toString().contains(RAW_PRINCIPAL), "the raw principal appears nowhere in the masked body");
        assertFalse(masked.toString().contains(RAW_NAME), "the planted name appears nowhere in the masked body");
        assertFalse(masked.toString().contains(RAW_ADDRESS), "the planted address appears nowhere in the masked body");
        assertTrue(String.valueOf(maskedAck.get("note")).contains("ticket 42"), "the rest of the note is kept");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aNoteThatWasNotWrittenStaysNullAndTheMaskedShapeIsUnchanged() {
        Map<String, Object> raw = acknowledged(null);
        var masked = (Map<String, Object>) advice(new TopologyNamePseudonymizer(new byte[32])).maskObject(raw, null);
        var ack = (Map<String, Object>) ((List<Map<String, Object>>) masked.get("findings")).get(0).get("acknowledgement");
        assertNull(ack.get("note"));
        assertEquals(java.util.Set.of("at", "by", "note"), ack.keySet());
        assertFalse(masked.toString().contains(RAW_PRINCIPAL));
    }
}
