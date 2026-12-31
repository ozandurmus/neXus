package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.InventoryProvenance;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The inventory provenance of stored metadata: old and new stored forms read, and the masked view keeps the new count and time. */
class PolicyInventoryProvenanceTest {
    private final ObjectMapper json = new ObjectMapper();

    @Test void storedProvenanceWithoutTheTooOldFieldsReadsAsNone() throws Exception {
        var provenance = json.readValue("{\"resolvedObjects\":2,\"oldestCollectedAt\":\"2026-11-04T12:00:00Z\"}", InventoryProvenance.class);
        assertEquals(new InventoryProvenance(2, "2026-11-04T12:00:00Z", 0, null), provenance);
    }

    @Test void theTooOldFieldsSurviveTheStoredRoundTripAndTheMaskedProjection() throws Exception {
        var metadata = new Metadata("policy-1", "mds-1", "MDS mds-1", "CP", "domain-1", "DOM-TANGO-01", "OBJ-POLICY-01",
                "2026-11-04T12:00:00Z", "", List.of(), new InventoryProvenance(1, "2026-11-04T10:00:00Z", 3, "2026-11-01T12:00:00Z"));
        assertEquals(metadata, json.readValue(json.writeValueAsString(metadata), Metadata.class));
        var masked = (Map<?, ?>) PolicyPrivacy.mask(json.convertValue(metadata.inventoryProvenance(), Map.class), "inventoryProvenance",
                new TopologyNamePseudonymizer(new byte[32]), new SubnetPreservingIpMasker(new byte[32]));
        assertEquals(3, masked.get("tooOldMissing"));
        assertEquals("2026-11-01T12:00:00Z", masked.get("tooOldCollectedAt"));
    }
}
