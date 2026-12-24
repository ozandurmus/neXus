package com.securityexpert.nexus.ui2.persistence.ipam;

import java.time.Instant;
import java.util.List;

/**
 * The data center network table and the VRF mapping (V436, PO 2026-12-24). The table is replaced as a whole by each upload;
 * the mapping says which firewall policy stands in front of a VRF, or that the VRF is on a switch without a firewall. Both
 * are an operator classification, never evidence and never an identity or authorization input. A VRF is compared exactly as
 * written. {@code toString} of the records prints no network or name.
 */
public interface DcNetworkRepository {

    String UPLOAD_ACTION = "ipam_dc_network_upload";
    String MAPPING_ACTION = "ipam_vrf_mapping_write";

    /** One row of the table. {@code network} and {@code secondSiteNetwork} are canonical CIDR; everything else may be absent. */
    record Row(String vlanId, String vlanName, String network, String vrf, String vlanGroup, String tenant,
            String secondSiteNetwork) {
        @Override
        public String toString() {
            return "Row[redacted]";
        }
    }

    record Stored(String id, Row row, Instant importedAt) {
        @Override
        public String toString() {
            return "Stored[id=" + id + "]";
        }
    }

    enum Target { POLICY, SWITCH }

    /** {@code policyId} is set for {@link Target#POLICY} only. */
    record VrfMapping(String vrf, Target target, String policyId) {
        @Override
        public String toString() {
            return "VrfMapping[target=" + target + "]";
        }
    }

    /** Every row, ordered by network. */
    List<Stored> rows();

    /** Replaces the whole table with {@code rows}, in one transaction. */
    void replace(String actor, Instant at, List<Row> rows);

    List<VrfMapping> mappings();

    /** Adds or changes {@code set} and removes the mappings of {@code removed}, in one transaction. */
    void saveMappings(String actor, List<VrfMapping> set, List<String> removed);
}
