package com.securityexpert.nexus.ui2.service.policy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.device.DeviceReadRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;

/**
 * Read-only answer of {@code GET /api/v2/policy/local-gateways/coverage}: which enrolled Cisco ASA / FortiGate gateways are
 * not in the policy counts, and why (PO_DECISION_RECORD_2026_11_14_ASA_FORTIGATE_POLICY_MODEL.md decision 6; unknown coverage is
 * not a claim). The counts and the opaque ids come from {@link LocalFirewallPolicyService#gatewayCoverageDetail()}, the
 * display names from the inventory ({@link DeviceReadRepository#listAll()}); a name is a label, never a join key.
 *
 * <p>The body carries a display name, a closed reason word and a collection time per gateway, never a device id, serial or
 * address. A vendor whose list has not run yet is {@code NOT_READ_YET}, never zero. Nothing is computed on the request
 * path beyond one id query per vendor and one inventory read: the list build is the background pass's.</p>
 */
@Service
public final class PolicyGatewayCoverageService {
    /** At most this many gateways are listed per vendor; the rest is {@code more}. */
    static final int LIST_CAP = 50;
    /** Vendor key, in the order the answer prints them. */
    private static final List<String> VENDORS = List.of("cisco_asa", "fortinet");
    /** Reason order on the screen: an unreadable stored configuration before a gateway never stored. */
    private static final Map<String, Integer> REASON_ORDER = Map.of(
        LocalFirewallPolicyService.STORED_CONFIGURATION_NOT_READABLE, 0, LocalFirewallPolicyService.NO_STORED_CONFIGURATION, 1);
    /** The name of a gateway whose inventory row carries no hostname. */
    static final String UNNAMED = "UNKNOWN";

    private final LocalFirewallPolicyService local;
    private final DeviceReadRepository devices;

    @Autowired
    public PolicyGatewayCoverageService(LocalFirewallPolicyService local, DeviceRepository devices) {
        this(local, (DeviceReadRepository) devices);
    }

    /** Explicit wiring (tests and composition): the inventory is read with {@code listAll} only. */
    public PolicyGatewayCoverageService(LocalFirewallPolicyService local, DeviceReadRepository devices) {
        this.local = local; this.devices = devices;
    }

    /** The response body; masking for the replay viewer is applied by {@link PolicyPrivacy}. Throws {@link IllegalStateException} when unreadable. */
    public PolicyResponse view() {
        Map<String, LocalFirewallPolicyService.GatewayCoverageDetail> detail = local.gatewayCoverageDetail();
        Map<String, String> names = new HashMap<>();
        if (detail.values().stream().anyMatch(d -> !d.gateways().isEmpty())) {
            try {
                for (DeviceSummaryRecord device : devices.listAll())
                    device.observedHostname().filter(n -> !n.isBlank()).ifPresent(n -> names.put(device.deviceId(), n));
            } catch (RuntimeException unavailable) {
                throw new IllegalStateException("LOCAL_POLICY_COVERAGE_UNAVAILABLE");
            }
        }
        Map<String, Object> vendors = new LinkedHashMap<>();
        boolean any = false;
        for (String vendor : VENDORS) {
            var one = detail.get(vendor);
            if (one == null) {
                vendors.put(vendor, Map.of("state", "NOT_READ_YET"));
                continue;
            }
            any = true;
            record Row(String name, String reason, String lastRunAt, String deviceId) {}
            List<Row> rows = new ArrayList<>();
            for (var gateway : one.gateways())
                rows.add(new Row(names.getOrDefault(gateway.deviceId(), UNNAMED), gateway.reason(), gateway.lastRunAt(), gateway.deviceId()));
            // Reason, then name; the opaque id only breaks a tie and is never sent.
            rows.sort(Comparator.<Row>comparingInt(r -> REASON_ORDER.getOrDefault(r.reason(), 9))
                .thenComparing(Row::name).thenComparing(Row::deviceId));
            List<Map<String, Object>> listed = new ArrayList<>();
            for (Row row : rows.stream().limit(LIST_CAP).toList()) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("name", row.name());
                entry.put("reason", row.reason());
                entry.put("lastRunAt", row.lastRunAt());
                listed.add(entry);
            }
            var counts = one.counts();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("state", "READY");
            out.put("enrolled", counts.enrolled());
            out.put("listed", counts.listed());
            out.put("noStoredConfiguration", counts.noStoredConfiguration());
            out.put("notReadable", counts.notReadable());
            out.put("gateways", listed);
            out.put("more", Math.max(0, counts.noStoredConfiguration() + counts.notReadable() - listed.size()));
            vendors.put(vendor, out);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("state", any ? "READY" : "NOT_READ_YET");
        body.put("vendors", vendors);
        return new PolicyResponse(body);
    }
}
