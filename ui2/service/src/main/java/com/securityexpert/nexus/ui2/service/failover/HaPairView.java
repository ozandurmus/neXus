package com.securityexpert.nexus.ui2.service.failover;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;

/**
 * Read-only cluster view of a Cisco ASA failover pair or a FortiGate HA cluster, built only from the HA role each member's
 * latest inventory read already stored (ASA "active" / "standby", FortiGate "primary" / "secondary"). No device is asked
 * anything. A role that is missing or not recognised is reported as such, never inferred from the other member or from a
 * hostname. The configuration-sync state is not read here either: it is derived from the readiness check "Configuration
 * sync" the latest stored readiness run already holds (with that run's own time), and is {@code UNKNOWN} without one. It
 * is independent of the role-based pair state.
 */
public final class HaPairView {
    public static final String HEALTHY = "HEALTHY";
    public static final String DEGRADED = "DEGRADED";
    public static final String UNKNOWN = "UNKNOWN";
    public static final String ROLE_UNKNOWN = "unknown";
    /** Stored role words that say the unit itself is not taking part in the pair. */
    private static final Set<String> FAILED_ROLES = Set.of("failed", "not detected", "disabled");

    public static final String IN_SYNC = "IN_SYNC";
    public static final String NOT_IN_SYNC = "NOT_IN_SYNC";
    public static final String BASIS_BOTH_MEMBERS = "BOTH_MEMBERS";
    public static final String BASIS_PRIMARY_REPORT = "PRIMARY_REPORT";
    /** Cisco ASA readiness check 5 carries the title "Configuration sync" (check 4 is "Monitored interfaces"). */
    static final int ASA_SYNC_CHECK_NO = 5;
    /** FortiGate readiness check 4 carries the title "Configuration sync" (check 5 is "Session pickup"). */
    static final int FORTINET_SYNC_CHECK_NO = 4;
    private static final java.util.regex.Pattern REASON_CODE = java.util.regex.Pattern.compile("[A-Z][A-Z0-9_]{0,63}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private HaPairView() {}

    /** {@code claim} is this member's stored pair claim, null without one; its time changes no verdict. */
    public record Member(String deviceId, String role, DeviceSummaryRecord.PairClaim claim) {}
    public record View(String vendor, String state, String reason, String sync, String syncReason, String syncObservedAt,
            String syncBasis, List<Member> members) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("vendor", vendor);
            m.put("state", state);
            m.put("reason", reason);
            m.put("sync", sync);
            m.put("syncReason", syncReason);
            m.put("syncObservedAt", syncObservedAt);
            m.put("syncBasis", syncBasis);
            m.put("members", members.stream().map(member -> {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("device_id", member.deviceId());
                row.put("role", member.role());
                if (member.claim() != null)
                    row.put("pairClaim", java.util.Collections.singletonMap("recorded_at",
                            member.claim().recordedAt().map(Instant::toString).orElse(null)));
                return row;
            }).toList());
            return m;
        }
    }

    /** The two roles a healthy pair of this vendor reports, one each; empty for a vendor with no pair view. */
    private static Set<String> pairRoles(FailoverVendor vendor) {
        return switch (vendor) {
            case CISCO_ASA -> Set.of("active", "standby");
            case FORTINET -> Set.of("primary", "secondary");
            default -> Set.of();
        };
    }

    public static boolean covers(FailoverVendor vendor) {
        return !pairRoles(vendor).isEmpty();
    }

    /** Roles only: the configuration sync was not collected for this pair. */
    public static View of(FailoverVendor vendor, List<DeviceSummaryRecord> members) {
        return build(vendor, members, new Sync(UNKNOWN, "NOT_COLLECTED", null, null));
    }

    /**
     * Roles plus the configuration-sync state of the latest stored readiness run: {@code checksJson} is that run's stored
     * check rows (null when no run exists) and {@code observedAt} its time. No device is asked anything.
     */
    public static View of(FailoverVendor vendor, List<DeviceSummaryRecord> members, String checksJson, Instant observedAt) {
        return build(vendor, members, syncFrom(vendor, checksJson, observedAt));
    }

    private record Sync(String state, String reason, String observedAt, String basis) {}

    private static Sync syncFrom(FailoverVendor vendor, String checksJson, Instant observedAt) {
        String at = observedAt == null ? null : observedAt.toString();
        if (checksJson == null) return new Sync(UNKNOWN, "NO_READINESS_EVIDENCE", at, null);
        int checkNo = switch (vendor) {
            case CISCO_ASA -> ASA_SYNC_CHECK_NO;
            case FORTINET -> FORTINET_SYNC_CHECK_NO;
            default -> -1;
        };
        String defaultBasis = vendor == FailoverVendor.CISCO_ASA ? BASIS_BOTH_MEMBERS : BASIS_PRIMARY_REPORT;
        List<JsonNode> rows = new ArrayList<>();
        try {
            JsonNode all = JSON.readTree(checksJson);
            if (all == null || !all.isArray()) return new Sync(UNKNOWN, "READINESS_NOT_READABLE", at, null);
            for (JsonNode row : all) if (row.path("checkNo").asInt(-1) == checkNo) rows.add(row);
        } catch (Exception e) {
            return new Sync(UNKNOWN, "READINESS_NOT_READABLE", at, null);
        }
        if (checkNo < 0 || rows.isEmpty()) return new Sync(UNKNOWN, "NO_READINESS_EVIDENCE", at, null);
        // The basis is a closed word: FortiGate says it in derived.basis, anything else falls back to the vendor's constant.
        String basis = defaultBasis;
        for (JsonNode row : rows) {
            String b = derived(row).path("basis").asText("");
            if (BASIS_PRIMARY_REPORT.equals(b) || BASIS_BOTH_MEMBERS.equals(b)) { basis = b; break; }
        }
        for (JsonNode row : rows)
            if ("FAIL".equals(row.path("status").asText()))
                return new Sync(NOT_IN_SYNC, reasonOr(row, "SYNC_NOT_DONE"), at, basis);
        boolean allPass = rows.stream().allMatch(r -> "PASS".equals(r.path("status").asText()));
        if (allPass) return new Sync(IN_SYNC, null, at, basis);
        for (JsonNode row : rows)
            if (!"PASS".equals(row.path("status").asText()))
                return new Sync(UNKNOWN, reasonOr(row, "SYNC_NOT_PROVEN"), at, basis);
        return new Sync(UNKNOWN, "SYNC_NOT_PROVEN", at, basis);
    }

    /** The row's derived evidence: an object, or a JSON text holding one; empty when neither. */
    private static JsonNode derived(JsonNode row) {
        JsonNode d = row.path("derived");
        if (d.isTextual()) {
            try { d = JSON.readTree(d.asText()); } catch (Exception e) { return com.fasterxml.jackson.databind.node.MissingNode.getInstance(); }
        }
        return d == null ? com.fasterxml.jackson.databind.node.MissingNode.getInstance() : d;
    }

    private static String reasonOr(JsonNode row, String fallback) {
        String reason = derived(row).path("reason").asText("");
        return REASON_CODE.matcher(reason).matches() ? reason : fallback;
    }

    private static View build(FailoverVendor vendor, List<DeviceSummaryRecord> members, Sync sync) {
        List<Member> rows = new ArrayList<>();
        for (DeviceSummaryRecord m : members.stream().sorted(java.util.Comparator.comparing(DeviceSummaryRecord::deviceId)).toList()) {
            String role = m.observedHaRole().map(r -> r.trim().toLowerCase(Locale.ROOT)).filter(r -> !r.isEmpty()).orElse(ROLE_UNKNOWN);
            rows.add(new Member(m.deviceId(), role, m.haPairClaim().orElse(null)));
        }
        String[] verdict = verdict(vendor, rows);
        return new View(vendor.dbValue(), verdict[0], verdict[1], sync.state(), sync.reason(), sync.observedAt(), sync.basis(),
            List.copyOf(rows));
    }

    private static String[] verdict(FailoverVendor vendor, List<Member> rows) {
        Set<String> expected = pairRoles(vendor);
        if (expected.isEmpty()) return new String[] {UNKNOWN, "VENDOR_NOT_COVERED"};
        if (rows.size() != 2) return new String[] {UNKNOWN, "PAIR_INCOMPLETE"};
        // A reported failed unit is a fact even when the other member's role is missing.
        if (rows.stream().anyMatch(r -> FAILED_ROLES.contains(r.role()))) return new String[] {DEGRADED, "MEMBER_FAILED"};
        if (rows.stream().anyMatch(r -> ROLE_UNKNOWN.equals(r.role()))) return new String[] {UNKNOWN, "ROLE_NOT_OBSERVED"};
        if (rows.stream().anyMatch(r -> !expected.contains(r.role()))) return new String[] {UNKNOWN, "ROLE_NOT_RECOGNISED"};
        if (rows.get(0).role().equals(rows.get(1).role())) return new String[] {DEGRADED, "ROLES_NOT_COMPLEMENTARY"};
        return new String[] {HEALTHY, null};
    }
}
