package com.securityexpert.nexus.ui2.service.failover;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

class HaPairViewTest {
    private static DeviceSummaryRecord member(String id, String vendor, String role) {
        return new DeviceSummaryRecord(id, "gateway", vendor, DeviceEnrollmentState.ENROLLED, Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.ofNullable(role), Optional.of("CLS-TEST-01"));
    }
    private static HaPairView.View asa(String a, String b) {
        return HaPairView.of(FailoverVendor.CISCO_ASA, List.of(member("m2", "cisco_asa", b), member("m1", "cisco_asa", a)));
    }
    private static HaPairView.View forti(String a, String b) {
        return HaPairView.of(FailoverVendor.FORTINET, List.of(member("m1", "fortinet", a), member("m2", "fortinet", b)));
    }

    @Test void asaHealthyPair() {
        var v = asa("active", "standby");
        assertEquals("HEALTHY", v.state());
        assertNull(v.reason());
        assertEquals(List.of(new HaPairView.Member("m1", "active", null), new HaPairView.Member("m2", "standby", null)), v.members());
        assertEquals("UNKNOWN", v.sync());
    }
    @Test void asaPairWithAFailedMember() {
        var v = asa("active", "failed");
        assertEquals("DEGRADED", v.state());
        assertEquals("MEMBER_FAILED", v.reason());
        assertEquals("failed", v.members().get(1).role());
        assertEquals("DEGRADED", asa("failed", null).state());
    }
    @Test void asaMissingDataIsUnknownNeverGuessed() {
        var v = asa("active", null);
        assertEquals("UNKNOWN", v.state());
        assertEquals("ROLE_NOT_OBSERVED", v.reason());
        assertEquals("unknown", v.members().get(1).role());
        assertEquals("UNKNOWN", asa(null, "  ").state());
        assertEquals("ROLE_NOT_RECOGNISED", asa("active", "cold standby").reason());
        assertEquals("PAIR_INCOMPLETE", HaPairView.of(FailoverVendor.CISCO_ASA, List.of(member("m1", "cisco_asa", "active"))).reason());
    }
    @Test void fortiHealthyPairKeepsPrimarySecondaryWords() {
        var v = forti("secondary", "primary");
        assertEquals("HEALTHY", v.state());
        assertEquals("secondary", v.members().get(0).role());
        assertEquals("primary", v.members().get(1).role());
        assertEquals("NOT_COLLECTED", v.syncReason());
    }
    @Test void fortiPairWithBothMembersClaimingPrimaryIsDegraded() {
        var v = forti("primary", "primary");
        assertEquals("DEGRADED", v.state());
        assertEquals("ROLES_NOT_COMPLEMENTARY", v.reason());
        assertEquals("DEGRADED", forti("primary", "failed").state());
    }
    @Test void fortiMissingDataIsUnknownAndAsaWordsAreNotAcceptedForForti() {
        assertEquals("UNKNOWN", forti("primary", null).state());
        assertEquals("ROLE_NOT_RECOGNISED", forti("active", "standby").reason());
    }
    @Test void onlyAsaAndFortiAreCovered() {
        assertTrue(HaPairView.covers(FailoverVendor.CISCO_ASA));
        assertTrue(HaPairView.covers(FailoverVendor.FORTINET));
        assertFalse(HaPairView.covers(FailoverVendor.CHECK_POINT));
        assertFalse(HaPairView.covers(FailoverVendor.PALO_ALTO));
        var map = asa("active", "standby").toMap();
        assertEquals("HEALTHY", map.get("state"));
        assertEquals(2, ((List<?>) map.get("members")).size());
    }

    @Test void aMembersPairClaimTimeIsCarriedPerMemberAndChangesNoVerdict() {
        var at = java.time.Instant.parse("2026-12-01T09:00:00Z");
        var dated = claimed("m1", "active", Optional.of(at));
        var undated = claimed("m2", "standby", Optional.empty());
        var v = HaPairView.of(FailoverVendor.CISCO_ASA, List.of(dated, undated));
        assertEquals("HEALTHY", v.state());
        var members = (List<?>) v.toMap().get("members");
        assertEquals(java.util.Collections.singletonMap("recorded_at", at.toString()), ((java.util.Map<?, ?>) members.get(0)).get("pairClaim"));
        assertEquals(java.util.Collections.singletonMap("recorded_at", null), ((java.util.Map<?, ?>) members.get(1)).get("pairClaim"));
        var none = (List<?>) asa("active", "standby").toMap().get("members");
        assertFalse(((java.util.Map<?, ?>) none.get(0)).containsKey("pairClaim"));
    }
    private static DeviceSummaryRecord claimed(String id, String role, Optional<java.time.Instant> at) {
        return new DeviceSummaryRecord(id, "gateway", "cisco_asa", DeviceEnrollmentState.ENROLLED, Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.of(role), Optional.of("CLS-TEST-01"), Optional.empty(), Optional.empty(), Optional.empty(),
            Optional.empty(), Optional.empty(), Optional.empty(), false, false, Optional.of(new DeviceSummaryRecord.PairClaim(at)));
    }

    // ---- configuration sync from the stored readiness run ----
    private static final java.time.Instant RUN = java.time.Instant.parse("2026-11-30T10:15:00Z");
    private static String row(int no, String status, String derived) {
        return "{\"checkNo\":" + no + ",\"memberRef\":\"opaque\",\"status\":\"" + status + "\",\"derived\":" + derived + "}";
    }
    private static String rows(String... r) { return "[" + String.join(",", r) + "]"; }
    private static HaPairView.View asaSync(String checks) {
        return HaPairView.of(FailoverVendor.CISCO_ASA, List.of(member("m1", "cisco_asa", "active"), member("m2", "cisco_asa", "standby")), checks, RUN);
    }
    private static HaPairView.View fortiSync(String checks) {
        return HaPairView.of(FailoverVendor.FORTINET, List.of(member("m1", "fortinet", "primary"), member("m2", "fortinet", "secondary")), checks, RUN);
    }

    @Test void asaAllPassIsInSyncOnBothMembersWithTheRunTime() {
        var v = asaSync(rows(row(5, "PASS", "{\"reason\":\"SYNC_DONE\"}"), row(5, "PASS", "{\"reason\":\"SYNC_SKIPPED_CONFIG_MATCH\"}")));
        assertEquals("IN_SYNC", v.sync());
        assertNull(v.syncReason());
        assertEquals("BOTH_MEMBERS", v.syncBasis());
        assertEquals("2026-11-30T10:15:00Z", v.syncObservedAt());
        assertEquals("HEALTHY", v.state());
    }
    @Test void asaFailIsNotInSyncWithItsReason() {
        var v = asaSync(rows(row(5, "FAIL", "{\"reason\":\"SYNC_NOT_DONE\"}")));
        assertEquals("NOT_IN_SYNC", v.sync());
        assertEquals("SYNC_NOT_DONE", v.syncReason());
        assertEquals("HEALTHY", v.state(), "the role verdict is independent of the sync state");
    }
    @Test void asaUnknownKeepsItsReasonCode() {
        var v = asaSync(rows(row(5, "UNKNOWN", "{\"reason\":\"CONFIGURATION_STATE_MISSING\"}")));
        assertEquals("UNKNOWN", v.sync());
        assertEquals("CONFIGURATION_STATE_MISSING", v.syncReason());
        assertEquals("BOTH_MEMBERS", v.syncBasis());
    }
    @Test void fortiPassIsInSyncAsThePrimaryReports() {
        var v = fortiSync(rows(row(4, "PASS", "{\"reason\":\"SYNC_DONE\",\"basis\":\"PRIMARY_REPORT\"}")));
        assertEquals("IN_SYNC", v.sync());
        assertEquals("PRIMARY_REPORT", v.syncBasis());
        assertNull(fortiSync(rows(row(4, "PASS", "{}"))).syncReason());
        assertEquals("PRIMARY_REPORT", fortiSync(rows(row(4, "PASS", "{}"))).syncBasis(), "the vendor constant when the row carries none");
    }
    @Test void fortiFailChecksumDiffersIsNotInSync() {
        var v = fortiSync(rows(row(4, "FAIL", "{\"reason\":\"CHECKSUM_DIFFERS\",\"basis\":\"PRIMARY_REPORT\"}")));
        assertEquals("NOT_IN_SYNC", v.sync());
        assertEquals("CHECKSUM_DIFFERS", v.syncReason());
    }
    @Test void failBeatsUnknownAndPassNeverHidesUnknown() {
        var failWins = asaSync(rows(row(5, "UNKNOWN", "{\"reason\":\"CONFIGURATION_STATE_MISSING\"}"), row(5, "FAIL", "{\"reason\":\"SYNC_NOT_DONE\"}")));
        assertEquals("NOT_IN_SYNC", failWins.sync());
        assertEquals("SYNC_NOT_DONE", failWins.syncReason());
        var mixed = asaSync(rows(row(5, "PASS", "{\"reason\":\"SYNC_DONE\"}"), row(5, "UNKNOWN", "{\"reason\":\"SYNC_STATE_NOT_RECOGNISED\"}")));
        assertEquals("UNKNOWN", mixed.sync());
        assertEquals("SYNC_STATE_NOT_RECOGNISED", mixed.syncReason());
        var noReason = asaSync(rows(row(5, "PASS", "{}"), row(5, "NOT_EVALUATED", "{}")));
        assertEquals("UNKNOWN", noReason.sync());
        assertEquals("SYNC_NOT_PROVEN", noReason.syncReason());
    }
    @Test void noReadinessRunIsUnknownWithoutATime() {
        var v = HaPairView.of(FailoverVendor.CISCO_ASA, List.of(member("m1", "cisco_asa", "active"), member("m2", "cisco_asa", "standby")), null, null);
        assertEquals("UNKNOWN", v.sync());
        assertEquals("NO_READINESS_EVIDENCE", v.syncReason());
        assertNull(v.syncObservedAt());
        assertNull(v.syncBasis());
    }
    @Test void unreadableJsonIsNotReadableButKeepsTheRunTime() {
        var v = asaSync("{not json");
        assertEquals("UNKNOWN", v.sync());
        assertEquals("READINESS_NOT_READABLE", v.syncReason());
        assertEquals("2026-11-30T10:15:00Z", v.syncObservedAt());
        assertEquals("READINESS_NOT_READABLE", asaSync("{\"checkNo\":5}").syncReason());
    }
    @Test void aReasonThatIsNotACodeIsReplaced() {
        assertEquals("SYNC_NOT_DONE", asaSync(rows(row(5, "FAIL", "{\"reason\":\"sync not done on FW-TANGO-04\"}"))).syncReason());
        assertEquals("SYNC_NOT_DONE", asaSync(rows(row(5, "FAIL", "{\"reason\":\"1BAD\"}"))).syncReason());
        assertEquals("SYNC_NOT_PROVEN", asaSync(rows(row(5, "UNKNOWN", "{\"reason\":\"a b\"}"))).syncReason());
    }
    @Test void otherChecksAreNeverReadAsSync() {
        // FortiGate check 5 is "Session pickup", ASA check 4 is "Monitored interfaces": a PASS there says nothing about sync.
        var forti = fortiSync(rows(row(5, "PASS", "{\"reason\":\"SESSION_PICKUP_ON\"}"), row(5, "FAIL", "{\"reason\":\"SESSION_PICKUP_OFF\"}")));
        assertEquals("UNKNOWN", forti.sync());
        assertEquals("NO_READINESS_EVIDENCE", forti.syncReason());
        var asa = asaSync(rows(row(4, "PASS", "{\"reason\":\"MONITORED_OK\"}")));
        assertEquals("UNKNOWN", asa.sync());
        // ...and the other vendor's number is not this vendor's sync check.
        assertEquals("UNKNOWN", asaSync(rows(row(4, "PASS", "{}"))).sync());
        assertEquals("UNKNOWN", fortiSync(rows(row(5, "PASS", "{}"))).sync());
    }
    @Test void twoArgumentOfStillAnswersNotCollected() {
        var v = asa("active", "standby");
        assertEquals("UNKNOWN", v.sync());
        assertEquals("NOT_COLLECTED", v.syncReason());
        assertNull(v.syncObservedAt());
        assertNull(v.syncBasis());
        var map = v.toMap();
        assertTrue(map.containsKey("syncObservedAt"));
        assertTrue(map.containsKey("syncBasis"));
    }
    @Test void syncDoesNotChangeTheRoleVerdict() {
        var ok = rows(row(5, "PASS", "{\"reason\":\"SYNC_DONE\"}"));
        var degraded = HaPairView.of(FailoverVendor.CISCO_ASA, List.of(member("m1", "cisco_asa", "active"), member("m2", "cisco_asa", "failed")), ok, RUN);
        assertEquals("DEGRADED", degraded.state());
        assertEquals("IN_SYNC", degraded.sync());
    }
}
