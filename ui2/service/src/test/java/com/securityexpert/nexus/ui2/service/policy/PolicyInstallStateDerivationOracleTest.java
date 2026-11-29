package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.AsaInput;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.DerivedStatus;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.DomainGatewayInventory;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.FortiGateInput;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.Request;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.StoredEvidence;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;

import static com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Decision-table oracle for the five state-derivation functions of {@link PolicyInstallMonitoringService} against the
 * FROZEN contract {@code OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md} (sections 2.1, 2.2, 3.1 to
 * 3.4 with the ASA amendments). The reference models below are written from the contract's ordered tables, not copied
 * from the production methods; every input space is enumerated (no randomness) except the aggregate evidence of
 * part 7 and the odd-string fuzz, which use a fixed-seed generator. Every failure prints the input tuple. All names
 * are synthetic.
 */
class PolicyInstallStateDerivationOracleTest {

    private static final Instant BASE = Instant.parse("2026-11-20T12:00:00Z");
    private static final String PKG = "PKG-SYNTHETIC-01";
    private static final String DG = "DG-SYNTHETIC-01";

    // ------------------------------------------------------------------------------------------------ models

    /** Expected answer; {@code reason} is exact when the contract quotes the text, otherwise null (property only). */
    private record Exp(String state, String parity, String reason) {}

    private static DevicePolicyInstall direct(Optional<String> name, Optional<Instant> installedAt) {
        return new DevicePolicyInstall("dev-synthetic-1", name, installedAt.map(Instant::toString), installedAt,
                "cp_policy_install_cpstat", Optional.of(BASE));
    }

    private static boolean contextIsVs0(String ctx) {
        String c = ctx == null ? "" : ctx.trim();
        return switch (c.toLowerCase(Locale.ROOT)) {
            case "", "0", "vs0", "physical" -> true;
            default -> false;
        };
    }

    /** Contract 3.1, first matching step wins. */
    private static Exp cpModel(String pkg, String ctx, Boolean claimed, DevicePolicyInstall d, Instant change) {
        if (!contextIsVs0(ctx)) {
            return new Exp(STATE_UNKNOWN, null, REASON_NEEDS_UNAPPROVED_READ_GI1);
        }
        if (d == null) {
            return Boolean.TRUE.equals(claimed)
                    ? new Exp(STATE_UNKNOWN, null, REASON_MANAGEMENT_ONLY)
                    : new Exp(STATE_UNKNOWN, null, "Direct gateway cpstat policy read not collected yet");
        }
        String reported = d.policyName().orElse("").trim();
        if (reported.isEmpty() || reported.equals("-") || reported.equalsIgnoreCase("none")) {
            return new Exp(STATE_NOT_INSTALLED, null, "Gateway reports no installed policy");
        }
        if (pkg == null || !reported.equals(pkg)) {
            return new Exp(STATE_NOT_INSTALLED, null, null);
        }
        if (d.installedAt().isEmpty()) {
            return new Exp(STATE_UNKNOWN, null, "Gateway cpstat policy read has no parseable install timestamp");
        }
        if (change == null) {
            return new Exp(STATE_UNKNOWN, null, "Package last change timestamp is unknown");
        }
        return change.compareTo(d.installedAt().get()) > 0
                ? new Exp(STATE_OUT_OF_DATE, null, "Package changed after gateway installation timestamp")
                : new Exp(STATE_INSTALLED, null, "Direct gateway cpstat corroborates package name and install timestamp");
    }

    /** Contract 3.2, first matching step wins. */
    private static Exp panModel(String dg, String sync, boolean enrolled, DevicePolicyInstall d, Instant change) {
        String s = sync == null ? "" : sync.trim().toUpperCase(Locale.ROOT);
        if (s.equals("OUT_OF_SYNC")) {
            return new Exp(STATE_OUT_OF_DATE, null, "Panorama device-group shared policy status is OUT_OF_SYNC");
        }
        if (!s.equals("IN_SYNC")) {
            return new Exp(STATE_UNKNOWN, null, REASON_NEEDS_UNAPPROVED_READ_GI2);
        }
        if (!enrolled || d == null || d.installedAt().isEmpty()) {
            return new Exp(STATE_UNKNOWN, null, REASON_MANAGEMENT_ONLY);
        }
        String reported = d.policyName().orElse("").trim();
        if (!reported.isEmpty() && !reported.equals(dg)) {
            return new Exp(STATE_NOT_INSTALLED, null, null);
        }
        if (change != null && change.compareTo(d.installedAt().get()) > 0) {
            return new Exp(STATE_OUT_OF_DATE, null,
                    "Device group rules changed after firewall's latest commit timestamp");
        }
        return new Exp(STATE_INSTALLED, null, "Panorama IN_SYNC corroborated by direct firewall commit job timestamp");
    }

    /** Contract 3.3 with the amendments of 2026-11-18 (b) and 2026-11-19: never INSTALLED, OUT_OF_DATE or NOT_INSTALLED. */
    private static Exp asaModel(String relation, boolean newerChanged) {
        String r = relation == null ? "" : relation.trim().toUpperCase(Locale.ROOT);
        if (r.isEmpty() || r.equals("NOT_EVALUABLE") || newerChanged) {
            return new Exp(STATE_UNKNOWN, null, null);
        }
        return switch (r) {
            case "MATCH" -> new Exp(STATE_SAVED, null, "running-config matches startup-config");
            case "MISMATCH" -> new Exp(STATE_UNSAVED, null,
                    "running-config differs from startup-config (unsaved running configuration changes)");
            default -> new Exp(STATE_UNKNOWN, null, null);
        };
    }

    private static boolean ci(String value, String expected) {
        return value != null && value.equalsIgnoreCase(expected);
    }

    /** Contract 3.4; the order between the EQUAL and DIFFER conditions is not written down (see the OBSERVED pins). */
    private static Exp fgtModel(String status, String sums, String reason) {
        boolean blankSums = sums == null || sums.isBlank();
        if (ci(sums, "MATCH") || (ci(status, "PASS") && blankSums)) {
            return new Exp(STATE_NOT_APPLICABLE, PARITY_EQUAL, "FortiOS applies changes immediately; HA cluster checksums equal");
        }
        if (ci(sums, "MISMATCH") || ci(reason, "CHECKSUM_DIFFERS")) {
            return new Exp(STATE_NOT_APPLICABLE, PARITY_DIFFER, "FortiOS applies changes immediately; HA cluster checksums differ");
        }
        return new Exp(STATE_NOT_APPLICABLE, PARITY_UNKNOWN,
                "FortiOS applies changes immediately; HA cluster checksum parity unknown");
    }

    // ------------------------------------------------------------------------------------------------ helpers

    private static final class Tally {
        final Map<String, Integer> states = new TreeMap<>();
        final Map<String, Integer> parities = new TreeMap<>();
        int tuples;

        void add(DerivedStatus s) {
            tuples++;
            states.merge(s.state(), 1, Integer::sum);
            if (s.haParity() != null) {
                parities.merge(s.haParity(), 1, Integer::sum);
            }
        }

        int state(String s) {
            return states.getOrDefault(s, 0);
        }

        @Override
        public String toString() {
            return tuples + " tuples " + states + " parity " + parities;
        }
    }

    private static void assertMatches(String tuple, Exp exp, DerivedStatus got) {
        assertEquals(exp.state(), got.state(), "state for " + tuple);
        assertEquals(exp.parity(), got.haParity(), "haParity for " + tuple);
        assertFalse(got.reason().isBlank(), "reason is blank for " + tuple);
        if (exp.reason() != null) {
            assertEquals(exp.reason(), got.reason(), "reason for " + tuple);
        }
        if (STATE_UNKNOWN.equals(got.state())) {
            assertFalse(got.reason().isBlank(), "UNKNOWN without a reason for " + tuple);
        }
        if (got.haParity() != null) {
            assertEquals(STATE_NOT_APPLICABLE, got.state(), "parity on a non-NOT_APPLICABLE state for " + tuple);
        }
    }

    private static Optional<String> opt(String s) {
        return Optional.ofNullable(s);
    }

    // ------------------------------------------------------------------------------------------------ 2. Check Point

    private static final String[] CP_CONTEXTS = {null, "", " ", "0", "VS0", "vs0", "vs_0", "physical", "PHYSICAL", "1", "VS1",
            "12", "0 ", "VS0​"};
    private static final Boolean[] CP_CLAIMS = {null, Boolean.TRUE, Boolean.FALSE};
    private static final String[] CP_PACKAGES = {null, PKG};

    /** The reported names; the second element describes the case. */
    private static final String[][] CP_NAMES = {
            {null, "policy name absent"}, {"", "empty"}, {"   ", "blank"}, {"-", "dash"}, {"none", "none"}, {"NONE", "NONE"},
            {"PKG-OTHER-02", "different name"}, {"pkg-synthetic-01", "same name, other case"},
            {"  " + PKG + "  ", "same name with surrounding spaces"}, {PKG, "same name"}};

    private static Tally checkPointTally() {
        Tally tally = new Tally();
        // installedAt options are given relative to the package change time C = BASE: absent, before, equal, after.
        Optional<Instant>[] installs = optionals(null, BASE.minus(1, ChronoUnit.HOURS), BASE, BASE.plus(1, ChronoUnit.HOURS));
        // change options relative to the install time: unknown, hours before, equal, one nanosecond after, hours after.
        Instant[] changes = {null, BASE.minus(2, ChronoUnit.HOURS), BASE, BASE.plusNanos(1), BASE.plus(2, ChronoUnit.HOURS)};
        for (String ctx : CP_CONTEXTS) {
            for (Boolean claim : CP_CLAIMS) {
                for (String pkg : CP_PACKAGES) {
                    for (Instant change : changes) {
                        // directInstall absent
                        run(tally, pkg, ctx, claim, null, change, "no direct record");
                        for (String[] name : CP_NAMES) {
                            for (Optional<Instant> at : installs) {
                                DevicePolicyInstall d = direct(opt(name[0]), at);
                                run(tally, pkg, ctx, claim, d, change, name[1] + ", installedAt=" + at.orElse(null));
                            }
                        }
                    }
                }
            }
        }
        return tally;
    }

    @SuppressWarnings("unchecked")
    private static Optional<Instant>[] optionals(Instant... values) {
        Optional<Instant>[] out = new Optional[values.length];
        for (int i = 0; i < values.length; i++) {
            out[i] = Optional.ofNullable(values[i]);
        }
        return out;
    }

    private static void run(Tally tally, String pkg, String ctx, Boolean claim, DevicePolicyInstall d, Instant change, String what) {
        String tuple = "CP[pkg=" + pkg + ", ctx=" + ctx + ", claim=" + claim + ", " + what + ", change=" + change + "]";
        DerivedStatus got = deriveCheckPointState(pkg, ctx, claim, d, change);
        assertMatches(tuple, cpModel(pkg, ctx, claim, d, change), got);
        tally.add(got);
        assertEquals(requiresCheckPointPerVsRead(ctx), !contextIsVs0(ctx), "requiresCheckPointPerVsRead for " + tuple);

        if (STATE_INSTALLED.equals(got.state())) {
            assertTrue(contextIsVs0(ctx), "INSTALLED outside VS0: " + tuple);
            assertNotNull(d, "INSTALLED without a direct record: " + tuple);
            assertEquals(pkg, d.policyName().orElse("").trim(), "INSTALLED with a different or absent name: " + tuple);
            assertTrue(d.installedAt().isPresent(), "INSTALLED without install timestamp: " + tuple);
            assertNotNull(change, "INSTALLED with unknown package change time: " + tuple);
            assertFalse(change.isAfter(d.installedAt().get()), "INSTALLED although the package changed later: " + tuple);
        }
        if (change != null && d != null && d.installedAt().isPresent() && STATE_INSTALLED.equals(got.state())) {
            assertTrue(change.compareTo(d.installedAt().get()) <= 0, "equal or earlier change only: " + tuple);
        }
        // A management claim alone never changes the answer, except the reason constant MANAGEMENT_ONLY.
        for (Boolean other : CP_CLAIMS) {
            DerivedStatus alt = deriveCheckPointState(pkg, ctx, other, d, change);
            assertEquals(got.state(), alt.state(), "claim changed the state: " + tuple + " vs claim=" + other);
            assertEquals(got.haParity(), alt.haParity(), "claim changed the parity: " + tuple);
            boolean claimMayShowInReason = d == null && contextIsVs0(ctx);
            if (!claimMayShowInReason) {
                assertEquals(got.reason(), alt.reason(), "claim changed the reason: " + tuple + " vs claim=" + other);
            } else {
                boolean mgmt = REASON_MANAGEMENT_ONLY.equals(alt.reason());
                assertEquals(Boolean.TRUE.equals(other), mgmt, "MANAGEMENT_ONLY exactly when claimed: " + tuple);
            }
        }
    }

    @Test
    void checkPointTableMatchesTheContractForEveryInputTuple() {
        Tally tally = checkPointTally();
        assertTrue(tally.tuples > 10_000, tally.toString());
        for (String s : List.of(STATE_INSTALLED, STATE_OUT_OF_DATE, STATE_NOT_INSTALLED, STATE_UNKNOWN)) {
            assertTrue(tally.state(s) >= 50, "floor for " + s + ": " + tally);
        }
        assertEquals(0, tally.state(STATE_SAVED) + tally.state(STATE_UNSAVED) + tally.state(STATE_NOT_APPLICABLE), tally.toString());
    }

    @Test
    void checkPointEqualTimestampsAreInstalledAndStrictlyLaterChangeIsOutOfDate() {
        DevicePolicyInstall d = direct(Optional.of(PKG), Optional.of(BASE));
        assertEquals(STATE_INSTALLED, deriveCheckPointState(PKG, "0", null, d, BASE).state());
        assertEquals(STATE_INSTALLED, deriveCheckPointState(PKG, "0", null, d, BASE.minusNanos(1)).state());
        assertEquals(STATE_OUT_OF_DATE, deriveCheckPointState(PKG, "0", null, d, BASE.plusNanos(1)).state());
    }

    /** Contract 3.1 step 3: names are compared after trimming the reported one; a null package is NOT_INSTALLED. */
    @Test
    void checkPointNameComparisonTrimsTheReportedNameOnlyAndNullPackageIsNotInstalled() {
        Instant at = BASE;
        assertEquals(STATE_INSTALLED, deriveCheckPointState(PKG, "", null, direct(Optional.of("  " + PKG + " "), Optional.of(at)), at).state());
        assertEquals(STATE_NOT_INSTALLED, deriveCheckPointState(PKG, "", null, direct(Optional.of(PKG.toLowerCase(Locale.ROOT)), Optional.of(at)), at).state());
        assertEquals(STATE_NOT_INSTALLED, deriveCheckPointState(null, "", null, direct(Optional.of(PKG), Optional.of(at)), at).state());
        // a package name that carries surrounding spaces is not trimmed: the reported (trimmed) name cannot equal it
        assertEquals(STATE_NOT_INSTALLED, deriveCheckPointState(" " + PKG, "", null, direct(Optional.of(PKG), Optional.of(at)), at).state());
    }

    /** Contract 3.1 step 1 names the VS0 contexts: "", "0", "VS0", "physical". Any other token needs the per-VS read. */
    @Test
    void checkPointContextOutsideTheContractsVs0ListNeedsTheUnapprovedPerVsRead() {
        DevicePolicyInstall d = direct(Optional.of(PKG), Optional.of(BASE));
        for (String ctx : new String[] {"vs_0", "VS_0", "1", "VS1", "12", "0 ", "VS0​", "vs-0", "00", "VS00"}) {
            DerivedStatus got = deriveCheckPointState(PKG, ctx, Boolean.TRUE, d, BASE);
            assertEquals(STATE_UNKNOWN, got.state(), "context " + ctx);
            assertEquals(REASON_NEEDS_UNAPPROVED_READ_GI1, got.reason(), "context " + ctx);
        }
        for (String ctx : new String[] {null, "", " ", "0", "VS0", "vs0", "physical", "PHYSICAL"}) {
            assertEquals(STATE_INSTALLED, deriveCheckPointState(PKG, ctx, null, d, BASE).state(), "context " + ctx);
        }
    }

    // ------------------------------------------------------------------------------------------------ 3. Palo Alto

    private static final String[] PAN_SYNC = {null, "", "UNKNOWN", "in_sync", " IN_SYNC ", "IN_SYNC", "OUT_OF_SYNC", "out_of_sync",
            "other", " IN_SYNC", "IN_SYNC​"};
    private static final String[] PAN_DG = {null, "", DG};

    private static Tally paloAltoTally() {
        Tally tally = new Tally();
        List<Map.Entry<String, DevicePolicyInstall>> directs = new ArrayList<>();
        directs.add(entry("absent", null));
        directs.add(entry("present, no install time, no name", direct(Optional.empty(), Optional.empty())));
        directs.add(entry("present, no install time, equal name", direct(Optional.of(DG), Optional.empty())));
        for (String[] name : new String[][] {{null, "name absent"}, {"", "name empty"}, {"  ", "name blank"}, {DG, "name equal"},
                {" " + DG + " ", "name equal with spaces"}, {"DG-OTHER-02", "name different"}, {DG.toLowerCase(Locale.ROOT), "name other case"}}) {
            directs.add(entry(name[1] + ", installed at BASE", direct(opt(name[0]), Optional.of(BASE))));
        }
        Instant[] changes = {null, BASE.minus(1, ChronoUnit.HOURS), BASE, BASE.plus(1, ChronoUnit.HOURS)};
        for (String sync : PAN_SYNC) {
            for (boolean enrolled : new boolean[] {true, false}) {
                for (Map.Entry<String, DevicePolicyInstall> d : directs) {
                    for (String dg : PAN_DG) {
                        for (Instant change : changes) {
                            String tuple = "PAN[sync=" + sync + ", enrolled=" + enrolled + ", direct=" + d.getKey() + ", dg=" + dg
                                    + ", change=" + change + "]";
                            DerivedStatus got = derivePaloAltoState(dg, sync, enrolled, d.getValue(), change);
                            assertMatches(tuple, panModel(dg, sync, enrolled, d.getValue(), change), got);
                            tally.add(got);
                            String s = sync == null ? "" : sync.trim().toUpperCase(Locale.ROOT);
                            if ("OUT_OF_SYNC".equals(s)) {
                                assertEquals(STATE_OUT_OF_DATE, got.state(), tuple);
                            }
                            if (STATE_INSTALLED.equals(got.state())) {
                                DevicePolicyInstall dv = d.getValue();
                                assertEquals("IN_SYNC", s, "INSTALLED without IN_SYNC: " + tuple);
                                assertTrue(enrolled, "INSTALLED for an unenrolled target: " + tuple);
                                assertNotNull(dv, "INSTALLED without direct evidence: " + tuple);
                                assertTrue(dv.installedAt().isPresent(), "INSTALLED without install time: " + tuple);
                                String reported = dv.policyName().orElse("").trim();
                                assertTrue(reported.isEmpty() || reported.equals(dg), "INSTALLED with a different name: " + tuple);
                                assertFalse(change != null && change.isAfter(dv.installedAt().get()),
                                        "INSTALLED although the group changed later: " + tuple);
                            }
                            if ("IN_SYNC".equals(s) && (!enrolled || d.getValue() == null || d.getValue().installedAt().isEmpty())) {
                                assertEquals(STATE_UNKNOWN, got.state(), tuple);
                                assertEquals(REASON_MANAGEMENT_ONLY, got.reason(), tuple);
                            }
                            if (!"IN_SYNC".equals(s) && !"OUT_OF_SYNC".equals(s)) {
                                assertEquals(STATE_UNKNOWN, got.state(), tuple);
                                assertEquals(REASON_NEEDS_UNAPPROVED_READ_GI2, got.reason(), tuple);
                            }
                        }
                    }
                }
            }
        }
        return tally;
    }

    private static Map.Entry<String, DevicePolicyInstall> entry(String key, DevicePolicyInstall value) {
        return new java.util.AbstractMap.SimpleEntry<>(key, value);
    }

    @Test
    void paloAltoTableMatchesTheContractForEveryInputTuple() {
        Tally tally = paloAltoTally();
        assertTrue(tally.tuples > 1_500, tally.toString());
        for (String s : List.of(STATE_INSTALLED, STATE_OUT_OF_DATE, STATE_NOT_INSTALLED, STATE_UNKNOWN)) {
            assertTrue(tally.state(s) >= 50, "floor for " + s + ": " + tally);
        }
    }

    /** Contract 3.2 step 2: a reported name that does not match the device group name is NOT_INSTALLED, also when the group name is unknown. */
    @Test
    void paloAltoReportedNameWithoutAMatchingGroupNameNeverInstalls() {
        DevicePolicyInstall d = direct(Optional.of("DG-OTHER-02"), Optional.of(BASE));
        for (String dg : new String[] {null, "", DG}) {
            assertEquals(STATE_NOT_INSTALLED, derivePaloAltoState(dg, "IN_SYNC", true, d, BASE).state(), "dg=" + dg);
        }
    }

    // ------------------------------------------------------------------------------------------------ 4. Cisco ASA

    private static final String[] ASA_RELATIONS = {null, "", "match", " MATCH ", "MATCH", "MISMATCH", "mismatch", "NOT_EVALUABLE",
            "garbage"};

    private static Tally asaTally() {
        Tally tally = new Tally();
        Set<String> unknownReasons = new HashSet<>();
        for (String relation : ASA_RELATIONS) {
            for (boolean newer : new boolean[] {false, true}) {
                String tuple = "ASA[relation=" + relation + ", newerChanged=" + newer + "]";
                DerivedStatus got = deriveCiscoAsaState(relation, newer);
                assertMatches(tuple, asaModel(relation, newer), got);
                tally.add(got);
                assertTrue(List.of(STATE_SAVED, STATE_UNSAVED, STATE_UNKNOWN).contains(got.state()), "ASA state set: " + tuple);
                String r = relation == null ? "" : relation.trim().toUpperCase(Locale.ROOT);
                if (STATE_SAVED.equals(got.state())) {
                    assertEquals("MATCH", r, tuple);
                    assertFalse(newer, tuple);
                }
                if (STATE_UNSAVED.equals(got.state())) {
                    assertEquals("MISMATCH", r, tuple);
                    assertFalse(newer, tuple);
                }
                if (newer && (r.equals("MATCH") || r.equals("MISMATCH"))) {
                    assertEquals(STATE_UNKNOWN, got.state(), "a newer changed run makes a known relation UNKNOWN: " + tuple);
                }
                if (r.isEmpty()) {
                    assertEquals(STATE_UNKNOWN, got.state(), "no relation is never UNSAVED: " + tuple);
                }
                if (STATE_UNKNOWN.equals(got.state())) {
                    unknownReasons.add(got.reason());
                }
            }
        }
        // the reason names which cause: no relation, not evaluable, changed since, unrecognised
        assertEquals(4, unknownReasons.size(), "four distinct UNKNOWN causes: " + unknownReasons);
        return tally;
    }

    @Test
    void ciscoAsaTableMatchesTheContractForEveryInputTuple() {
        Tally tally = asaTally();
        assertEquals(ASA_RELATIONS.length * 2, tally.tuples);
        for (String s : List.of(STATE_SAVED, STATE_UNSAVED, STATE_UNKNOWN)) {
            assertTrue(tally.state(s) >= 2, "floor for " + s + ": " + tally);
        }
        assertEquals(0, tally.state(STATE_INSTALLED) + tally.state(STATE_OUT_OF_DATE) + tally.state(STATE_NOT_INSTALLED), tally.toString());
    }

    // ------------------------------------------------------------------------------------------------ 5. FortiGate

    private static final String[] FGT_VALUES = {null, "", "PASS", "FAIL", "pass", "MATCH", "match", "MISMATCH", "CHECKSUM_DIFFERS", "x"};

    private static Tally fortiGateTally() {
        Tally tally = new Tally();
        for (String status : FGT_VALUES) {
            for (String sums : FGT_VALUES) {
                for (String reason : FGT_VALUES) {
                    String tuple = "FGT[status=" + status + ", sums=" + sums + ", reason=" + reason + "]";
                    DerivedStatus got = deriveFortiGateDirectState(status, sums, reason);
                    assertMatches(tuple, fgtModel(status, sums, reason), got);
                    tally.add(got);
                    assertEquals(STATE_NOT_APPLICABLE, got.state(), tuple);
                    // the contract's two condition sets bound the answer whatever the unwritten ordering is
                    boolean contractEqual = ci(sums, "MATCH") || ci(status, "PASS");
                    boolean contractDiffer = ci(sums, "MISMATCH") || ci(reason, "CHECKSUM_DIFFERS");
                    if (PARITY_EQUAL.equals(got.haParity())) {
                        assertTrue(contractEqual, "EQUAL without a MATCH checksum or a PASS check: " + tuple);
                        assertTrue(ci(sums, "MATCH") || sums == null || sums.isBlank(), "EQUAL from PASS needs a blank checksum: " + tuple);
                    }
                    if (PARITY_DIFFER.equals(got.haParity())) {
                        assertTrue(contractDiffer, "DIFFER without a MISMATCH checksum or CHECKSUM_DIFFERS reason: " + tuple);
                    }
                    if (!contractEqual && !contractDiffer) {
                        assertEquals(PARITY_UNKNOWN, got.haParity(), tuple);
                    }
                }
            }
        }
        return tally;
    }

    @Test
    void fortiGateTableMatchesTheContractForEveryInputTuple() {
        Tally tally = fortiGateTally();
        assertEquals(1000, tally.tuples);
        assertEquals(1000, tally.state(STATE_NOT_APPLICABLE));
        for (String p : List.of(PARITY_EQUAL, PARITY_DIFFER, PARITY_UNKNOWN)) {
            assertTrue(tally.parities.getOrDefault(p, 0) >= 50, "floor for parity " + p + ": " + tally);
        }
    }

    @Test
    void fortiManagerIsAlwaysUnknownWithTheGi3Reason() {
        DerivedStatus got = deriveFortiManagerState();
        assertEquals(STATE_UNKNOWN, got.state());
        assertNull(got.haParity());
        assertEquals(REASON_NEEDS_UNAPPROVED_READ_GI3, got.reason());
    }

    /**
     * OBSERVED pins, not contract statements: contract 3.4 gives the EQUAL and DIFFER conditions but not their order.
     * The code checks EQUAL first. These are questions for the Product Owner, see the lane report.
     */
    @Test
    void observedFortiGateParityOrderingWhenBothConditionsHold() {
        // Q1: MISMATCH checksum together with a PASS check -> DIFFER (PASS needs a blank checksum to count as EQUAL).
        assertEquals(PARITY_DIFFER, deriveFortiGateDirectState("PASS", "MISMATCH", null).haParity());
        // Q2: MATCH checksum together with the CHECKSUM_DIFFERS reason -> EQUAL (EQUAL wins).
        assertEquals(PARITY_EQUAL, deriveFortiGateDirectState(null, "MATCH", "CHECKSUM_DIFFERS").haParity());
        // Q3: PASS check with a blank checksum together with the CHECKSUM_DIFFERS reason -> EQUAL.
        assertEquals(PARITY_EQUAL, deriveFortiGateDirectState("PASS", null, "CHECKSUM_DIFFERS").haParity());
        // Q4: PASS check with an unrecognised non-blank checksum -> UNKNOWN (the contract text alone would say EQUAL).
        assertEquals(PARITY_UNKNOWN, deriveFortiGateDirectState("PASS", "x", null).haParity());
    }

    // ------------------------------------------------------------------------------------------------ 6. cross-cutting

    @Test
    void everyVendorStaysInItsAllowedStatesAndEveryEnumerationIsNonVacuous() {
        Map<String, Tally> byVendor = new LinkedHashMap<>();
        byVendor.put(VENDOR_CHECK_POINT, checkPointTally());
        byVendor.put(VENDOR_PALO_ALTO, paloAltoTally());
        byVendor.put(VENDOR_CISCO_ASA, asaTally());
        byVendor.put(VENDOR_FORTINET, fortiGateTally());
        Map<String, Set<String>> allowed = Map.of(
                VENDOR_CHECK_POINT, Set.of(STATE_INSTALLED, STATE_OUT_OF_DATE, STATE_NOT_INSTALLED, STATE_UNKNOWN),
                VENDOR_PALO_ALTO, Set.of(STATE_INSTALLED, STATE_OUT_OF_DATE, STATE_NOT_INSTALLED, STATE_UNKNOWN),
                VENDOR_CISCO_ASA, Set.of(STATE_SAVED, STATE_UNSAVED, STATE_UNKNOWN),
                VENDOR_FORTINET, Set.of(STATE_NOT_APPLICABLE));
        for (Map.Entry<String, Tally> e : byVendor.entrySet()) {
            assertTrue(allowed.get(e.getKey()).containsAll(e.getValue().states.keySet()), e.getKey() + " left its set: " + e.getValue());
            for (String s : allowed.get(e.getKey())) {
                assertTrue(e.getValue().state(s) > 0, e.getKey() + " never reached " + s + ": " + e.getValue());
            }
            assertTrue(CLOSED_STATES.containsAll(e.getValue().states.keySet()));
            if (!e.getKey().equals(VENDOR_FORTINET)) {
                assertTrue(e.getValue().parities.isEmpty(), e.getKey() + " carries a parity: " + e.getValue());
            }
        }
        assertEquals(3, byVendor.get(VENDOR_FORTINET).parities.size());
        // FortiManager: UNKNOWN only, no parity.
        assertEquals(STATE_UNKNOWN, deriveFortiManagerState().state());
        assertNull(deriveFortiManagerState().haParity());
    }

    /** Odd strings must never throw, never leave the closed vocabulary and never reach INSTALLED without direct evidence. */
    @Test
    void fixedSeedFuzzNeverThrowsAndNeverInstallsWithoutDirectEvidence() {
        Rng rng = new Rng(0x5EEDL);
        String[] odd = {null, "", " ", "\t", " ", "IN_SYNC", "in_sync\n", "MATCH", "0", "VS0", "vs0\u0000", PKG, DG,
                "  " + PKG, "é", "😀", "-", "none", "None "};
        Instant[] times = {null, BASE.minus(1, ChronoUnit.DAYS), BASE, BASE.plus(1, ChronoUnit.DAYS), Instant.EPOCH, Instant.MAX};
        for (int i = 0; i < 20_000; i++) {
            String a = rng.pick(odd);
            String b = rng.pick(odd);
            String c = rng.pick(odd);
            Optional<Instant> at = Optional.ofNullable(rng.pick(times));
            DevicePolicyInstall d = rng.next(4) == 0 ? null : direct(opt(rng.pick(odd)), at);
            Instant change = rng.pick(times);
            String tuple = "fuzz#" + i + "[" + a + "|" + b + "|" + c + "|" + d + "|" + change + "]";
            DerivedStatus cp = deriveCheckPointState(a, b, rng.next(2) == 0 ? null : Boolean.TRUE, d, change);
            DerivedStatus pan = derivePaloAltoState(a, b, rng.next(2) == 0, d, change);
            DerivedStatus asa = deriveCiscoAsaState(a, rng.next(2) == 0);
            DerivedStatus fgt = deriveFortiGateDirectState(a, b, c);
            for (DerivedStatus s : List.of(cp, pan, asa, fgt)) {
                assertTrue(CLOSED_STATES.contains(s.state()), tuple);
                assertFalse(s.reason().isBlank(), tuple);
            }
            if (STATE_INSTALLED.equals(cp.state()) || STATE_INSTALLED.equals(pan.state())) {
                assertNotNull(d, "INSTALLED without direct evidence: " + tuple);
                assertTrue(d.installedAt().isPresent(), "INSTALLED without install time: " + tuple);
            }
            assertTrue(List.of(STATE_SAVED, STATE_UNSAVED, STATE_UNKNOWN).contains(asa.state()), tuple);
            assertEquals(STATE_NOT_APPLICABLE, fgt.state(), tuple);
        }
    }

    private static final class Rng {
        private long state;

        Rng(long seed) {
            this.state = seed == 0 ? 1 : seed;
        }

        int next(int bound) {
            state ^= state << 13;
            state ^= state >>> 7;
            state ^= state << 17;
            return (int) Math.floorMod(state, (long) bound);
        }

        <T> T pick(T[] values) {
            return values[next(values.length)];
        }

        <T> T pick(List<T> values) {
            return values.get(next(values.size()));
        }
    }

    // ------------------------------------------------------------------------------------------------ 7. aggregate rows

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);

    /** The inputs of one evidence row plus the answer the matching derive function gives for them. */
    private record Planted(String rowId, String vendor, DerivedStatus expected) {}

    private static final class Evidence {
        final List<PolicySnapshot.Metadata> snapshots = new ArrayList<>();
        final Map<String, DomainGatewayInventory> domains = new HashMap<>();
        final Map<String, Instant> changes = new HashMap<>();
        final Map<String, DevicePolicyInstall> installs = new HashMap<>();
        final List<AsaInput> asa = new ArrayList<>();
        final List<FortiGateInput> fgt = new ArrayList<>();
        final List<Planted> planted = new ArrayList<>();
        /** Raw names that no masked answer may contain. */
        final Set<String> secrets = new HashSet<>();

        StoredEvidence build() {
            return new StoredEvidence(snapshots, domains, changes, installs, asa, fgt);
        }
    }

    private static DevicePolicyInstall install(String deviceId, String name, Instant at) {
        return new DevicePolicyInstall(deviceId, Optional.ofNullable(name), Optional.ofNullable(at).map(Instant::toString),
                Optional.ofNullable(at), "cp_policy_install_cpstat", Optional.of(BASE));
    }

    private static String rowId(String prefix, String snapshotId, String key, String ctx) {
        return prefix + ":" + snapshotId + ":" + key + (ctx.isEmpty() ? "" : ":" + ctx);
    }

    /** At least 54 rows over the four vendors, from a fixed seed. {@code unenrolled} adds targets without a device id. */
    private static Evidence mixedEvidence(boolean unenrolled) {
        Rng rng = new Rng(20261129L);
        Evidence ev = new Evidence();
        String[] ctxs = {"", "0", "VS0", "physical", "vsys-synthetic-3"};
        String[] cpSync = {"INSTALLED", null, "IN_SYNC", "FALSE"};
        Instant[] changes = {null, BASE.minus(1, ChronoUnit.HOURS), BASE, BASE.plus(1, ChronoUnit.HOURS)};

        // Check Point, management targets only (and one unenrolled target for every fourth package)
        for (int i = 0; i < 16; i++) {
            String pkgName = "PKG-SYNTHETIC-" + String.format("%02d", i);
            String snap = "pkg-cp-" + i;
            String dev = "dev-cp-" + i;
            String gw = "GW-SYNTHETIC-CP-" + i;
            String ctx = rng.pick(ctxs);
            String sync = rng.pick(cpSync);
            Instant change = rng.pick(changes);
            DevicePolicyInstall d = switch (rng.next(5)) {
                case 0 -> null;
                case 1 -> install(dev, pkgName, BASE);
                case 2 -> install(dev, pkgName, null);
                case 3 -> install(dev, "LEGACY-POLICY-SYN-" + i, BASE);
                default -> install(dev, "-", BASE);
            };
            if (d != null) {
                ev.installs.put(dev, d);
            }
            if (change != null) {
                ev.changes.put(snap, change);
            }
            List<PolicySnapshot.Target> targets = new ArrayList<>();
            targets.add(new PolicySnapshot.Target(dev, gw, ctx, sync));
            Boolean claim = "INSTALLED".equals(sync) || "IN_SYNC".equals(sync) ? Boolean.TRUE : null;
            ev.planted.add(new Planted(rowId("cp", snap, dev, ctx), VENDOR_CHECK_POINT,
                    deriveCheckPointState(pkgName, ctx, claim, d, change)));
            ev.secrets.addAll(List.of(pkgName, gw, "dom-name-cp-" + i));
            if (!ctx.isEmpty() && !ctx.equals("0") && !ctx.equals("VS0") && !ctx.equals("physical")) {
                ev.secrets.add(ctx);
            }
            if (d != null && d.policyName().isPresent() && d.policyName().get().startsWith("LEGACY")) {
                ev.secrets.add(d.policyName().get());
            }
            if (unenrolled && i % 4 == 0) {
                String gwU = "GW-SYNTHETIC-CP-U-" + i;
                targets.add(new PolicySnapshot.Target(null, gwU, "", "IN_SYNC"));
                ev.planted.add(new Planted(rowId("cp", snap, gwU, ""), VENDOR_CHECK_POINT,
                        deriveCheckPointState(pkgName, "", Boolean.TRUE, null, change)));
                ev.secrets.add(gwU);
            }
            ev.snapshots.add(new PolicySnapshot.Metadata(snap, "mds-1", "MDS-NAME-1", "CP", "dom-cp-" + i, "dom-name-cp-" + i,
                    pkgName, BASE.toString(), "art-" + i, targets));
        }

        // Check Point, gateway-inventory path (management claim per installation)
        for (int j = 0; j < 4; j++) {
            String pkgName = "PKG-SYNTHETIC-INV-" + j;
            String snap = "pkg-cpi-" + j;
            String dev = "dev-cpi-" + j;
            String gw = "GW-SYNTHETIC-CPI-" + j;
            Boolean claim = new Boolean[] {Boolean.TRUE, Boolean.FALSE, null, Boolean.TRUE}[j];
            Instant change = BASE.minus(1, ChronoUnit.HOURS);
            DevicePolicyInstall d = j == 3 ? install(dev, pkgName, BASE) : null;
            if (d != null) {
                ev.installs.put(dev, d);
            }
            ev.changes.put(snap, change);
            CpObjectInventory.Item item = new CpObjectInventory.Item("obj-" + j, "uid-" + j, gw, "simple-gateway", List.of(),
                    List.of(), null, List.of(new CpObjectInventory.Installation(pkgName, claim)));
            ev.domains.put("mds-1:domi-" + j, new DomainGatewayInventory(List.of(item), Map.of("uid-" + j, dev)));
            ev.snapshots.add(new PolicySnapshot.Metadata(snap, "mds-1", "MDS-NAME-1", "CP", "domi-" + j, "dom-name-cpi-" + j,
                    pkgName, BASE.toString(), "art-i" + j, List.of(new PolicySnapshot.Target(dev, gw, "", null))));
            ev.planted.add(new Planted(rowId("cp", snap, dev, ""), VENDOR_CHECK_POINT,
                    deriveCheckPointState(pkgName, "", claim, d, change)));
            ev.secrets.addAll(List.of(pkgName, gw, "dom-name-cpi-" + j));
        }

        // Palo Alto
        String[] panSync = {"IN_SYNC", "OUT_OF_SYNC", "UNKNOWN", null, " in_sync ", "IN_SYNC"};
        for (int i = 0; i < 14; i++) {
            String dgName = "DG-SYNTHETIC-" + String.format("%02d", i);
            String snap = "pkg-pan-" + i;
            String dev = "dev-pan-" + i;
            String fw = "FW-SYNTHETIC-PAN-" + i;
            String ctx = i % 5 == 0 ? "vsys-synthetic-" + i : "";
            String sync = rng.pick(panSync);
            Instant change = rng.pick(changes);
            DevicePolicyInstall d = switch (rng.next(5)) {
                case 0 -> null;
                case 1 -> install(dev, null, BASE);
                case 2 -> install(dev, dgName, BASE);
                case 3 -> install(dev, "OTHER-CONTAINER-SYN-" + i, BASE);
                default -> install(dev, null, null);
            };
            if (d != null) {
                ev.installs.put(dev, d);
            }
            if (change != null) {
                ev.changes.put(snap, change);
            }
            List<PolicySnapshot.Target> targets = new ArrayList<>();
            targets.add(new PolicySnapshot.Target(dev, fw, ctx, sync));
            ev.planted.add(new Planted(rowId("pan", snap, dev, ctx), VENDOR_PALO_ALTO,
                    derivePaloAltoState(dgName, sync, true, d, change)));
            ev.secrets.addAll(List.of(dgName, fw, "dg-container-" + i));
            if (!ctx.isEmpty()) {
                ev.secrets.add(ctx);
            }
            if (d != null && d.policyName().isPresent() && d.policyName().get().startsWith("OTHER")) {
                ev.secrets.add(d.policyName().get());
            }
            if (unenrolled && i % 3 == 0) {
                String fwU = "FW-SYNTHETIC-PAN-U-" + i;
                targets.add(new PolicySnapshot.Target(null, fwU, "", "IN_SYNC"));
                ev.planted.add(new Planted(rowId("pan", snap, fwU, ""), VENDOR_PALO_ALTO,
                        derivePaloAltoState(dgName, "IN_SYNC", false, null, change)));
                ev.secrets.add(fwU);
            }
            ev.snapshots.add(new PolicySnapshot.Metadata(snap, "pano-1", "PANO-NAME-1", "PAN", "dgc-" + i, "dg-container-" + i,
                    dgName, BASE.toString(), "art-p" + i, targets));
        }

        // Cisco ASA: the service decides "newer changed run" from two instants
        String[] relations = {null, "MATCH", "MISMATCH", "NOT_EVALUABLE", "", "MATCH", "MISMATCH"};
        Instant[] backups = {null, BASE};
        Instant[] latest = {null, BASE.minus(1, ChronoUnit.HOURS), BASE.plus(1, ChronoUnit.HOURS)};
        for (int i = 0; i < 12; i++) {
            String relation = rng.pick(relations);
            Instant backup = rng.pick(backups);
            Instant lastChanged = rng.pick(latest);
            String dev = "dev-asa-" + i;
            String host = "ASA-SYNTHETIC-" + i;
            ev.asa.add(new AsaInput(dev, host, relation, backup, lastChanged));
            boolean newer = lastChanged != null && (backup == null || lastChanged.isAfter(backup));
            ev.planted.add(new Planted("asa:" + dev, VENDOR_CISCO_ASA, deriveCiscoAsaState(relation, newer)));
            ev.secrets.add(host);
        }

        // FortiGate and FortiManager
        String[] roles = {"gateway", "firewall", "management_server"};
        String[] vals = {null, "", "PASS", "FAIL", "MATCH", "MISMATCH", "CHECKSUM_DIFFERS"};
        for (int i = 0; i < 12; i++) {
            String role = rng.pick(roles);
            String status = rng.pick(vals);
            String sums = rng.pick(vals);
            String reason = rng.pick(vals);
            String dev = "dev-fgt-" + i;
            String host = "FGT-SYNTHETIC-" + i;
            ev.fgt.add(new FortiGateInput(dev, host, role, status, sums, reason, BASE));
            DerivedStatus expected = "management_server".equals(role)
                    ? deriveFortiManagerState() : deriveFortiGateDirectState(status, sums, reason);
            ev.planted.add(new Planted("fgt:" + dev, VENDOR_FORTINET, expected));
            ev.secrets.add(host);
        }
        return ev;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> answer) {
        return (List<Map<String, Object>>) answer.get("rows");
    }

    @Test
    void everyAggregateRowCarriesTheStateTheDeriveFunctionGivesForTheSameEvidence() {
        Evidence ev = mixedEvidence(true);
        assertTrue(ev.planted.size() >= 40, "at least 40 rows: " + ev.planted.size());
        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(ev::build, names);
        Map<String, Object> answer = service.status(new Request("", "", "", 0), false);
        Map<String, Map<String, Object>> byId = new HashMap<>();
        for (Map<String, Object> row : rows(answer)) {
            assertNull(byId.put(String.valueOf(row.get("row_id")), row), "duplicate row id " + row.get("row_id"));
        }
        assertEquals(ev.planted.size(), byId.size(), "row count");
        assertEquals(ev.planted.size(), answer.get("total"));
        Map<String, Integer> perState = new TreeMap<>();
        Set<String> vendors = new HashSet<>();
        for (Planted p : ev.planted) {
            Map<String, Object> row = byId.get(p.rowId());
            assertNotNull(row, "no row for " + p.rowId());
            assertEquals(p.vendor(), row.get("vendor"), p.rowId());
            assertEquals(p.expected().state(), row.get("state"), "state of " + p.rowId());
            assertEquals(p.expected().haParity(), row.get("ha_parity"), "parity of " + p.rowId());
            assertEquals(p.expected().reason(), row.get("reason"), "reason of " + p.rowId());
            perState.merge(p.expected().state(), 1, Integer::sum);
            vendors.add(p.vendor());
        }
        assertEquals(4, vendors.size());
        @SuppressWarnings("unchecked")
        Map<String, Integer> counts = (Map<String, Integer>) answer.get("counts");
        for (String state : CLOSED_STATES) {
            assertEquals(perState.getOrDefault(state, 0), counts.get(state), "count of " + state);
        }
        // mixed evidence must exercise more than one state per big vendor, or the comparison proves little
        assertTrue(perState.size() >= 5, "the mixed evidence reaches few states: " + perState);
        // the vendor and state filters are views of the same rows
        for (String vendor : vendors) {
            long expected = ev.planted.stream().filter(p -> p.vendor().equals(vendor)).count();
            assertEquals((int) expected, service.status(new Request(vendor, "", "", 0), false).get("total"), vendor);
        }
    }

    @Test
    void pagingBySizeNeitherDropsNorRepeatsARow() {
        List<AsaInput> asa = new ArrayList<>();
        List<FortiGateInput> fgt = new ArrayList<>();
        Set<String> expected = new HashSet<>();
        for (int i = 0; i < 150; i++) {
            String dev = String.format("dev-%03d", i);
            asa.add(new AsaInput("a" + dev, "ASA-SYNTHETIC-" + i, i % 2 == 0 ? "MATCH" : "MISMATCH", BASE, null));
            fgt.add(new FortiGateInput("f" + dev, "FGT-SYNTHETIC-" + i, "gateway", "PASS", null, null, BASE));
            expected.add("asa:a" + dev);
            expected.add("fgt:f" + dev);
        }
        StoredEvidence evidence = new StoredEvidence(List.of(), Map.of(), Map.of(), Map.of(), asa, fgt);
        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(() -> evidence, names);
        List<String> seen = new ArrayList<>();
        int[] expectedSizes = {PAGE_SIZE, 300 - PAGE_SIZE, 0};
        for (int page = 0; page < 3; page++) {
            Map<String, Object> answer = service.status(new Request("", "", "", page), false);
            assertEquals(300, answer.get("total"));
            assertEquals(PAGE_SIZE, answer.get("page_size"));
            assertEquals(expectedSizes[page], rows(answer).size(), "page " + page);
            rows(answer).forEach(r -> seen.add(String.valueOf(r.get("row_id"))));
        }
        assertEquals(300, seen.size());
        assertEquals(300, new HashSet<>(seen).size(), "a row appears on two pages");
        assertEquals(expected, new HashSet<>(seen), "a row is dropped");
    }

    private static String rowKey(Map<String, Object> row) {
        return row.get("vendor") + "|" + row.get("package_id") + "|" + row.get("device_id");
    }

    @Test
    void maskedAnswerNeverCarriesAPlantedNameAndKeepsEveryState() throws Exception {
        Evidence ev = mixedEvidence(false);
        PolicyInstallMonitoringService service = new PolicyInstallMonitoringService(ev::build, names);
        Map<String, Object> raw = service.status(new Request("", "", "", 0), false);
        Map<String, Object> masked = service.status(new Request("", "", "", 0), true);
        assertEquals(Boolean.TRUE, masked.get("masked"));
        String serialized = new ObjectMapper().writeValueAsString(masked);
        assertTrue(ev.secrets.size() > 50, "planted names: " + ev.secrets.size());
        for (String secret : ev.secrets) {
            assertFalse(serialized.contains(secret), "masked answer carries a planted raw name (" + secret.length() + " chars): " + secret);
        }
        // control: the unmasked answer does carry them, so the absence above is the masking's doing
        String rawSerialized = new ObjectMapper().writeValueAsString(raw);
        assertTrue(rawSerialized.contains("PKG-SYNTHETIC-01") && rawSerialized.contains("DG-SYNTHETIC-01"));

        Map<String, String> rawStates = new HashMap<>();
        rows(raw).forEach(r -> rawStates.put(rowKey(r), r.get("state") + "|" + r.get("ha_parity") + "|" + r.get("reason")));
        assertEquals(ev.planted.size(), rawStates.size(), "row keys must be unique for the comparison");
        Map<String, String> maskedStates = new HashMap<>();
        rows(masked).forEach(r -> maskedStates.put(rowKey(r), r.get("state") + "|" + r.get("ha_parity") + "|" + r.get("reason")));
        assertEquals(rawStates, maskedStates, "masking changed a state, a parity or a reason");
        assertEquals(raw.get("counts"), masked.get("counts"));
    }

    private static final ObjectMapper JSON = new ObjectMapper();

    private static Map<String, Object> answer(Evidence ev, boolean masked) {
        return new PolicyInstallMonitoringService(ev::build, new TopologyNamePseudonymizer(new byte[32]))
                .status(new Request("", "", "", 0), masked);
    }

    private static List<String> rowIds(Map<String, Object> answer) {
        List<String> ids = new ArrayList<>();
        rows(answer).forEach(r -> ids.add(String.valueOf(r.get("row_id"))));
        return ids;
    }

    /**
     * A target without a device id is listed under its management name and the row id used to be built from it; the
     * masked answer must show the row's own hostname pseudonym there, in every row, for both evidence shapes.
     */
    @Test
    void maskedRowIdOfAnUnenrolledTargetCarriesNoRawGatewayName() throws Exception {
        for (boolean unenrolled : new boolean[] {true, false}) {
            Evidence ev = mixedEvidence(unenrolled);
            Map<String, Object> masked = answer(ev, true);
            String serialized = JSON.writeValueAsString(masked);
            for (String secret : ev.secrets) {
                assertFalse(serialized.contains(secret), "masked answer carries a planted raw name (" + secret.length()
                        + " chars, unenrolled=" + unenrolled + "): " + secret);
            }
            List<String> ids = rowIds(masked);
            assertEquals(ev.planted.size(), ids.size());
            assertEquals(ids.size(), new HashSet<>(ids).size(), "masked row ids must stay unique");
            assertEquals(ids, rowIds(answer(ev, true)), "the same input must give the same masked ids");
            // the id's target segment is the device id for an enrolled row and the row's own hostname otherwise
            for (Map<String, Object> row : rows(masked)) {
                String vendor = String.valueOf(row.get("vendor"));
                if (!VENDOR_CHECK_POINT.equals(vendor) && !VENDOR_PALO_ALTO.equals(vendor)) {
                    continue;
                }
                String prefix = (VENDOR_CHECK_POINT.equals(vendor) ? "cp:" : "pan:") + row.get("package_id") + ":";
                String segment = row.get("device_id") != null ? String.valueOf(row.get("device_id")) : String.valueOf(row.get("hostname"));
                String ctx = String.valueOf(row.get("context"));
                assertEquals(prefix + segment + (ctx.isEmpty() ? "" : ":" + ctx), row.get("row_id"));
            }
        }
        // the evidence with unenrolled targets does contain some, or the loop above proves nothing
        assertTrue(rows(answer(mixedEvidence(true), true)).stream().anyMatch(r -> r.get("device_id") == null));
    }

    /** Unmasked ids are keys for the screen, the CLI and the Estate model: exactly the pre-fix shape, for both shapes. */
    @Test
    void rawRowIdsAreUnchangedAndMaskedRowIdsOfEnrolledTargetsKeepTheirDeviceIdSegment() {
        for (boolean unenrolled : new boolean[] {true, false}) {
            Evidence ev = mixedEvidence(unenrolled);
            Set<String> expected = new HashSet<>();
            ev.planted.forEach(p -> expected.add(p.rowId()));
            assertEquals(expected, new HashSet<>(rowIds(answer(ev, false))), "raw row ids, unenrolled=" + unenrolled);
            // enrolled rows: the masked id differs from the raw one only inside the context part
            Set<String> maskedIds = new HashSet<>(rowIds(answer(ev, true)));
            for (Planted p : ev.planted) {
                if (p.rowId().contains("-U-") || !(p.rowId().startsWith("cp:") || p.rowId().startsWith("pan:"))) {
                    continue;
                }
                String[] parts = p.rowId().split(":", 4);
                String head = parts[0] + ":" + parts[1] + ":" + parts[2];
                assertTrue(maskedIds.stream().anyMatch(id -> id.equals(head) || id.startsWith(head + ":")),
                        "masked id of an enrolled row keeps " + head);
            }
        }
    }

    /** Names and contexts with and without a colon: the id is built from parts, so no split can cut a name in half. */
    @Test
    void maskedRowIdIsBuiltFromPartsSoColonsInNamesAndContextsCannotLeakOrSplit() throws Exception {
        String[][] cases = {
                {"FW-SYNTHETIC-C1", ""}, {"FW-SYNTHETIC-C2", "vsys-synthetic-1"}, {"FW-SYNTHETIC:C3", ""},
                {"FW-SYNTHETIC:C4", "vsys:synthetic:2"}, {"FW-SYNTHETIC-C5", "vsys:synthetic:3"}, {"FW-SYNTHETIC-C6:", "vsys-synthetic-4"}};
        for (String vendor : new String[] {"CP", "PAN"}) {
            Evidence ev = new Evidence();
            List<PolicySnapshot.Target> targets = new ArrayList<>();
            for (String[] c : cases) {
                targets.add(new PolicySnapshot.Target(null, c[0], c[1], "IN_SYNC"));
            }
            ev.snapshots.add(new PolicySnapshot.Metadata("snap-colon", "src-1", "SRC-NAME-1", vendor, "cont-1", "CONT-NAME-SYNTHETIC",
                    "PKG-SYNTHETIC-COLON", BASE.toString(), "art-1", targets));
            String tag = "CP".equals(vendor) ? "cp:" : "pan:";
            List<String> rawIds = rowIds(answer(ev, false));
            assertEquals(cases.length, new HashSet<>(rawIds).size());
            for (String[] c : cases) {
                assertTrue(rawIds.contains(tag + "snap-colon:" + c[0] + (c[1].isEmpty() ? "" : ":" + c[1])), "raw id kept: " + c[0]);
            }
            Map<String, Object> masked = answer(ev, true);
            String serialized = JSON.writeValueAsString(masked);
            for (String[] c : cases) {
                assertFalse(serialized.contains(c[0]), "name leaks (" + vendor + "): " + c[0]);
                if (!c[1].isEmpty()) {
                    assertFalse(serialized.contains(c[1]), "context leaks (" + vendor + "): " + c[1]);
                }
            }
            List<String> ids = rowIds(masked);
            assertEquals(cases.length, new HashSet<>(ids).size(), "masked ids unique (" + vendor + ")");
            for (Map<String, Object> row : rows(masked)) {
                String ctx = String.valueOf(row.get("context"));
                assertEquals(tag + "snap-colon:" + row.get("hostname") + (ctx.isEmpty() ? "" : ":" + ctx), row.get("row_id"));
            }
        }
    }

    /** Identity law: no case folding. Two raw names that differ only in case are two rows with two ids, raw and masked. */
    @Test
    void namesDifferingOnlyInCaseAreTwoRowsWithTwoIdsRawAndMasked() throws Exception {
        for (String vendor : new String[] {"CP", "PAN"}) {
            Evidence ev = new Evidence();
            List<PolicySnapshot.Target> targets = List.of(
                    new PolicySnapshot.Target(null, "FW-SYNTHETIC-CASE", "", "IN_SYNC"),
                    new PolicySnapshot.Target(null, "fw-synthetic-case", "", "IN_SYNC"));
            ev.snapshots.add(new PolicySnapshot.Metadata("snap-case", "src-1", "SRC-NAME-1", vendor, "cont-1", "CONT-NAME-SYNTHETIC",
                    "PKG-SYNTHETIC-CASE", BASE.toString(), "art-1", targets));
            assertEquals(2, new HashSet<>(rowIds(answer(ev, false))).size(), "raw ids (" + vendor + ")");
            Map<String, Object> masked = answer(ev, true);
            assertEquals(2, rows(masked).size());
            List<String> ids = rowIds(masked);
            assertEquals(2, new HashSet<>(ids).size(), "masked ids (" + vendor + ") " + ids);
            // the registry matches names without case, so both rows show one hostname; the ids stay apart, by raw order
            assertEquals(rows(masked).get(0).get("hostname"), rows(masked).get(1).get("hostname"));
            String plain = (("CP".equals(vendor) ? "cp:" : "pan:") + "snap-case:" + rows(masked).get(0).get("hostname"));
            assertEquals(Set.of(plain, plain + "~2"), new HashSet<>(ids), "masked ids (" + vendor + ")");
            assertEquals(ids, rowIds(answer(ev, true)), "stable (" + vendor + ")");
            // the suffix follows the raw names' order, not the input order: the row of the raw name that sorts first keeps the plain id
            Evidence reversed = new Evidence();
            reversed.snapshots.add(new PolicySnapshot.Metadata("snap-case", "src-1", "SRC-NAME-1", vendor, "cont-1", "CONT-NAME-SYNTHETIC",
                    "PKG-SYNTHETIC-CASE", BASE.toString(), "art-1", List.of(targets.get(1), targets.get(0))));
            assertEquals(new HashSet<>(ids), new HashSet<>(rowIds(answer(reversed, true))), "input order (" + vendor + ")");
            String serialized = JSON.writeValueAsString(masked);
            assertFalse(serialized.contains("FW-SYNTHETIC-CASE") || serialized.contains("fw-synthetic-case"), "name leaks");
        }
    }

}
