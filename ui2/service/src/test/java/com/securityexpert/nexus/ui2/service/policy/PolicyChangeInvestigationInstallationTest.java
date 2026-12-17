package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository.NameIdentity;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.PolicyInstallMonitoringService.StoredEvidence;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The installation context of a run (contract sections 7 and 17 item 5): the P1 state words pass through unchanged, a target with no
 * install record is UNKNOWN (never OK), enrolment is true / false / UNKNOWN as the catalog says, two targets give the weakest word
 * with both listed, one read serves a run of many rows, and the masked projection shows state words and pseudonyms only.
 * Synthetic data only.
 */
class PolicyChangeInvestigationInstallationTest {
    private static final Instant ASOF = Instant.parse("2026-12-17T08:00:00Z");
    private static final Instant T10 = Instant.parse("2026-11-17T10:00:00Z");
    private static final Instant T12 = Instant.parse("2026-11-17T12:00:00Z");
    private static final Instant T22 = Instant.parse("2026-11-17T22:00:00Z");

    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final AtomicInteger evidenceReads = new AtomicInteger();
    private DeviceRepository devices;
    private PolicyChangeInvestigationInstallation installation;

    private static PolicySnapshot.Metadata snapshot(String id, String name, PolicySnapshot.Target... targets) {
        return new PolicySnapshot.Metadata(id, "mds-1", "MDS-1", "CP", "dom-1", "Domain-One", name, T22.toString(), "art-" + id, List.of(targets));
    }

    private static PolicySnapshot.Target target(String deviceId, String name) { return new PolicySnapshot.Target(deviceId, name, "0", null); }

    private static DevicePolicyInstall install(String deviceId, String policy, Instant at) {
        return new DevicePolicyInstall(deviceId, Optional.of(policy), Optional.of("text"), Optional.of(at), "cp_policy_install_cpstat", Optional.of(T22));
    }

    /** One package per P1 word: installed, out of date (changed after the install), not installed (other policy), no install record. */
    private StoredEvidence evidence() {
        var snapshots = List.of(
            snapshot("pkg-i", "POLICY-I", target("dev-i", "FW-TANGO-01")),
            snapshot("pkg-o", "POLICY-O", target("dev-o", "FW-TANGO-02")),
            snapshot("pkg-n", "POLICY-N", target("dev-n", "FW-TANGO-03")),
            snapshot("pkg-u", "POLICY-U", target("dev-u", "FW-TANGO-04")),
            snapshot("pkg-two", "POLICY-TWO", target("dev-i2", "FW-TANGO-05"), target("dev-o2", "FW-TANGO-06")),
            snapshot("pkg-x", "POLICY-X", target("mgmt-ref-9", "FW-TANGO-09")));
        Map<String, Instant> changes = Map.of("pkg-i", T10, "pkg-o", T22, "pkg-n", T10, "pkg-u", T10, "pkg-two", T12, "pkg-x", T10);
        Map<String, DevicePolicyInstall> installs = Map.of(
            "dev-i", install("dev-i", "POLICY-I", T12),
            "dev-o", install("dev-o", "POLICY-O", T12),
            "dev-n", install("dev-n", "Legacy-Policy", T12),
            "dev-i2", install("dev-i2", "POLICY-TWO", T22),
            "dev-o2", install("dev-o2", "POLICY-TWO", T10),
            "mgmt-ref-9", install("mgmt-ref-9", "POLICY-X", T12));
        return new StoredEvidence(snapshots, Map.of(), changes, installs, List.of(), List.of());
    }

    @BeforeEach
    void setUp() {
        devices = mock(DeviceRepository.class);
        when(devices.listNameIdentities()).thenReturn(identities("dev-i", "dev-o", "dev-n", "dev-u", "dev-i2", "dev-o2"));
        var monitoring = new PolicyInstallMonitoringService(() -> { evidenceReads.incrementAndGet(); return evidence(); }, names);
        installation = new PolicyChangeInvestigationInstallation(() -> monitoring, () -> devices);
    }

    private static List<NameIdentity> identities(String... ids) {
        return Arrays.stream(ids).map(id -> new NameIdentity(id, Optional.empty(), Optional.empty())).toList();
    }

    private static Map<String, Object> facts(String... deviceNamePairs) {
        List<Map<String, Object>> targets = new ArrayList<>();
        for (int i = 0; i < deviceNamePairs.length; i += 2) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("deviceId", deviceNamePairs[i]); t.put("name", deviceNamePairs[i + 1]); t.put("context", "0");
            targets.add(t);
        }
        return Map.of("targets", targets);
    }

    private static Map<String, Object> row(String policyId, String revision, String... deviceNamePairs) {
        List<Map<String, Object>> targets = new ArrayList<>();
        for (int i = 0; i < deviceNamePairs.length; i += 2) {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("deviceId", deviceNamePairs[i]); t.put("label", deviceNamePairs[i + 1]); t.put("enrolled", "UNKNOWN");
            targets.add(t);
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("revisionId", revision); row.put("policyId", policyId); row.put("targets", targets);
        row.put("installationStatus", "NOT_EVALUATED"); row.put("installationAtChange", "UNKNOWN"); row.put("enforcementStatus", "NOT_EVALUATED");
        return row;
    }

    private static Map<String, Map<String, Object>> allFacts() {
        Map<String, Map<String, Object>> facts = new LinkedHashMap<>();
        facts.put("pkg-i", facts("dev-i", "FW-TANGO-01"));
        facts.put("pkg-o", facts("dev-o", "FW-TANGO-02"));
        facts.put("pkg-n", facts("dev-n", "FW-TANGO-03"));
        facts.put("pkg-u", facts("dev-u", "FW-TANGO-04"));
        facts.put("pkg-two", facts("dev-i2", "FW-TANGO-05", "dev-o2", "FW-TANGO-06"));
        facts.put("pkg-x", facts("mgmt-ref-9", "FW-TANGO-09"));
        facts.put("pkg-none", Map.of("targets", List.of()));
        return facts;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> entries(Map<String, Object> row) { return (List<Map<String, Object>>) row.get("installation"); }

    @SuppressWarnings("unchecked")
    private static Object enrolled(Map<String, Object> row, int index) { return ((List<Map<String, Object>>) row.get("targets")).get(index).get("enrolled"); }

    private List<Map<String, Object>> run(Map<String, Map<String, Object>> facts, List<Map<String, Object>> rows) {
        assertEquals(ASOF, installation.apply(rows, facts, ASOF), "the evaluation time is the parameter, echoed as the age of the read");
        return rows;
    }

    @Test void everyReadableP1WordPassesThroughAsTheRowWord() {
        var rows = run(allFacts(), new ArrayList<>(List.of(row("pkg-i", "1", "dev-i", "FW-TANGO-01"), row("pkg-o", "2", "dev-o", "FW-TANGO-02"),
            row("pkg-n", "3", "dev-n", "FW-TANGO-03"))));
        assertEquals(List.of("INSTALLED", "OUT_OF_DATE", "NOT_INSTALLED"), rows.stream().map(r -> r.get("installationStatus")).toList());
        for (var r : rows) {
            assertEquals("UNKNOWN", r.get("installationAtChange"), "the contract fixes the state at the change as UNKNOWN");
            assertEquals("NOT_EVALUATED", r.get("enforcementStatus"), "enforcement is not touched");
            assertEquals(1, entries(r).size());
            assertEquals(PolicyChangeInvestigationInstallation.DISCLOSURE, entries(r).get(0).get("disclosure"));
            assertEquals("P1_MONITORING", entries(r).get(0).get("basis"));
            assertEquals("UNKNOWN", entries(r).get(0).get("atChange"));
            assertEquals(true, enrolled(r, 0));
        }
        assertEquals("matched by package display name and install time, not package UID or rule revision", PolicyChangeInvestigationInstallation.DISCLOSURE);
    }

    @Test void aTargetWithNoInstallRecordIsUnknownNeverOk() {
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-u", "4", "dev-u", "FW-TANGO-04")))).get(0);
        assertEquals("UNKNOWN", r.get("installationStatus"));
        assertEquals("UNKNOWN", entries(r).get(0).get("state"));
        assertNotEquals("INSTALLED", entries(r).get(0).get("state"));
        assertEquals(true, enrolled(r, 0), "enrolled is a separate fact: the device is in the catalog");
    }

    @Test void theRequestClockGivesTheEvaluationTime() {
        var monitoring = new PolicyInstallMonitoringService(this::evidence, names);
        var pinned = new PolicyChangeInvestigationInstallation(() -> monitoring, () -> devices, java.time.Clock.fixed(ASOF, java.time.ZoneOffset.UTC));
        assertEquals(ASOF, pinned.applyNow(new ArrayList<>(List.of(row("pkg-i", "1", "dev-i", "FW-TANGO-01"))), allFacts()));
    }

    @Test void aRowWithNoTargetIsUnknownAndReadsNothing() {
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-none", "5")))).get(0);
        assertEquals("UNKNOWN", r.get("installationStatus"));
        assertEquals(List.of(), entries(r));
        assertEquals(0, evidenceReads.get());
        verifyNoInteractions(devices);
    }

    @Test void anIdAbsentFromAReadableCatalogIsNotEnrolledAndNeverInstalled() {
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-x", "6", "mgmt-ref-9", "FW-TANGO-09")))).get(0);
        assertEquals(false, enrolled(r, 0));
        assertEquals("UNKNOWN", r.get("installationStatus"), "the P1 record of the id says INSTALLED, but a target that is not a device is never shown as installed");
        assertEquals(false, entries(r).get(0).get("enrolled"));
        assertEquals("NOT_ENROLLED", entries(r).get(0).get("basis"));
    }

    @Test void aTargetWithoutADeviceIdIsNotEnrolled() {
        Map<String, Map<String, Object>> facts = new LinkedHashMap<>(allFacts());
        Map<String, Object> noId = new LinkedHashMap<>(); noId.put("deviceId", null); noId.put("name", "FW-TANGO-07"); noId.put("context", "0");
        facts.put("pkg-noid", Map.of("targets", List.of(noId)));
        Map<String, Object> row = row("pkg-noid", "7");
        Map<String, Object> t = new LinkedHashMap<>(); t.put("deviceId", null); t.put("label", "FW-TANGO-07"); t.put("enrolled", "UNKNOWN");
        row.put("targets", List.of(t));
        var r = run(facts, new ArrayList<>(List.of(row))).get(0);
        assertEquals(false, enrolled(r, 0));
        assertEquals("UNKNOWN", r.get("installationStatus"));
    }

    @Test void anUnreadableCatalogIsEnrolledUnknownNeverFalse() {
        when(devices.listNameIdentities()).thenThrow(new IllegalStateException("catalog down"));
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-i", "1", "dev-i", "FW-TANGO-01")))).get(0);
        assertEquals("UNKNOWN", enrolled(r, 0));
        assertEquals("UNKNOWN", entries(r).get(0).get("enrolled"));
        assertEquals("INSTALLED", r.get("installationStatus"), "the P1 word is read on its own evidence and is not guessed away");
    }

    @Test void anUnreadableInstallReadMakesEveryTargetUnknown() {
        var broken = new PolicyInstallMonitoringService(() -> { throw new IllegalStateException("db down"); }, names);
        installation = new PolicyChangeInvestigationInstallation(() -> broken, () -> devices);
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-i", "1", "dev-i", "FW-TANGO-01")))).get(0);
        assertEquals("UNKNOWN", r.get("installationStatus"));
        assertEquals("INSTALL_READ_FAILED", entries(r).get(0).get("basis"));
        assertEquals(true, enrolled(r, 0), "the catalog read is independent");
    }

    @Test void twoTargetsListBothAndTheWeakestWordWins() {
        var r = run(allFacts(), new ArrayList<>(List.of(row("pkg-two", "8", "dev-i2", "FW-TANGO-05", "dev-o2", "FW-TANGO-06")))).get(0);
        assertEquals(List.of("INSTALLED", "OUT_OF_DATE"), entries(r).stream().map(e -> e.get("state")).toList());
        assertEquals("OUT_OF_DATE", r.get("installationStatus"));
        assertEquals(List.of("FW-TANGO-05", "FW-TANGO-06"), entries(r).stream().map(e -> e.get("label")).toList());
        assertEquals("UNKNOWN", PolicyChangeInvestigationInstallation.weakest(List.of("INSTALLED", "NOT_INSTALLED", "UNKNOWN")));
        assertEquals("NOT_INSTALLED", PolicyChangeInvestigationInstallation.weakest(List.of("OUT_OF_DATE", "INSTALLED", "NOT_INSTALLED")));
        assertEquals("UNKNOWN", PolicyChangeInvestigationInstallation.weakest(List.of("INSTALLED", "a word outside the vocabulary")));
        assertEquals("UNKNOWN", PolicyChangeInvestigationInstallation.weakest(List.of()));
        for (String word : PolicyInstallMonitoringService.CLOSED_STATES) assertEquals(word, PolicyChangeInvestigationInstallation.weakest(List.of(word)));
    }

    @Test void oneReadServesTwentyRowsAndEveryDistinctDevice() {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = 0; i < 20; i++) rows.add(i % 2 == 0 ? row("pkg-i", "r" + i, "dev-i", "FW-TANGO-01") : row("pkg-two", "r" + i, "dev-i2", "FW-TANGO-05", "dev-o2", "FW-TANGO-06"));
        run(allFacts(), rows);
        assertEquals(1, evidenceReads.get(), "the P1 evidence is read once per run, not per row");
        verify(devices, times(1)).listNameIdentities();
        verifyNoMoreInteractions(devices);
        assertEquals(10, rows.stream().filter(r -> "INSTALLED".equals(r.get("installationStatus"))).count());
        assertEquals(10, rows.stream().filter(r -> "OUT_OF_DATE".equals(r.get("installationStatus"))).count());
    }

    @SuppressWarnings("unchecked")
    @Test void theMaskedProjectionShowsStateWordsAndPseudonymsOnly() {
        var rows = run(allFacts(), new ArrayList<>(List.of(row("pkg-two", "8", "dev-i2", "FW-TANGO-05", "dev-o2", "FW-TANGO-06"))));
        Map<String, Object> entry = new LinkedHashMap<>(entries(rows.get(0)).get(0));
        entry.put("serial", "SYN-SERIAL-0001"); // an unregistered key
        entry.put("state", "OK");               // a word outside the closed vocabulary
        List<Map<String, Object>> withBad = new ArrayList<>(entries(rows.get(0)));
        withBad.set(0, entry);
        rows.get(0).put("installation", withBad);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", rows); body.put("installationAsOf", ASOF.toString());
        var masked = PolicyChangeInvestigationPrivacy.mask(body, names, ips);
        assertEquals(ASOF.toString(), masked.get("installationAsOf"));
        var row = ((List<Map<String, Object>>) masked.get("rows")).get(0);
        assertEquals("OUT_OF_DATE", row.get("installationStatus"));
        var shown = (List<Map<String, Object>>) row.get("installation");
        assertEquals(names.maskDeviceName("FW-TANGO-05", null, "dev-i2"), shown.get(0).get("label"));
        assertNotEquals("FW-TANGO-05", shown.get(0).get("label"));
        assertEquals("dev-i2", shown.get(0).get("deviceId"), "the device id is opaque");
        assertEquals("UNKNOWN", shown.get(0).get("state"), "an unknown word reads UNKNOWN, never OK");
        assertFalse(shown.get(0).containsKey("serial"), "an unregistered key is withheld");
        assertEquals("OUT_OF_DATE", shown.get(1).get("state"));
        assertEquals(PolicyChangeInvestigationInstallation.DISCLOSURE, shown.get(1).get("disclosure"));
        assertEquals(names.maskVirtualSystem("0", null), shown.get(1).get("context"));
        assertEquals(true, shown.get(1).get("enrolled"));
        var target = ((List<Map<String, Object>>) row.get("targets")).get(0);
        assertEquals(true, target.get("enrolled"));
        assertEquals(names.maskDeviceName("FW-TANGO-05", null, "dev-i2"), target.get("label"));
        // Every P1 word is registered; a word of no vocabulary is not.
        for (String word : PolicyInstallMonitoringService.CLOSED_STATES) {
            Map<String, Object> one = new LinkedHashMap<>(); one.put("installationStatus", word);
            assertEquals(word, ((Map<String, Object>) ((List<?>) PolicyChangeInvestigationPrivacy.mask(Map.<String, Object>of("rows", List.of(one)), names, ips).get("rows")).get(0)).get("installationStatus"));
        }
        assertTrue(PolicyChangeInvestigationPrivacy.topLevelKeys().contains("installationAsOf"));
        assertTrue(PolicyChangeInvestigationPrivacy.rowKeys().contains("installation"));
    }
}
