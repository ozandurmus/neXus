package com.securityexpert.nexus.ui2.worker.diagnostic;

import static com.securityexpert.nexus.ui2.worker.diagnostic.PanLogTestData.ACTIVE;
import static com.securityexpert.nexus.ui2.worker.diagnostic.PanLogTestData.ENQUEUED;
import static com.securityexpert.nexus.ui2.worker.diagnostic.PanLogTestData.fin;
import static com.securityexpert.nexus.ui2.worker.diagnostic.PanLogTestData.ts;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository.Cursor;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository.Evidence;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.policy.PolicyCompletenessSettings;

/**
 * P-2/P-3/P-4 against synthetic Panorama answers: off by default, trial-source only, window-gated, bounded, fail-closed,
 * and no secret, name or change detail reaches a stored row. Scripted XML API only: no socket, host or device contact.
 */
class PanoramaConfigLogReaderTest {
    private static final String SOURCE = "manager-1";
    private static final Instant OPEN = Instant.parse("2026-10-18T03:05:00Z");   // 06:05 Europe/Istanbul
    private static final Instant CLOSED = Instant.parse("2026-10-18T06:30:00Z"); // 09:30 Europe/Istanbul
    private static final String SECRET_TAG = "pass" + "word";
    private static final String PATH_PREFIX = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='Synthetic DG']";

    private final GateRegistryPort signed = key -> GateRegistryFixtureLoader.loadFromStream(getClass()
            .getResourceAsStream("/capabilities/gate_registry_fixture.yaml")).stream().filter(row -> row.key().equals(key)).toList();
    private final ApiTarget target = new ApiTarget(SOURCE, "192.0.2.10");
    private final ArrayDeque<String> answers = new ArrayDeque<>();
    private final List<Map<String, String>> sent = new ArrayList<>();
    private final List<Duration> pauses = new ArrayList<>();
    private DeviceTransport transport;
    private PolicyChangeEvidenceRepository evidence;
    private PolicyCollectionRepository policies;

    @BeforeEach void setUp() {
        transport = mock(DeviceTransport.class);
        when(transport.xmlApiCall(any(), any(), any())).thenAnswer(call -> {
            XmlApiSpec spec = call.getArgument(1);
            sent.add(spec.formParams());
            assertEquals("X-PAN-KEY", spec.headers().keySet().iterator().next());
            assertEquals("no_target", spec.targetScope());
            return new XmlApiResult.Completed(200, answers.removeFirst());
        });
        evidence = mock(PolicyChangeEvidenceRepository.class);
        policies = mock(PolicyCollectionRepository.class);
        when(policies.beginDomain(anyString(), anyString(), anyBoolean())).thenReturn(true);
    }

    private PanoramaConfigLogReader reader(PolicyCompletenessSettings settings, GateRegistryPort gates, Instant now, HostnameFingerprint fingerprint) {
        return new PanoramaConfigLogReader(transport, gates, evidence, policies, settings, new JobWindowPolicy(Clock.fixed(now, java.time.ZoneOffset.UTC), 60),
                fingerprint, pauses::add);
    }

    private static PolicyCompletenessSettings trial() {
        return new PolicyCompletenessSettings(Optional.of(SOURCE), Optional.empty(), Optional.empty());
    }

    private static String entry(String time, String seqno, String admin, String path, String cmd) {
        return "<entry logid=\"7000000000000000002\"><receive_time>" + time + "</receive_time><seqno>" + seqno + "</seqno>"
                + "<admin>" + admin + "</admin><cmd>" + cmd + "</cmd><result>Succeeded</result><path>" + path + "</path>"
                + "<before-change-detail>&lt;" + SECRET_TAG + "&gt;synthetic-value&lt;/" + SECRET_TAG + "&gt;</before-change-detail></entry>";
    }

    private PanoramaConfigLogReader.Result run(PanoramaConfigLogReader reader) {
        return reader.read(SOURCE, "job-1", true, OPEN, target, "synthetic-key".toCharArray(), () -> true);
    }

    @Test void aSourceThatTheSettingDoesNotNameIsOffWithoutAnyCall() {
        for (var settings : List.of(PolicyCompletenessSettings.OFF,
                new PolicyCompletenessSettings(Optional.of("another-manager"), Optional.empty(), Optional.empty()))) {
            var result = run(reader(settings, signed, OPEN, null));
            assertEquals("OFF", result.outcome());
        }
        verifyNoInteractions(transport, evidence, policies);
    }

    @Test void aJobThatStartedOutsideTheWindowReadsNothing() {
        var result = reader(trial(), signed, CLOSED, null).read(SOURCE, "job-1", true, CLOSED, target, new char[0], () -> true);
        assertEquals("OUTSIDE_JOB_WINDOW", result.reason());
        verifyNoInteractions(transport);
        verify(evidence, never()).save(any(), any(), any(), any());
    }

    @Test void aMissingOrUnsignedGateReadsNothing() {
        var result = run(reader(trial(), key -> List.of(), OPEN, null));
        assertEquals("UNKNOWN", result.outcome());
        assertEquals("POLICY_GATE_UNAVAILABLE", result.reason());
        verifyNoInteractions(transport);
    }

    @Test void theThrottleKeepsAnAutomaticRunOffTheDeviceInsideSixHours() {
        when(policies.beginDomain(anyString(), anyString(), eq(true))).thenReturn(false);
        assertEquals("THROTTLED", run(reader(trial(), signed, OPEN, null)).reason());
        verifyNoInteractions(transport);
    }

    @Test void theFirstRunSeedsThenStoresOnlyRedactedEvidenceAndTheFirstCursor() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        when(evidence.save(any(), any(), any(), any())).thenReturn(2);
        answers.add(ENQUEUED);
        answers.add(fin(List.of(
                entry(ts(2), "11", "synthetic-admin", PATH_PREFIX + "/pre-rulebase/security/rules/entry[@name='rule-alpha']", "edit"),
                entry(ts(1), "10", "synthetic-admin", "/config/shared/address/entry[@name='obj-1']", "set"))));
        var result = run(reader(trial(), signed, OPEN, null));

        assertEquals("COLLECTED", result.outcome());
        assertEquals(2, result.entries());
        // P-3, then P-4: the seed has no cursor query; the poll carries the digits-only job id.
        assertEquals(Map.of("log-type", "config", "nlogs", "100"), sent.get(0));
        assertEquals(Map.of("action", "get", "job-id", "41"), sent.get(1));
        assertEquals(List.of(Duration.ofSeconds(2)), pauses);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Evidence>> rows = ArgumentCaptor.forClass(List.class);
        @SuppressWarnings("unchecked") ArgumentCaptor<Optional<Cursor>> cursor = ArgumentCaptor.forClass(Optional.class);
        verify(evidence).save(eq(SOURCE), eq("job-1"), rows.capture(), cursor.capture());
        // Oldest first; the cursor is the newest second plus the seqnos stored at it.
        assertEquals(List.of("10", "11"), rows.getValue().stream().map(Evidence::entryRef).toList());
        assertEquals(new Cursor(ts(2), List.of("11")), cursor.getValue().orElseThrow());
        Evidence named = rows.getValue().get(1), other = rows.getValue().get(0);
        assertEquals(PolicySnapshot.ref(SOURCE, "device-group", "Synthetic DG"), named.containerRef());
        assertNull(other.containerRef(), "a path that names no device group stays UNKNOWN, not guessed");
        assertEquals("masked:15", named.adminRef());
        assertEquals("edit", named.commandClass());
        assertEquals("Succeeded", named.resultClass());
        assertEquals("DEVICE_LOCAL", named.timeBasis());
        assertEquals(ts(2).replace('/', '-'), named.changeTime());
        // Nothing the log said about people, names or values reaches a stored row.
        String stored = rows.getValue().toString();
        for (String raw : List.of("synthetic-admin", "synthetic-value", "rule-alpha", "Synthetic DG", "obj-1", SECRET_TAG))
            assertFalse(stored.contains(raw), raw);
        assertTrue(java.util.Arrays.stream(Evidence.class.getRecordComponents()).noneMatch(c -> c.getName().toLowerCase().contains("detail")
                || c.getName().toLowerCase().contains("raw")
                || (c.getName().toLowerCase().contains("name") && !c.getName().equals("adminName"))));
    }

    @Test void withTheMountedKeyTheAdminAndPathAreKeyedDigestsNotText() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        answers.add(ENQUEUED);
        answers.add(fin(List.of(entry(ts(1), "10", "synthetic-admin", PATH_PREFIX, "edit"))));
        var fingerprint = HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32]));
        run(reader(trial(), signed, OPEN, fingerprint));
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Evidence>> rows = ArgumentCaptor.forClass(List.class);
        verify(evidence).save(any(), any(), rows.capture(), any());
        Evidence row = rows.getValue().get(0);
        assertTrue(row.adminRef().matches("[0-9a-f]{64}"));
        assertTrue(row.pathHmac().matches("[0-9a-f]{64}"));
        assertNotEquals(row.adminRef(), row.pathHmac());
        assertFalse(row.toString().contains("synthetic-admin"));
    }

    @Test void anIncrementalPageDropsTheBoundarySecondsKnownEntriesAndAdvancesTheCursor() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(5), List.of("5"))));
        answers.add(ENQUEUED);
        answers.add(fin(List.of(entry(ts(5), "5", "a", PATH_PREFIX, "edit"), entry(ts(5), "6", "a", PATH_PREFIX, "edit"),
                entry(ts(7), "9", "a", PATH_PREFIX, "set"))));
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals(2, result.entries());
        assertEquals("forward", sent.get(0).get("dir"));
        assertEquals("(receive_time geq '" + ts(5) + "')", sent.get(0).get("query"));
        assertEquals("1000", sent.get(0).get("nlogs"));
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Evidence>> rows = ArgumentCaptor.forClass(List.class);
        @SuppressWarnings("unchecked") ArgumentCaptor<Optional<Cursor>> cursor = ArgumentCaptor.forClass(Optional.class);
        verify(evidence).save(any(), any(), rows.capture(), cursor.capture());
        assertEquals(List.of("6", "9"), rows.getValue().stream().map(Evidence::entryRef).toList());
        assertEquals(new Cursor(ts(7), List.of("9")), cursor.getValue().orElseThrow());
    }

    @Test void anEmptyPageIsNoNewDataAndLeavesTheCursor() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(5), List.of("5"))));
        answers.add(ENQUEUED);
        answers.add(fin(List.of()));
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals("NO_NEW_DATA", result.outcome());
        @SuppressWarnings("unchecked") ArgumentCaptor<Optional<Cursor>> cursor = ArgumentCaptor.forClass(Optional.class);
        verify(evidence).save(any(), any(), eq(List.of()), cursor.capture());
        assertTrue(cursor.getValue().isEmpty());
    }

    @Test void aQueryTheDeviceDidNotHonourIsUnknownAndStoresNothing() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(5), List.of("5"))));
        answers.add(ENQUEUED);
        answers.add(fin(List.of(entry(ts(1), "2", "a", PATH_PREFIX, "edit"))));
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals("QUERY_NOT_HONORED", result.reason());
        verify(evidence, never()).save(any(), any(), any(), any());
    }

    @Test void anUnfinishedLogJobIsUnknownAfterExactlyThirtyPollsAndStoresNothing() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        answers.add(ENQUEUED);
        for (int i = 0; i < 40; i++) answers.add(ACTIVE);
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals("LOG_JOB_NOT_FINISHED", result.reason());
        assertEquals(30, pauses.size());
        assertEquals(31, sent.size(), "one enqueue and 30 polls, no more");
        verify(evidence, never()).save(any(), any(), any(), any());
    }

    @Test void anApiErrorAnUnreadableJobIdAndAnUnreadablePageAreUnknown() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        answers.add("<response status=\"error\" code=\"7\"><msg>x</msg></response>");
        assertEquals("API_ERROR", run(reader(trial(), signed, OPEN, null)).reason());
        answers.clear(); sent.clear();
        answers.add("<response status=\"success\"><result><job>not-digits</job></result></response>");
        assertEquals("LOG_JOB_NOT_ENQUEUED", run(reader(trial(), signed, OPEN, null)).reason());
        answers.clear(); sent.clear();
        answers.add(ENQUEUED);
        answers.add(fin(List.of("<entry><receive_time>yesterday</receive_time><seqno>7</seqno></entry>")));
        assertEquals("LOG_ENTRY_TIME_UNREADABLE", run(reader(trial(), signed, OPEN, null)).reason());
        verify(evidence, never()).save(any(), any(), any(), any());
    }

    @Test void aFullPageRunStopsAtFourPagesAndReportsBacklog() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(0), List.of())));
        AtomicInteger page = new AtomicInteger();
        doAnswer(call -> {
            XmlApiSpec spec = call.getArgument(1);
            sent.add(spec.formParams());
            if (!"get".equals(spec.formParams().get("action"))) return new XmlApiResult.Completed(200, ENQUEUED);
            int p = page.getAndIncrement();
            List<String> entries = new ArrayList<>();
            for (int i = 0; i < PanoramaConfigLogReader.PAGE_SIZE; i++)
                entries.add(entry(ts(1 + p * PanoramaConfigLogReader.PAGE_SIZE + i), String.valueOf(1 + p * PanoramaConfigLogReader.PAGE_SIZE + i), "a", PATH_PREFIX, "edit"));
            return new XmlApiResult.Completed(200, fin(entries));
        }).when(transport).xmlApiCall(any(), any(), any());
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals("BACKLOG", result.outcome());
        assertEquals(4, result.pages());
        assertEquals(4, sent.stream().filter(m -> m.containsKey("query")).count(), "at most four pages per Panorama per run");
    }

    private static final String RULE_PATH = PATH_PREFIX + "/pre-rulebase/security/rules/entry[@name='rule-alpha']";

    private static String entryWithResult(String time, String seqno, String admin, String path, String cmd, String result) {
        return entry(time, seqno, admin, path, cmd).replace("<result>Succeeded</result>", "<result>" + result + "</result>");
    }

    private List<Evidence> storedFor(List<String> entries, HostnameFingerprint fingerprint) {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        answers.add(ENQUEUED);
        answers.add(fin(entries));
        run(reader(trial(), signed, OPEN, fingerprint));
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Evidence>> rows = ArgumentCaptor.forClass(List.class);
        verify(evidence).save(any(), any(), rows.capture(), any());
        return rows.getValue();
    }

    private static HostnameFingerprint key() { return HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32])); }

    @Test void theAdministratorNameIsKeptOnlyForASuccessfulChangeThatNamesARule() {
        var rows = storedFor(List.of(
                entry(ts(5), "15", "synthetic-admin", RULE_PATH, "edit"),
                entry(ts(4), "14", "synthetic-admin", RULE_PATH, "commit"),
                entryWithResult(ts(3), "13", "synthetic-admin", RULE_PATH, "edit", "Failed"),
                entry(ts(2), "12", "synthetic-admin", "/config/shared/address/entry[@name='obj-1']", "set"),
                entry(ts(1), "11", "synthetic-admin", PATH_PREFIX, "delete")), key());
        var byRef = rows.stream().collect(java.util.stream.Collectors.toMap(Evidence::entryRef, e -> e));
        assertEquals("synthetic-admin", byRef.get("15").adminName());
        assertTrue(byRef.get("15").ruleRefHmac().matches("[0-9a-f]{64}"));
        assertNull(byRef.get("14").adminName(), "a commit keeps the keyed reference only");
        assertNull(byRef.get("13").adminName(), "a failed command keeps the keyed reference only");
        assertNull(byRef.get("12").adminName(), "an object edit names no rule");
        assertNull(byRef.get("11").adminName(), "a device-group path without a rule names no rule");
        assertNull(byRef.get("11").ruleRefHmac());
        assertTrue(byRef.get("15").adminRef().matches("[0-9a-f]{64}"), "the keyed reference is still stored next to the name");
        // Neither a rule name nor a device-group name reaches a row, only the keyed digest of them.
        for (String raw : List.of("rule-alpha", "Synthetic DG", "obj-1")) assertFalse(rows.toString().contains(raw), raw);
    }

    @Test void withoutTheProductKeyNoNameAndNoRuleReferenceAreKept() {
        var row = storedFor(List.of(entry(ts(1), "10", "synthetic-admin", RULE_PATH, "edit")), null).get(0);
        assertNull(row.adminName());
        assertNull(row.ruleRefHmac());
    }

    @Test void aRedactedOrOversizedAdministratorNameIsNeverStored() {
        var rows = storedFor(List.of(
                entry(ts(2), "11", "a".repeat(129), RULE_PATH, "edit"),
                entry(ts(1), "10", "&lt;redacted&gt;", RULE_PATH, "edit")), key());
        assertTrue(rows.stream().allMatch(r -> r.adminName() == null));
    }

    @Test void theRunNoteCarriesCountsOnlyShapesAndNoName() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        when(evidence.save(any(), any(), any(), any())).thenReturn(2);
        answers.add(ENQUEUED);
        answers.add(fin(List.of(
                entry(ts(2), "11", "synthetic-admin", RULE_PATH, "edit"),
                entry(ts(1), "10", "synthetic-admin", RULE_PATH, "commit"))));
        var result = run(reader(trial(), signed, OPEN, key()));
        String note = result.note();
        assertTrue(note.contains("shapes paths={OTHER_OBJECT=0, RULE_FIELD_PATH=0, RULE_PATH=1, SHARED_RULE_PATH=0, UNMATCHED=0}"), note);
        assertTrue(note.contains("commits={commit/Succeeded=1}"), note);
        for (String raw : List.of("synthetic-admin", "rule-alpha", "Synthetic DG")) assertFalse(note.contains(raw), raw);
        assertEquals("PAN_CONFIG_LOG outcome=OFF entries=0 resultBytes=0 enqueueToFinMs=0 pages=0",
                reader(PolicyCompletenessSettings.OFF, signed, OPEN, null).read(SOURCE, "j", true, OPEN, target, new char[0], () -> true).note(),
                "an OFF or UNKNOWN run carries no shape fields");
    }

    @Test void theContainerRefComesOnlyFromADeviceGroupPath() {
        assertEquals(PolicySnapshot.ref(SOURCE, "device-group", "Synthetic DG"), PanoramaConfigLogReader.containerRef(SOURCE, PATH_PREFIX + "/x"));
        assertEquals(PolicySnapshot.ref(SOURCE, "device-group", "Name 'quoted'"),
                PanoramaConfigLogReader.containerRef(SOURCE, "/device-group/entry[@name=\"Name 'quoted'\"]"));
        assertNull(PanoramaConfigLogReader.containerRef(SOURCE, "/config/shared/address"));
        assertNull(PanoramaConfigLogReader.containerRef(SOURCE, ""));
        assertNull(PanoramaConfigLogReader.containerRef(SOURCE, "/device-group/entry[@name='<redacted>']"));
    }

    // ---- lane 6: the device groups a change touched, from full-path, used by no read ------------------------------------

    @Test void aReadFromTheCursorToTheEndNamesTheChangedGroupsAndCountsThem() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(5), List.of("5"))));
        answers.add(ENQUEUED);
        answers.add(fin(List.of(vendorEntry(ts(6), "6", "device-group  Synthetic DG address  obj-1", PATH_PREFIX + "/address/entry[@name='obj-1']"))));
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals(java.util.Set.of(PolicySnapshot.ref(SOURCE, "device-group", "Synthetic DG")), result.changedGroups().groupRefs());
        assertTrue(result.changedGroups().determined());
        assertTrue(result.note().contains("deviceGroups named=1 unnamed={NO_PATH=0, OTHER_FORM=0, SHARED=0, TEMPLATE=0} distinct=1"), result.note());
        assertFalse(result.note().contains("Synthetic DG"), result.note());
    }

    @Test void aFirstReadOrAFailedReadDoesNotSayWhichGroupsChanged() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        answers.add(ENQUEUED);
        answers.add(fin(List.of(vendorEntry(ts(1), "1", "x", PATH_PREFIX))));
        assertEquals(PanChangedGroups.Reason.FIRST_READ, run(reader(trial(), signed, OPEN, null)).changedGroups().reason());
        answers.add("<response status=\"error\" code=\"7\"><msg>x</msg></response>");
        assertEquals(PanChangedGroups.Reason.NOT_READ, run(reader(trial(), signed, OPEN, null)).changedGroups().reason());
        assertEquals(PanChangedGroups.Reason.NOT_READ, run(reader(PolicyCompletenessSettings.OFF, signed, OPEN, null)).changedGroups().reason());
    }

    @Test void aReadThatLeavesABacklogDoesNotSayWhichGroupsChanged() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.of(new Cursor(ts(5), List.of())));
        answers.add(ENQUEUED);
        List<String> page = new ArrayList<>();
        for (int i = 1; i <= PanoramaConfigLogReader.PAGE_SIZE; i++) page.add(entry(ts(5), String.valueOf(i), "a", PATH_PREFIX, "edit"));
        answers.add(fin(page));
        var result = run(reader(trial(), signed, OPEN, null));
        assertEquals("BACKLOG", result.outcome());
        assertEquals(PanChangedGroups.Reason.LOG_UNFINISHED, result.changedGroups().reason());
    }

    // ---- root cause of 2026-12-16: a config-log edit names a FIELD of the rule, never the rule entry itself -----------------

    private static final String DG_PATH = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='Synthetic DG']";

    @Test void everyPanoramaRulePathShapeGivesTheRuleReferenceAndTheAdministratorTheHistorySideComputes() {
        record Case(String path, String section, String scope) {}
        List<Case> cases = List.of(
                new Case(DG_PATH + "/pre-rulebase/security/rules/entry[@name='Rule 1']/source", "Pre rules", "Synthetic DG"),
                new Case(DG_PATH + "/post-rulebase/security/rules/entry[@name='Rule 1']/action", "Post rules", "Synthetic DG"),
                new Case(DG_PATH + "/pre-rulebase/nat/rules/entry[@name='Rule 1']/destination-translation", "Pre NAT rules", "Synthetic DG"),
                new Case(DG_PATH + "/post-rulebase/nat/rules/entry[@name='Rule 1']", "Post NAT rules", "Synthetic DG"),
                new Case("/config/shared/pre-rulebase/security/rules/entry[@name='Rule 1']/service/member[1]", "Pre rules", "Shared"),
                new Case("/config/shared/post-rulebase/nat/rules/entry[@name=\"Rule 1\"]/description", "Post NAT rules", "Shared"));
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < cases.size(); i++) entries.add(entry(ts(10 + i), String.valueOf(100 + i), "synthetic-admin", cases.get(i).path(), "edit"));
        var rows = storedFor(entries, key());
        for (int i = 0; i < cases.size(); i++) {
            Evidence row = rows.get(i);
            var expected = PanRuleRef.hmac(key(), PanRuleRef.fromSnapshot(cases.get(i).scope(), cases.get(i).section(), "Rule 1").orElseThrow());
            assertEquals(expected, row.ruleRefHmac(), cases.get(i).section() + " " + cases.get(i).scope());
            assertEquals("synthetic-admin", row.adminName());
        }
    }

    // ---- root cause of 2026-12-17 (design section 15): path is the CLI form, the XPath form is in full-path ---------------

    /** A synthetic entry shaped like the vendor's: {@code path} in the space-separated CLI form, {@code full-path} optional. */
    private static String vendorEntry(String time, String seqno, String path, String fullPath) {
        return "<entry logid=\"7000000000000000002\"><receive_time>" + time + "</receive_time><seqno>" + seqno + "</seqno>"
                + "<admin>synthetic-admin</admin><cmd>edit</cmd><client>Web</client><result>Succeeded</result><path>" + path + "</path>"
                + (fullPath == null ? "" : "<full-path>" + fullPath + "</full-path>") + "</entry>";
    }

    @Test void everyRealPathClassGivesTheReferenceTheHistorySideComputesAndAnUnreadableOneGivesNone() {
        record Case(String path, String fullPath, String scope, String section, String rule) {}
        List<Case> cases = List.of(
                // CLI form only: the device-group rule entry, two spaces before a name as the vendor writes it.
                new Case(" device-group  DG-ALPHA pre-rulebase security rules  Rule-1", null, "DG-ALPHA", "Pre rules", "Rule-1"),
                // CLI form only, a field of the rule (post-rulebase), one space.
                new Case("device-group DG-ALPHA post-rulebase security rules Rule-1 source", null, "DG-ALPHA", "Post rules", "Rule-1"),
                new Case("device-group  DG-ALPHA pre-rulebase nat rules  Rule-1 destination-translation", null, "DG-ALPHA", "Pre NAT rules", "Rule-1"),
                // CLI form only, Shared.
                new Case(" shared post-rulebase nat rules  Rule-1", null, "Shared", "Post NAT rules", "Rule-1"),
                new Case("shared  pre-rulebase  security  rules  Rule-1  action", null, "Shared", "Pre rules", "Rule-1"),
                // CLI form with quoted names holding white space.
                new Case("device-group  \"DG ALPHA\" pre-rulebase security rules  \"Rule 1\" service", null, "DG ALPHA", "Pre rules", "Rule 1"),
                // Both fields: the XPath form in full-path wins, even where the CLI form alone could not be read (unquoted spaces).
                new Case("device-group  Synthetic DG pre-rulebase security rules  Rule 1 source",
                        DG_PATH + "/pre-rulebase/security/rules/entry[@name='Rule 1']/source", "Synthetic DG", "Pre rules", "Rule 1"),
                new Case("shared post-rulebase security rules  Rule-1",
                        "/config/shared/post-rulebase/security/rules/entry[@name='Rule-1']", "Shared", "Post rules", "Rule-1"),
                // The XPath form in path (the fixture form of the first builds) still reads.
                new Case(DG_PATH + "/post-rulebase/nat/rules/entry[@name='Rule 1']", null, "Synthetic DG", "Post NAT rules", "Rule 1"));
        List<String> entries = new ArrayList<>();
        for (int i = 0; i < cases.size(); i++) entries.add(vendorEntry(ts(10 + i), String.valueOf(200 + i), cases.get(i).path(), cases.get(i).fullPath()));
        // Not a rule reference: an unquoted name with a space in the CLI form only, an object, a rulebase container.
        entries.add(vendorEntry(ts(30), "300", "device-group DG-ALPHA pre-rulebase security rules Web Servers", null));
        entries.add(vendorEntry(ts(31), "301", "device-group  DG-ALPHA address  obj-1", null));
        entries.add(vendorEntry(ts(32), "302", "device-group  DG-ALPHA pre-rulebase security rules", null));
        var rows = storedFor(entries, key());
        var byRef = rows.stream().collect(java.util.stream.Collectors.toMap(Evidence::entryRef, e -> e));
        for (int i = 0; i < cases.size(); i++) {
            Case c = cases.get(i);
            Evidence row = byRef.get(String.valueOf(200 + i));
            var expected = PanRuleRef.hmac(key(), PanRuleRef.fromSnapshot(c.scope(), c.section(), c.rule()).orElseThrow());
            assertEquals(expected, row.ruleRefHmac(), c.path());
            assertEquals("synthetic-admin", row.adminName(), c.path());
            assertTrue(row.pathHmac().matches("[0-9a-f]{64}"));
        }
        for (String unreadable : List.of("300", "301", "302")) {
            assertNull(byRef.get(unreadable).ruleRefHmac(), unreadable);
            assertNull(byRef.get(unreadable).adminName(), unreadable);
        }
        for (String raw : List.of("DG-ALPHA", "Rule-1", "Synthetic DG", "Web Servers")) assertFalse(rows.toString().contains(raw), raw);
    }

    @Test void theShapeNoteCountsACliRulePathAsARulePath() {
        when(evidence.cursor(SOURCE)).thenReturn(Optional.empty());
        when(evidence.save(any(), any(), any(), any())).thenReturn(3);
        answers.add(ENQUEUED);
        answers.add(fin(List.of(
                vendorEntry(ts(3), "12", "device-group  DG-ALPHA pre-rulebase security rules  Rule-1", null),
                vendorEntry(ts(2), "11", "device-group  DG-ALPHA pre-rulebase security rules  Rule-1 source", null),
                vendorEntry(ts(1), "10", "device-group  DG-ALPHA address  obj-1", null))));
        String note = run(reader(trial(), signed, OPEN, key())).note();
        assertTrue(note.contains("shapes paths={OTHER_OBJECT=1, RULE_FIELD_PATH=1, RULE_PATH=1, SHARED_RULE_PATH=0, UNMATCHED=0}"), note);
    }

    // ---- the one-time backfill -----------------------------------------------------------------------------------------

    private static final String SINCE = "2026/10/15 00:00:00";

    private static PolicyCompletenessSettings approved() {
        return new PolicyCompletenessSettings(Optional.of(SOURCE), Optional.empty(), Optional.empty(), true);
    }

    private PanoramaConfigLogReader.Result backfill(PanoramaConfigLogReader reader) {
        return reader.backfill(SOURCE, "job-9", OPEN, target, "synthetic-key".toCharArray(), () -> true, SINCE);
    }

    @Test void theBackfillReadsNothingUnlessTheSettingApprovesItAndNamesThisSource() {
        assertEquals("BACKFILL_NOT_APPROVED", backfill(reader(trial(), signed, OPEN, key())).reason());
        assertEquals("OFF", backfill(reader(new PolicyCompletenessSettings(Optional.of("another-manager"), Optional.empty(), Optional.empty(), true),
                signed, OPEN, key())).outcome());
        assertEquals("OUTSIDE_JOB_WINDOW", reader(approved(), signed, CLOSED, key())
                .backfill(SOURCE, "job-9", CLOSED, target, new char[0], () -> true, SINCE).reason());
        assertEquals("CURSOR_SHAPE_INVALID", reader(approved(), signed, OPEN, key())
                .backfill(SOURCE, "job-9", OPEN, target, new char[0], () -> true, "yesterday").reason());
        verifyNoInteractions(transport, evidence);
    }

    @Test void theBackfillUsesTheApprovedQueryShapeCompletesStoredRowsAndNeverMovesTheCursor() {
        answers.add(ENQUEUED);
        answers.add(fin(List.of(
                entry(ts(2), "12", "synthetic-admin", DG_PATH + "/pre-rulebase/security/rules/entry[@name='rule-alpha']/source", "edit"),
                entry(ts(1), "11", "synthetic-admin", DG_PATH + "/pre-rulebase/security/rules/entry[@name='rule-alpha']", "commit"))));
        when(evidence.saveBackfill(any(), any(), any())).thenReturn(2);
        var result = backfill(reader(approved(), signed, OPEN, key()));
        assertEquals("COLLECTED", result.outcome());
        assertEquals(2, result.entries());
        assertEquals(2, result.stored());
        Map<String, String> query = sent.get(0);
        assertEquals("forward", query.get("dir"));
        assertEquals("1000", query.get("nlogs"), "the same page size as the incremental read");
        assertEquals("(receive_time geq '" + SINCE + "')", query.get("query"));
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Evidence>> rows = ArgumentCaptor.forClass(List.class);
        verify(evidence).saveBackfill(eq(SOURCE), eq("job-9"), rows.capture());
        assertEquals("synthetic-admin", rows.getValue().get(0).adminName());
        assertNotNull(rows.getValue().get(0).ruleRefHmac());
        assertNull(rows.getValue().get(1).adminName(), "a commit never carries a name");
        verify(evidence, never()).save(any(), any(), any(), any());
        verify(evidence, never()).cursor(any());
        verifyNoInteractions(policies);
    }

    @Test void theBackfillPagesWithinItsBoundAndSavesEachPageAsItIsRead() {
        AtomicInteger page = new AtomicInteger();
        doAnswer(call -> {
            XmlApiSpec spec = call.getArgument(1);
            sent.add(spec.formParams());
            if (!"get".equals(spec.formParams().get("action"))) return new XmlApiResult.Completed(200, ENQUEUED);
            int p = page.getAndIncrement();
            List<String> entries = new ArrayList<>();
            int n = p < 2 ? PanoramaConfigLogReader.PAGE_SIZE : 5;
            for (int i = 0; i < n; i++) {
                int at = 1 + p * PanoramaConfigLogReader.PAGE_SIZE + i;
                entries.add(entry(ts(at), String.valueOf(at), "a", DG_PATH + "/pre-rulebase/security/rules/entry[@name='r']/source", "edit"));
            }
            return new XmlApiResult.Completed(200, fin(entries));
        }).when(transport).xmlApiCall(any(), any(), any());
        when(evidence.saveBackfill(any(), any(), any())).thenAnswer(call -> ((List<?>) call.getArgument(2)).size());
        var result = backfill(reader(approved(), signed, OPEN, key()));
        assertEquals("COLLECTED", result.outcome());
        assertEquals(3, result.pages());
        assertEquals(2 * PanoramaConfigLogReader.PAGE_SIZE + 5, result.stored());
        verify(evidence, times(3)).saveBackfill(eq(SOURCE), eq("job-9"), any());
        assertEquals("(receive_time geq '" + ts(PanoramaConfigLogReader.PAGE_SIZE) + "')", sent.stream()
                .filter(m -> m.containsKey("query")).skip(1).findFirst().orElseThrow().get("query"), "the next page starts at the newest second read");
    }

    @Test void aBackfillQueryTheDeviceDidNotHonourStoresNothingMore() {
        answers.add(ENQUEUED);
        answers.add(fin(List.of(entry("2026/10/14 23:59:59", "2", "a", DG_PATH, "edit"))));
        assertEquals("QUERY_NOT_HONORED", backfill(reader(approved(), signed, OPEN, key())).reason());
        verify(evidence, never()).saveBackfill(any(), any(), any());
    }
}
