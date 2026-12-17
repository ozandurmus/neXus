package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Edit;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Pending;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.RuleIdentity;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;

/**
 * The join of design section 4.2 against stored rows only: synthetic names, a zero key, no database, no device. Device time
 * is Europe/Istanbul (UTC+3 in November), so the collection at 09:00Z is 12:00:00 device time.
 */
class PolicyChangeActorResolverTest {
    private static final Instant NOW = Instant.parse("2026-11-12T10:00:00Z");
    private static final Instant COLLECTED = Instant.parse("2026-11-12T09:00:00Z");   // 12:00:00 device
    private static final Instant PREVIOUS = Instant.parse("2026-11-12T03:00:00Z");   // 06:00:00 device
    private static final HostnameFingerprint KEY = HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32]));
    private static final String REF = PanRuleRef.hmac(KEY, PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE").orElseThrow());
    private static final String OTHER_REF = PanRuleRef.hmac(KEY, PanRuleRef.fromSnapshot("DG-EXAMPLE", "Pre rules", "Rule-OTHER").orElseThrow());

    private PolicyChangeActorRepository repository;
    private PolicyChangeActorResolver resolver;

    @BeforeEach void setUp() {
        repository = mock(PolicyChangeActorRepository.class);
        resolver = new PolicyChangeActorResolver(repository, KEY);
        when(repository.identities(eq("p1"), any())).thenReturn(Map.of("uuid:r1", new RuleIdentity("DG-EXAMPLE", "Pre rules", "Rule-EXAMPLE")));
        when(repository.previousObservation(eq("src"), eq("c1"), eq(COLLECTED))).thenReturn(Optional.of(PREVIOUS));
        // A commit at 11:50 inside (P - 5 min, C + 5 min], and an earlier commit the day before.
        when(repository.commitTimes("src", "2026-11-12 05:55:00", "2026-11-12 12:05:00")).thenReturn(List.of("2026-11-12 11:50:00"));
        when(repository.commitBefore("src", "2026-11-12 11:50:00")).thenReturn(Optional.of("2026-11-11 17:00:00"));
    }

    private static Pending row(String type) { return new Pending(7, "p1", "uuid:r1", type, COLLECTED, "c1", null); }

    private static Edit edit(String id, String ref, String adminRef, String name, String cmd) {
        return new Edit(id, ref, adminRef, name, cmd, "2026-11-12 10:00:00");
    }

    private Link only(String type) {
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(row(type)));
        resolver.resolve("src", "job-1", NOW);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-1"), links.capture());
        assertEquals(1, links.getValue().size());
        return links.getValue().get(0);
    }

    /** A row whose answer depends on evidence the log has not (yet) given: no link is written, the row stays pending. */
    private PolicyChangeActorResolver.Result deferred(String type, String reason) {
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(row(type)));
        var result = resolver.resolve("src", "job-1", NOW);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-1"), links.capture());
        assertTrue(links.getValue().isEmpty(), "an evidence gap is never persisted as the row's answer");
        assertEquals(1, result.deferred());
        assertEquals(0, result.unknown());
        assertEquals(Map.of(reason, 1), result.reasons());
        assertTrue(result.note().contains("deferred=1"));
        return result;
    }

    @Test void oneAdministratorBeforeTheCommitIsMatchedEvenWithSeveralEntries() {
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(
                edit("e1", REF, "ref-a", "admin-a", "edit"), edit("e2", REF, "ref-a", "admin-a", "set"), edit("e3", OTHER_REF, "ref-b", "admin-b", "edit")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
        assertNull(link.reason());
    }

    @Test void twoAdministratorsOnTheSameRuleAreAmbiguousNeverPickedBetween() {
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(
                edit("e1", REF, "ref-a", "admin-a", "edit"), edit("e2", REF, "ref-b", "admin-b", "edit")));
        Link link = only("modified");
        assertEquals("AMBIGUOUS", link.state());
        assertEquals(List.of("admin-a", "admin-b"), link.names());
    }

    @Test void noEntryForTheRuleIsUnknownAndACommandThatCannotHaveCausedTheChangeIsNotACandidate() {
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(
                edit("e1", OTHER_REF, "ref-b", "admin-b", "edit"), edit("e2", REF, "ref-c", "admin-c", "delete")));
        Link link = only("modified");
        assertEquals("UNKNOWN", link.state());
        assertEquals("NO_ENTRY", link.reason());
        assertTrue(link.names().isEmpty());
    }

    @Test void aRemovedRuleOnlyMatchesADelete() {
        when(repository.identities(eq("p1"), any())).thenReturn(Map.of());
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(
                edit("e1", REF, "ref-a", "admin-a", "edit"), edit("e2", REF, "ref-b", "admin-b", "delete")));
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(new Pending(7, "p1", "uuid:r1", "removed", COLLECTED, "c1",
                "[{\"field\":\"name\",\"before\":\"Rule-EXAMPLE\",\"after\":null},{\"field\":\"section\",\"before\":\"Pre rules\",\"after\":null},"
                + "{\"field\":\"container\",\"before\":\"DG-EXAMPLE\",\"after\":null}]")));
        resolver.resolve("src", "job-1", NOW);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-1"), links.capture());
        assertEquals("MATCHED", links.getValue().get(0).state());
        assertEquals(List.of("admin-b"), links.getValue().get(0).names());
    }

    @Test void noCommitInTheCollectionWindowLeavesTheRowPendingNotUnknown() {
        when(repository.commitTimes("src", "2026-11-12 05:55:00", "2026-11-12 12:05:00")).thenReturn(List.of());
        deferred("modified", "NO_COMMIT_SEEN");
        verify(repository, never()).edits(any(), any(), any());
    }

    @Test void aWindowWithoutAnEarlierStoredCommitIsNotCoveredAndNeverNamesAnyoneButStaysPending() {
        when(repository.commitBefore("src", "2026-11-12 11:50:00")).thenReturn(Optional.empty());
        deferred("modified", "WINDOW_NOT_COVERED");
        verify(repository, never()).edits(any(), any(), any());
    }

    @Test void aWindowLongerThanThirtyDaysIsNotCoveredAndStaysPending() {
        when(repository.commitBefore("src", "2026-11-12 11:50:00")).thenReturn(Optional.of("2026-10-01 08:00:00"));
        deferred("modified", "WINDOW_NOT_COVERED");
    }

    @Test void withoutAPreviousCollectionTheRowStaysPending() {
        when(repository.previousObservation(any(), any(), any())).thenReturn(Optional.empty());
        deferred("modified", "PREVIOUS_COLLECTION_UNKNOWN");
    }

    @Test void aLaterRunLinksARowThatWasDeferredOnceTheEvidenceArrives() {
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(row("modified")));
        when(repository.commitTimes("src", "2026-11-12 05:55:00", "2026-11-12 12:05:00")).thenReturn(List.of());
        resolver.resolve("src", "job-1", NOW);
        when(repository.commitTimes("src", "2026-11-12 05:55:00", "2026-11-12 12:05:00")).thenReturn(List.of("2026-11-12 11:50:00"));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(edit("e1", REF, "ref-a", "admin-a", "edit")));
        resolver.resolve("src", "job-2", NOW);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-1"), links.capture());
        assertTrue(links.getValue().isEmpty());
        verify(repository).saveLinks(eq("job-2"), links.capture());
        assertEquals("MATCHED", links.getValue().get(0).state());
    }

    @Test void aRuleInALocalOrDefaultSectionHasNoReference() {
        when(repository.identities(eq("p1"), any())).thenReturn(Map.of("uuid:r1", new RuleIdentity("DG-EXAMPLE", "Local rules", "Rule-EXAMPLE")));
        assertEquals("RULE_REF_UNAVAILABLE", only("modified").reason());
        verify(repository, never()).commitTimes(any(), any(), any());
    }

    @Test void withoutTheProductKeyNothingIsLinkedToAName() {
        resolver = new PolicyChangeActorResolver(repository, null);
        assertEquals("RULE_REF_UNAVAILABLE", only("modified").reason());
    }

    @Test void theRunCountsOnlyAndClearsNamesOlderThanThirtyDays() {
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(row("modified")));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(edit("e1", REF, "ref-a", "admin-a", "edit")));
        when(repository.clearExpiredNames("src", "2026-10-13 13:00:00")).thenReturn(3);
        var result = resolver.resolve("src", "job-1", NOW);
        assertEquals(1, result.examined());
        assertEquals(1, result.matched());
        assertEquals(3, result.namesCleared());
        assertFalse(result.note().contains("admin-a"), "the transcript note carries counts, never a name");
        assertTrue(result.note().startsWith("PAN_ACTOR_LINK examined=1 matched=1"));
    }

    @Test void aRemovedRuleWhoseDiffLacksTheIdentityFieldsHasNoReference() {
        assertNull(PolicyChangeActorResolver.fromRemovedChanges("[{\"field\":\"name\",\"before\":\"Rule-EXAMPLE\"}]"));
        assertNull(PolicyChangeActorResolver.fromRemovedChanges("not json"));
        assertNull(PolicyChangeActorResolver.fromRemovedChanges(null));
    }

    // --- Commit job lifecycle from synthetic config-log XML (pan_change_actor_submitted_join_gap) ---

    private static final String RULE_XPATH =
            "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG-EXAMPLE']/pre-rulebase/security/rules/entry[@name='Rule-EXAMPLE']";

    private static String xmlEntry(String receiveTime, String seqno, String admin, String cmd, String result, String path, String jobId) {
        return "<entry logid=\"7000000000000000002\"><receive_time>" + receiveTime + "</receive_time><seqno>" + seqno + "</seqno>"
                + "<admin>" + admin + "</admin><cmd>" + cmd + "</cmd><result>" + result + "</result><path>" + path + "</path>"
                + (jobId == null ? "" : "<jobid>" + jobId + "</jobid>") + "</entry>";
    }

    private static String xmlEntry(String receiveTime, String seqno, String admin, String cmd, String result, String path) {
        return xmlEntry(receiveTime, seqno, admin, cmd, result, path, null);
    }

    private void ingestConfigLogXml(List<String> xmlEntries) throws Exception {
        String xml = PanLogTestData.fin(xmlEntries);
        PanLogPage page = PanLogPage.parse(xml);
        PanoramaConfigLogReader reader = new PanoramaConfigLogReader(null, k -> List.of(), null, null,
                com.securityexpert.nexus.ui2.worker.policy.PolicyCompletenessSettings.OFF,
                com.securityexpert.nexus.ui2.platform.JobWindowPolicy.SYSTEM, KEY);
        var evidenceRows = page.entries().stream().map(e -> reader.evidenceOf("src", e)).toList();
        var commits = evidenceRows.stream()
                .filter(e -> "commit".equals(e.commandClass()) && e.changeTime() != null)
                .map(e -> new PolicyChangeActorRepository.Commit(e.entryRef(), e.changeTime(), e.adminRef(), e.resultClass(), e.pathHmac()))
                .toList();
        var edits = evidenceRows.stream()
                .filter(e -> e.ruleRefHmac() != null && e.adminName() != null && "Succeeded".equals(e.resultClass()))
                .map(e -> new Edit(e.entryRef(), e.ruleRefHmac(), e.adminRef(), e.adminName(), e.commandClass(), e.changeTime()))
                .toList();
        when(repository.commits("src")).thenReturn(commits);
        when(repository.edits(eq("src"), anyString(), anyString())).thenAnswer(call -> {
            String from = call.getArgument(1);
            String to = call.getArgument(2);
            return edits.stream().filter(e -> e.time().compareTo(from) > 0 && e.time().compareTo(to) <= 0).toList();
        });
    }

    @Test void submittedThenSucceededInConfigLogXmlAttributesTheActor() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", ""),
                xmlEntry("2026/11/12 11:50:25", "13", "admin-a", "commit", "Succeeded", "")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
        assertNull(link.reason());
    }

    @Test void submittedThenFailedInConfigLogXmlDoesNotAttributeTheActor() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", ""),
                xmlEntry("2026/11/12 11:50:25", "13", "admin-a", "commit", "Failed", "")));
        deferred("modified", "NO_COMMIT_SEEN");
        verify(repository).deletePendingOutcomeLinks(List.of(7L));
    }

    @Test void submittedWithNoLaterEntryInConfigLogXmlKeepsActorAsSubmittedOutcomePending() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Submitted", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", "")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("submitted by admin-a, outcome pending"), link.names());
        assertNull(link.reason());
    }

    @Test void existingSucceededOnlyCommitInConfigLogXmlAttributesTheActor() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Succeeded", "")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
        assertNull(link.reason());
    }

    @Test void submittedWithNoRuleEditEntryNeverInventsAnActorFromTheCommit() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", "")));
        Link link = only("modified");
        assertEquals("UNKNOWN", link.state());
        assertEquals("NO_ENTRY", link.reason());
        assertTrue(link.names().isEmpty());
    }

    @Test void overlappingSubmittedCommitsMatchTheirOwnJobIdCompletion() throws Exception {
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", "", "40"),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", "", "41"),
                xmlEntry("2026/11/12 11:50:05", "13", "admin-a", "commit", "Submitted", "", "42"),
                xmlEntry("2026/11/12 11:50:10", "14", "admin-a", "commit", "Failed", "", "42"),
                xmlEntry("2026/11/12 11:50:20", "15", "admin-a", "commit", "Succeeded", "", "41")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
    }

    @Test void aPendingSubmittedCommitUpgradesToAttributedActorWhenSucceededArrivesOnLaterRead() throws Exception {
        when(repository.pending(eq("src"), any(), anyInt())).thenReturn(List.of(row("modified")));
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", "")));
        resolver.resolve("src", "job-1", NOW);
        ingestConfigLogXml(List.of(
                xmlEntry("2026/11/11 17:00:00", "10", "admin-a", "commit", "Succeeded", ""),
                xmlEntry("2026/11/12 10:00:00", "11", "admin-a", "edit", "Succeeded", RULE_XPATH),
                xmlEntry("2026/11/12 11:50:00", "12", "admin-a", "commit", "Submitted", ""),
                xmlEntry("2026/11/12 11:50:30", "13", "admin-a", "commit", "Succeeded", "")));
        resolver.resolve("src", "job-2", NOW);
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-1"), links.capture());
        assertEquals(List.of("submitted by admin-a, outcome pending"), links.getValue().get(0).names());
        verify(repository).saveLinks(eq("job-2"), links.capture());
        assertEquals(List.of("admin-a"), links.getValue().get(0).names());
    }

    // ---- root cause of 2026-12-16 and the one-time backfill ------------------------------------------------------------

    @Test void aConfigLogPathBelowTheRuleEntryGivesTheReferenceTheHistorySideJoinsOn() {
        String field = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG-EXAMPLE']"
                + "/pre-rulebase/security/rules/entry[@name='Rule-EXAMPLE']/source/member[2]";
        String fromLog = PanRuleRef.hmac(KEY, PanRuleRef.fromPath(field).orElseThrow());
        assertEquals(REF, fromLog, "the reader's reference for a field edit is the history row's reference");
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(edit("e1", fromLog, "ref-a", "admin-a", "edit")));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
    }

    @Test void theBackfillLooksAgainAtRowsLinkedUnknownNoEntryAndKeepsNothingElse() {
        when(repository.pending(eq("src"), any(), anyInt(), eq(true), eq(Long.MAX_VALUE))).thenReturn(List.of(row("modified")));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(edit("e1", REF, "ref-a", "admin-a", "edit")));
        var result = resolver.backfill("src", "job-2", NOW, Instant.parse("2026-11-12T00:00:00Z"));
        assertEquals(1, result.examined());
        assertEquals(1, result.matched());
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository).saveLinks(eq("job-2"), links.capture());
        assertEquals("MATCHED", links.getValue().get(0).state());
        // A second look is never asked for: the next page starts below the lowest revision already seen (here the batch was short).
        verify(repository, times(1)).pending(eq("src"), any(), anyInt(), eq(true), anyLong());
        verify(repository, never()).pending(eq("src"), any(), anyInt());
    }

    @Test void anEntryPanoramaNoLongerHoldsLeavesTheRowUnknownNoEntry() {
        when(repository.pending(eq("src"), any(), anyInt(), eq(true), eq(Long.MAX_VALUE))).thenReturn(List.of(row("modified")));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of());
        var result = resolver.backfill("src", "job-2", NOW, Instant.parse("2026-11-12T00:00:00Z"));
        assertEquals(1, result.unknown());
        assertEquals(Map.of("NO_ENTRY", 1), result.reasons());
    }

    @Test void theBackfillPagesByRevisionIdAndStopsOnAShortPage() {
        List<Pending> full = new java.util.ArrayList<>();
        for (int i = 0; i < PolicyChangeActorResolver.BATCH; i++) full.add(new Pending(10_000 - i, "p1", "uuid:r1", "modified", COLLECTED, "c1", null));
        when(repository.pending(eq("src"), any(), anyInt(), eq(true), eq(Long.MAX_VALUE))).thenReturn(full);
        when(repository.pending(eq("src"), any(), anyInt(), eq(true), eq(10_000L - PolicyChangeActorResolver.BATCH + 1))).thenReturn(List.of());
        var result = resolver.backfill("src", "job-2", NOW, Instant.parse("2026-11-12T00:00:00Z"));
        assertEquals(PolicyChangeActorResolver.BATCH, result.examined());
        verify(repository, times(2)).pending(eq("src"), any(), anyInt(), eq(true), anyLong());
    }

    @Test void theBackfillStartsTheLogReadAtTheEditLookbackBeforeTheFirstUnresolvedRow() {
        when(repository.firstUnresolved("src")).thenReturn(Optional.of(Instant.parse("2026-11-12T09:00:00Z"))); // 12:00 device
        var start = resolver.backfillStart("src").orElseThrow();
        assertEquals(Instant.parse("2026-11-12T09:00:00Z"), start.rowsFrom());
        assertEquals("2026/10/13 12:00:00", start.logFrom());
        when(repository.firstUnresolved("src")).thenReturn(Optional.empty());
        assertTrue(resolver.backfillStart("src").isEmpty());
    }
    // ---- design section 15: stored evidence answers again (no device read) ----------------------------------------------

    private static final String CLI_RULE_PATH = "device-group  DG-EXAMPLE pre-rulebase security rules  Rule-EXAMPLE";

    /** One synthetic entry as the reader stores it today. */
    private static PolicyChangeEvidenceRepository.Evidence stored(String seqno, String admin, String path) throws Exception {
        PanLogPage page = PanLogPage.parse(PanLogTestData.fin(List.of(xmlEntry("2026/11/12 10:00:00", seqno, admin, "edit", "Succeeded", path))));
        PanoramaConfigLogReader reader = new PanoramaConfigLogReader(null, k -> List.of(), null, null,
                com.securityexpert.nexus.ui2.worker.policy.PolicyCompletenessSettings.OFF,
                com.securityexpert.nexus.ui2.platform.JobWindowPolicy.SYSTEM, KEY);
        return reader.evidenceOf("src", page.entries().get(0));
    }

    /** The same entry as the builds before the fix stored it: no rule reference, no name; the keyed path and administrator hashes. */
    private static Edit beforeTheFix(PolicyChangeEvidenceRepository.Evidence e) {
        return new Edit(e.entryRef(), null, e.adminRef(), null, e.commandClass(), e.changeTime(), e.pathHmac());
    }

    private List<List<Link>> savedLinks(String jobId) {
        @SuppressWarnings("unchecked") ArgumentCaptor<List<Link>> links = ArgumentCaptor.forClass(List.class);
        verify(repository, atLeastOnce()).saveLinks(eq(jobId), links.capture());
        return links.getAllValues();
    }

    @Test void theCliPathTheVendorWritesNowGivesTheReferenceAndTheNameTheJoinNeeds() throws Exception {
        var today = stored("21", "admin-a", CLI_RULE_PATH);
        assertEquals(REF, today.ruleRefHmac(), "root cause of 2026-12-17: this was null for every CLI-form path");
        assertEquals("admin-a", today.adminName());
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(
                new Edit(today.entryRef(), today.ruleRefHmac(), today.adminRef(), today.adminName(), today.commandClass(), today.changeTime(), today.pathHmac())));
        Link link = only("modified");
        assertEquals("MATCHED", link.state());
        assertEquals(List.of("admin-a"), link.names());
    }

    @Test void anUnknownLinkIsRelinkedFromStoredEvidenceByPathHashAndAdministratorReference() throws Exception {
        var old = stored("21", "admin-a", CLI_RULE_PATH);
        var otherRule = stored("22", "admin-b", CLI_RULE_PATH.replace("Rule-EXAMPLE", "Rule-OTHER"));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(beforeTheFix(old), beforeTheFix(otherRule)));
        // A later entry of the same administrator stored the name under the same keyed reference.
        when(repository.adminNames("src")).thenReturn(Map.of(old.adminRef(), "admin-a", otherRule.adminRef(), "admin-b"));
        when(repository.relinkCandidates("src", PolicyChangeActorResolver.BATCH)).thenReturn(List.of(row("modified")), List.of());
        var result = resolver.resolve("src", "job-5", NOW);
        List<Link> all = savedLinks("job-5").stream().flatMap(List::stream).toList();
        assertEquals(1, all.size());
        assertEquals("MATCHED", all.get(0).state());
        assertEquals(List.of("admin-a"), all.get(0).names());
        assertEquals(1, result.relinkExamined());
        assertTrue(result.note().contains("relinkExamined=1"));
        assertFalse(result.note().contains("admin-a"));
        verify(repository, never()).touchLinks(any(), eq(List.of(7L)));
    }

    @Test void aCandidateWhoseAdministratorCannotBeNamedIsUnknownNeverAMatchForAnother() throws Exception {
        var unnamed = stored("21", "admin-a", CLI_RULE_PATH);
        var named = stored("22", "admin-b", CLI_RULE_PATH);
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(beforeTheFix(unnamed),
                new Edit(named.entryRef(), named.ruleRefHmac(), named.adminRef(), named.adminName(), "edit", named.changeTime(), named.pathHmac())));
        Link link = only("modified");
        assertEquals("UNKNOWN", link.state());
        assertEquals("ADMIN_NAME_UNAVAILABLE", link.reason());
        assertTrue(link.names().isEmpty());
    }

    @Test void aStoredPathHashOfAFieldOrOfAnotherRuleIsNotACandidate() throws Exception {
        var field = stored("21", "admin-a", CLI_RULE_PATH + " source");
        var other = stored("22", "admin-a", CLI_RULE_PATH.replace("pre-rulebase", "post-rulebase"));
        when(repository.edits("src", "2026-11-11 17:00:00", "2026-11-12 11:50:00")).thenReturn(List.of(beforeTheFix(field), beforeTheFix(other)));
        when(repository.adminNames("src")).thenReturn(Map.of(field.adminRef(), "admin-a"));
        Link link = only("modified");
        assertEquals("NO_ENTRY", link.reason(), "a field path's hash names no single entry text: it stays UNKNOWN");
    }

    @Test void aRelinkWithoutANewAnswerKeepsTheLinkAndAnEvidenceGapOnlyMarksItLookedAt() {
        when(repository.relinkCandidates("src", PolicyChangeActorResolver.BATCH)).thenReturn(List.of(row("modified")), List.of());
        when(repository.commitTimes("src", "2026-11-12 05:55:00", "2026-11-12 12:05:00")).thenReturn(List.of());
        resolver.resolve("src", "job-6", NOW);
        verify(repository).touchLinks("job-6", List.of(7L));
        assertTrue(savedLinks("job-6").stream().allMatch(List::isEmpty), "the earlier UNKNOWN answer is not replaced by a deferral");
        verify(repository, never()).deletePendingOutcomeLinks(any());
    }

    @Test void theRelinkPassIsBoundedAndNeverLooksAtARowTwiceInOneRun() {
        List<Pending> page = new java.util.ArrayList<>();
        for (int i = 0; i < PolicyChangeActorResolver.BATCH; i++) page.add(new Pending(20_000 - i, "p1", "uuid:r1", "modified", COLLECTED, "c1", null));
        when(repository.relinkCandidates("src", PolicyChangeActorResolver.BATCH)).thenReturn(page);
        var result = resolver.resolve("src", "job-7", NOW);
        assertEquals(PolicyChangeActorResolver.BATCH, result.relinkExamined());
        verify(repository, times(2)).relinkCandidates("src", PolicyChangeActorResolver.BATCH);
        verify(repository, never()).edits(eq("src"), isNull(), any());
    }

    @Test void withoutTheProductKeyNothingIsRelinked() {
        resolver = new PolicyChangeActorResolver(repository, null);
        resolver.resolve("src", "job-8", NOW);
        verify(repository, never()).relinkCandidates(any(), anyInt());
        verify(repository, never()).adminNames(any());
    }
}
