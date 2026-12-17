package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.api.Test;
import java.util.*;
import java.time.Instant;
import java.io.ByteArrayOutputStream;

class PolicyChangesServiceTest {
    final ObjectMapper mapper = new ObjectMapper();
    final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    final PolicyChangeRepository repository = mock(PolicyChangeRepository.class);
    final PolicyChangesService service = new PolicyChangesService(repository, mapper, names, ips);
    PolicyChangesService.Request request(String actor, String q, String cursor, int limit) {
        return new PolicyChangesService.Request("2026-09-09T00:00:00Z", "2026-10-10T00:00:00Z", "p1", "d1", actor, "modified", "action", q, cursor, limit);
    }
    Row row(long id, String actor, boolean observed) {
        return new Row(id, "p1", "r1", "uuid:opaque-001", "modified", "2026-10-09T00:00:00Z", observed, actor,
            "[{\"field\":\"action\",\"before\":\"allow\",\"after\":\"deny\"},{\"field\":\"source\",\"before\":{\"refs\":[{\"id\":\"o1\",\"name\":\"Synthetic address\",\"values\":[\"192.0.2.8\"]}]},\"after\":null}]",
            "{\"name\":\"Synthetic policy\",\"targets\":[{\"deviceId\":\"d1\",\"name\":\"Synthetic gateway\",\"context\":\"Synthetic context\"}]}", "Synthetic rule", 7, false);
    }
    void stub(List<Row> rows) {
        when(repository.ceiling()).thenReturn(3L);
        when(repository.rows(any(), anyLong(), any())).thenAnswer(call -> rows.stream().filter(r -> {
            Position position = call.getArgument(2); return r.revision() <= (long) call.getArgument(1) && (position == null || r.revision() < position.revision());
        }).toList());
        when(repository.summary(any(), anyLong())).thenReturn(Map.of("total", rows.size(), "actors", 1, "rules", 1, "counts", Map.of("modified", rows.size())));
    }
    @Test void tiesUseRevisionKeysetsAndCeilingExcludesNewArrivals() {
        stub(List.of(row(3, "Synthetic actor", false), row(2, null, true), row(1, "Synthetic actor", false)));
        var first = service.changes(request("", "", "", 1), false).body();
        assertEquals("3", mapper.valueToTree(first).path("rows").get(0).path("revision").asText());
        String cursor = (String) first.get("nextCursor");
        var second = mapper.valueToTree(service.changes(request("", "", cursor, 1), false).body());
        assertEquals("2", second.path("rows").get(0).path("revision").asText());
        assertEquals(3, second.path("summary").path("total").asInt());
        var third = mapper.valueToTree(service.changes(request("", "", second.path("nextCursor").asText(), 1), false).body());
        assertEquals("1", third.path("rows").get(0).path("revision").asText()); assertEquals("", third.path("nextCursor").asText());
        verify(repository, times(1)).ceiling();
    }
    @Test void filtersComposeWithMaskedActorAndRuleAliasesAndNoRawIdentityProbe() throws Exception {
        stub(List.of(row(3, "Synthetic actor", false), row(2, null, true)));
        var result = service.changes(request(names.maskPolicyName("last-modifier", "Synthetic actor"), names.maskPolicyName("rule", "Synthetic rule"), "", 100), true);
        var json = mapper.valueToTree(PolicyPrivacy.mask(result.body(), "", names, ips));
        assertEquals(1, json.path("rows").size()); assertEquals(1, json.path("summary").path("total").asInt());
        assertFalse(json.toString().contains("Synthetic")); assertFalse(json.toString().contains("192.0.2.8"));
        assertEquals("p1", json.path("rows").get(0).path("policyId").asText());
        assertEquals("7", json.path("rows").get(0).path("number").asText());
        assertEquals(0, mapper.valueToTree(service.changes(request("Synthetic actor", "", "", 100), true).body()).path("rows").size());
        verify(repository, atLeastOnce()).rows(eq(new Filter(Instant.parse("2026-09-09T00:00:00Z"), Instant.parse("2026-10-10T00:00:00Z"), "p1", "d1", "modified", "action")), eq(3L), isNull());
    }
    @Test void unknownActorsAndObservationFlagSurviveMaskingAndCsv() throws Exception {
        stub(List.of(row(2, "  ", true)));
        var json = mapper.valueToTree(PolicyPrivacy.mask(service.changes(request("UNKNOWN", "7", "", 100), true).body(), "", names, ips));
        assertEquals(PolicyChangesService.UNKNOWN_ACTOR, json.path("rows").get(0).path("changedBy").asText());
        assertTrue(json.path("rows").get(0).path("observedAtCollection").asBoolean());
        assertEquals("2026-10-09T00:00:00Z", json.path("rows").get(0).path("changedOn").asText());
        assertEquals(0, json.path("summary").path("actors").asInt());
        var output = new ByteArrayOutputStream(); service.csv(request("", "", "", 1), true, output);
        String csv = output.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.contains(PolicyChangesService.UNKNOWN_ACTOR)); assertFalse(csv.contains("Synthetic")); assertFalse(csv.contains("192.0.2.8"));
        assertTrue(csv.contains(names.maskPolicyName("policy", "Synthetic policy")));
    }
    @Test void csvExportsBeyondPageLimitAndKeepsRowsWithoutFieldDetails() throws Exception {
        Row original = row(3, "=1+1", false);
        Row empty = new Row(2, "p1", "r2", "uuid:r2", "removed", original.time(), true, null, "[]", original.metadata(), "+formula", null, false);
        stub(List.of(original, empty));
        var output = new ByteArrayOutputStream(); service.csv(request("", "", "", 1), false, output);
        String csv = output.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.contains("'=")); assertTrue(csv.contains("'+formula"));
        assertTrue(csv.contains("removed")); assertEquals(4, csv.split("\r\n").length);
    }
    @Test void csvEscapesFormulaPrefixesWhitespaceQuotesAndNewlines() {
        for (String text : List.of("=1+1", "+cmd", "-cmd", "@cmd", " \t=cmd", "\ttext", "\ntext", "\rtext"))
            assertTrue(PolicyChangesService.csvCell(text).startsWith("\"'"));
        assertEquals("\"a\"\"b\ntext\"", PolicyChangesService.csvCell("a\"b\ntext"));
        assertEquals("\"\"", PolicyChangesService.csvCell(null));
    }
    @Test void attributionSplitsActorReasonFromTheTimeBasisAndKeepsLegacyFields() {
        var unlinked = service.project(row(4, "  ", true), false);
        assertEquals(PolicyChangesService.UNKNOWN_ACTOR, unlinked.get("changedBy"));
        assertEquals("UNKNOWN", unlinked.get("attributionState")); assertEquals("NO_LINK_RECORDED", unlinked.get("actorReason"));
        assertNull(unlinked.get("actorName")); assertNull(unlinked.get("changedAt"));
        assertEquals("OBSERVED_AT_COLLECTION", unlinked.get("changedAtBasis")); assertEquals("2026-10-09T00:00:00Z", unlinked.get("observedAt"));
        var stored = service.project(row(5, "  ", true).withAttribution("UNKNOWN", "READER_BACKLOG"), false);
        assertEquals("READER_BACKLOG", stored.get("actorReason"));
        assertEquals("UNCLASSIFIED", service.project(row(6, null, true).withAttribution("UNKNOWN", "FREE_TEXT_CODE"), false).get("actorReason"));
        var named = service.project(row(7, "USR-ALPHA-01", false), false);
        assertEquals("VENDOR_STAMPED", named.get("attributionState")); assertEquals("USR-ALPHA-01", named.get("actorName"));
        assertEquals("VENDOR_STAMP", named.get("changedAtBasis")); assertEquals("2026-10-09T00:00:00Z", named.get("changedAt"));
        assertNull(named.get("actorReason"));
    }
    @Test void attributionNamesAreMaskedLikeChangedByAndReasonsAreClosedWords() {
        var masked = service.project(row(8, "Synthetic actor", false), true);
        assertEquals(masked.get("changedBy"), masked.get("actorName"));
        assertFalse(masked.toString().contains("Synthetic actor"));
        var reason = service.project(row(9, null, true).withAttribution("UNKNOWN", "READER_OFF_FOR_SOURCE"), true);
        assertEquals("READER_OFF_FOR_SOURCE", reason.get("actorReason")); assertEquals("UNKNOWN", reason.get("attributionState"));
    }
    @Test void csvCarriesActorStateReasonAndTimeBasis() throws Exception {
        stub(List.of(row(2, "  ", true)));
        var output = new ByteArrayOutputStream(); service.csv(request("", "", "", 1), true, output);
        String csv = output.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.startsWith("Time,Observed at collection,")); assertTrue(csv.contains("Actor state,Actor reason,Time basis"));
        assertTrue(csv.contains("\"UNKNOWN\",\"NO_LINK_RECORDED\",\"OBSERVED_AT_COLLECTION\""));
    }
    /** A row whose stored snapshot metadata carries the given vendor token (CP, PAN, ASA, FGT are what the writers store). */
    Row vendorRow(long id, String vendor, String changeType, String actor) {
        Row base = row(id, actor, actor == null);
        return new Row(id, "p1", "r" + id, "uuid:opaque-00" + id, changeType, base.time(), actor == null, actor, base.changes(),
            "{\"name\":\"Synthetic policy\",\"vendor\":\"" + vendor + "\",\"targets\":[]}", "Synthetic rule", 7, false);
    }
    @Test void theStoredVendorTokensGiveTheirRealAttributionReason() {
        var removedCp = service.project(vendorRow(10, "CP", "removed", null), false);
        assertEquals("UNKNOWN", removedCp.get("attributionState")); assertEquals("REMOVED_RULE_NO_VENDOR_STAMP", removedCp.get("actorReason"));
        var modifiedCp = service.project(vendorRow(11, "CP", "modified", null), false);
        assertEquals("UNKNOWN", modifiedCp.get("attributionState")); assertEquals("NO_LINK_RECORDED", modifiedCp.get("actorReason"));
        for (String token : List.of("ASA", "FGT")) {
            var unsupported = service.project(vendorRow(12, token, "modified", null), false);
            assertEquals("UNSUPPORTED", unsupported.get("attributionState")); assertEquals("VENDOR_RECORDS_NO_RULE_AUTHOR", unsupported.get("actorReason"));
            assertNull(unsupported.get("actorName"));
        }
        var removedPan = service.project(vendorRow(13, "PAN", "removed", null), false);
        assertEquals("UNKNOWN", removedPan.get("attributionState")); assertEquals("NO_LINK_RECORDED", removedPan.get("actorReason"));
        var modifiedPan = service.project(vendorRow(14, "PAN", "modified", null), false);
        assertEquals("NO_LINK_RECORDED", modifiedPan.get("actorReason"));
    }
    @Test void aNamedActorAndAStoredActorStateWinOverTheVendorToken() {
        var named = service.project(vendorRow(15, "CP", "removed", "USR-ALPHA-01"), false);
        assertEquals("VENDOR_STAMPED", named.get("attributionState")); assertEquals("USR-ALPHA-01", named.get("actorName")); assertNull(named.get("actorReason"));
        var namedAsa = service.project(vendorRow(16, "ASA", "modified", "USR-ALPHA-01"), false);
        assertEquals("VENDOR_STAMPED", namedAsa.get("attributionState")); assertNull(namedAsa.get("actorReason"));
        var stored = service.project(vendorRow(17, "CP", "removed", null).withAttribution("UNKNOWN", "READER_BACKLOG"), false);
        assertEquals("UNKNOWN", stored.get("attributionState")); assertEquals("READER_BACKLOG", stored.get("actorReason"));
        var storedFgt = service.project(vendorRow(18, "FGT", "modified", null).withAttribution("UNKNOWN", "READER_BACKLOG"), false);
        assertEquals("READER_BACKLOG", storedFgt.get("actorReason"));
    }
    @Test void theLongVendorWordsAreNotStoredSoTheyGiveNoVendorReason() {
        assertEquals("NO_LINK_RECORDED", service.project(vendorRow(19, "check_point", "removed", null), false).get("actorReason"));
        assertEquals("NO_LINK_RECORDED", service.project(vendorRow(20, "cisco_asa", "modified", null), false).get("actorReason"));
        assertEquals("NO_LINK_RECORDED", service.project(vendorRow(21, "fortinet", "modified", null), false).get("actorReason"));
    }
    @Test void csvCarriesTheVendorTokenReasonsOfTheRows() throws Exception {
        stub(List.of(vendorRow(3, "ASA", "modified", null), vendorRow(2, "CP", "removed", null), vendorRow(1, "FGT", "modified", null)));
        var output = new ByteArrayOutputStream();
        service.csv(new PolicyChangesService.Request("2026-09-09T00:00:00Z", "2026-10-10T00:00:00Z", "p1", "d1", "", "", "", "", "", 1), false, output);
        String csv = output.toString(java.nio.charset.StandardCharsets.UTF_8);
        // Each synthetic row carries two field diffs, and the CSV writes one line per diff.
        assertEquals(4, csv.split("\"UNSUPPORTED\",\"VENDOR_RECORDS_NO_RULE_AUTHOR\"", -1).length - 1);
        assertEquals(2, csv.split("\"UNKNOWN\",\"REMOVED_RULE_NO_VENDOR_STAMP\"", -1).length - 1);
        assertFalse(csv.contains("NO_LINK_RECORDED"));
    }
    Row initialRow(long id) {
        Row base = row(id, "Synthetic actor", true);
        return new Row(id, "p1", "r" + id, "uuid:opaque-00" + id, "added", base.time(), true, "Synthetic actor", base.changes(), base.metadata(),
            "Synthetic rule", 7, false, "2026-10-08T21:00:00Z", true);
    }
    @Test void initialCapturesAreHiddenByDefaultCountedAndShownOnRequest() throws Exception {
        stub(List.of(row(3, "Synthetic actor", false), initialRow(2), initialRow(1)));
        var hidden = new PolicyChangesService.Request("2026-09-09T00:00:00Z", "2026-10-10T00:00:00Z", "", "", "", "", "", "", "", 100, false);
        // The repository is asked for real changes only; its summary owns the hidden count.
        service.changes(hidden, false);
        verify(repository, atLeastOnce()).rows(argThat(f -> !f.includeInitial()), eq(3L), isNull());
        verify(repository).summary(argThat(f -> !f.includeInitial()), eq(3L));
        // A scanned (actor/q) summary reads initial captures, counts them, and leaves them out of rows and totals.
        var scanned = new PolicyChangesService.Request(hidden.from(), hidden.to(), "", "", "Synthetic", "", "", "", "", 100, false);
        var json = mapper.valueToTree(service.changes(scanned, false).body());
        assertEquals(1, json.path("rows").size()); assertEquals(1, json.path("summary").path("total").asInt());
        assertEquals(2, json.path("summary").path("initialCaptures").asInt());
        assertFalse(json.path("summary").path("initialCapturesIncluded").asBoolean());
        assertEquals(0, json.path("summary").path("counts").path("added").asInt());
        var shown = new PolicyChangesService.Request(hidden.from(), hidden.to(), "", "", "Synthetic", "", "", "", "", 100, true);
        json = mapper.valueToTree(PolicyPrivacy.mask(service.changes(shown, false).body(), "", names, ips));
        assertEquals(3, json.path("rows").size()); assertEquals(2, json.path("summary").path("counts").path("added").asInt());
        // Grouping fields survive the AIView projection.
        assertTrue(json.path("rows").get(1).path("initialCapture").asBoolean());
        assertEquals("2026-10-08T21:00:00Z", json.path("rows").get(1).path("collectedAt").asText());
        assertFalse(json.path("rows").get(0).path("initialCapture").asBoolean());
        var output = new ByteArrayOutputStream(); service.csv(shown, false, output);
        String csv = output.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(csv.startsWith("Time,Observed at collection,Policy,Devices,Rule number,Rule name,Current snapshot label,Change type,Actor,Field,Before,After,Collected at,Initial capture,Actor state,Actor reason,Time basis\r\n"));
        assertTrue(csv.contains("\"2026-10-08T21:00:00Z\",\"true\""));
    }
    @Test void invalidFiltersAndCursorsAreRejectedBeforeHistoryRead() {
        assertThrows(IllegalArgumentException.class, () -> service.changes(request("", "", "bad", 100), true));
        assertThrows(IllegalArgumentException.class, () -> service.changes(request("", "", "", 201), false));
        assertThrows(IllegalArgumentException.class, () -> service.changes(request("", "x".repeat(1001), "", 100), false));
        verifyNoInteractions(repository);
    }
    @Test void unscannedPageProjectsOnlyReturnedPageRowsAndDomainPseudonymsAreCached() {
        Row unvisitedTrailingRow = new Row(1, "p1", "r1", "uuid:opaque-001", "modified", "2026-10-09T00:00:00Z", false, "Synthetic actor",
            "not-parsed-beyond-page-limit", "not-parsed", "Synthetic rule", 7, false);
        stub(List.of(row(3, "Synthetic actor", false), row(2, "Synthetic actor", false), unvisitedTrailingRow));
        var page = service.changes(request("", "", "", 1), true).body();
        var json = mapper.valueToTree(page);
        assertEquals(1, json.path("rows").size());
        assertFalse(json.path("nextCursor").asText().isEmpty());

        var claims = new java.util.concurrent.atomic.AtomicInteger();
        PseudonymRegistry inner = PseudonymRegistry.inMemory();
        var localNames = new TopologyNamePseudonymizer(new byte[32]);
        localNames.setRegistry((kind, rawKey, candidates) -> {
            claims.incrementAndGet();
            return inner.claim(kind, rawKey, candidates);
        });
        String first = localNames.maskDomainName("CMA-CORP");
        String second = localNames.maskDomainName("CMA-CORP");
        assertEquals(first, second);
        assertEquals(1, claims.get(), "domain pseudonyms are cached in memory across repeated calls");
    }

    // --- Palo Alto actor resolved from the Panorama config log (V208; PO decision record 2026-11-12) ---
    final com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository actorRepository =
        mock(com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.class);
    PolicyChangesService withActors() { return new PolicyChangesService(repository, mapper, names, ips, actorRepository); }
    static com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link link(long revision, String state, String reason, String... who) {
        return new com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link(revision, state, reason, List.of(who));
    }
    @Test void aMatchedAdministratorFillsTheActorAndIsMaskedLikeALastModifier() throws Exception {
        stub(List.of(row(2, null, true)));
        when(actorRepository.links(List.of(2L))).thenReturn(Map.of(2L, link(2, "MATCHED", null, "synthetic-admin")));
        var result = withActors().changes(request("", "", "", 100), true);
        assertEquals("synthetic-admin", mapper.valueToTree(result.body()).path("rows").get(0).path("changedBy").asText());
        assertEquals("MATCHED", mapper.valueToTree(result.body()).path("rows").get(0).path("actorState").asText());
        var masked = mapper.valueToTree(PolicyPrivacy.mask(result.body(), "", names, ips));
        assertFalse(masked.toString().contains("synthetic-admin"), "aiview sees the pseudonym, not the name");
        assertEquals(names.maskPolicyName("last-modifier", "synthetic-admin"), masked.path("rows").get(0).path("changedBy").asText());
    }
    @Test void anAmbiguousChangeShowsTheCountOnlyAndNeverACandidateName() throws Exception {
        stub(List.of(row(2, null, true)));
        when(actorRepository.links(List.of(2L))).thenReturn(Map.of(2L, link(2, "AMBIGUOUS", null, "admin-a", "admin-b")));
        var result = withActors().changes(request("", "", "", 100), false);
        var json = mapper.valueToTree(result.body());
        assertEquals("AMBIGUOUS (2 administrators before the commit)", json.path("rows").get(0).path("changedBy").asText());
        assertEquals(2, json.path("rows").get(0).path("actorCandidates").asInt());
        assertFalse(json.toString().contains("admin-a") || json.toString().contains("admin-b"), "the list never carries a candidate name");
        var masked = mapper.valueToTree(PolicyPrivacy.mask(result.body(), "", names, ips));
        assertEquals("AMBIGUOUS (2 administrators before the commit)", masked.path("rows").get(0).path("changedBy").asText());
        assertEquals("AMBIGUOUS", masked.path("rows").get(0).path("actorState").asText());
    }
    @Test void aVendorSuppliedActorIsNeverReplacedAndAnUnknownLinkStaysUnknown() throws Exception {
        stub(List.of(row(3, "Synthetic actor", false), row(2, null, true)));
        when(actorRepository.links(List.of(2L))).thenReturn(Map.of(2L, link(2, "UNKNOWN", "NO_ENTRY")));
        var json = mapper.valueToTree(withActors().changes(request("", "", "", 100), false).body());
        assertEquals("Synthetic actor", json.path("rows").get(0).path("changedBy").asText());
        assertEquals(PolicyChangesService.UNKNOWN_ACTOR, json.path("rows").get(1).path("changedBy").asText());
        assertTrue(json.path("rows").get(1).path("actorState").isMissingNode());
    }
    @Test void anAmbiguousChangeIsNotCountedAsAnActorInAScannedSummary() throws Exception {
        stub(List.of(row(3, null, true), row(2, null, true)));
        when(actorRepository.links(any())).thenReturn(Map.of(3L, link(3, "AMBIGUOUS", null, "admin-a", "admin-b"), 2L, link(2, "MATCHED", null, "admin-c")));
        var json = mapper.valueToTree(withActors().changes(request("", "7", "", 100), false).body());
        assertEquals(1, json.path("summary").path("actors").asInt());
    }
    @Test void candidatesAreReadFromTheLinkOnly() {
        when(actorRepository.candidates(5L)).thenReturn(List.of("admin-a", "admin-b"));
        assertEquals(List.of("admin-a", "admin-b"), withActors().actorCandidates(5L));
        assertEquals(List.of(), service.actorCandidates(5L), "a service built without the join has none");
    }
    @Test void aPendingCommitOutcomeShowsSubmittedByAndMasksTheInnerAdministratorInAiview() throws Exception {
        stub(List.of(row(2, null, true)));
        when(actorRepository.links(List.of(2L))).thenReturn(Map.of(2L,
            link(2, "MATCHED", null, PolicyChangesService.pendingOutcomeActor("synthetic-admin"))));
        var result = withActors().changes(request("", "", "", 100), true);
        assertEquals("submitted by synthetic-admin, outcome pending",
            mapper.valueToTree(result.body()).path("rows").get(0).path("changedBy").asText());
        var masked = mapper.valueToTree(PolicyPrivacy.mask(result.body(), "", names, ips));
        assertFalse(masked.toString().contains("synthetic-admin"), "aiview sees the pseudonym, not the name");
        assertEquals("submitted by " + names.maskPolicyName("last-modifier", "synthetic-admin") + ", outcome pending",
            masked.path("rows").get(0).path("changedBy").asText());
        var scanned = mapper.valueToTree(withActors().changes(request("", "7", "", 100), false).body());
        assertEquals(0, scanned.path("summary").path("actors").asInt(), "pending outcome is not counted as a confirmed actor");
    }
}
