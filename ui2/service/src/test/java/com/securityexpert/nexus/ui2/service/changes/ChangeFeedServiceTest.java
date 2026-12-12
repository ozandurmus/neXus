package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.changes.ChangeFeedRepository;
import com.securityexpert.nexus.ui2.service.device.configuration.FakeDeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.service.policy.PolicyChangesService;

/** The merge, the cursor, the coverage notes and the aiview projection of the change feed, over synthetic rows. */
class ChangeFeedServiceTest {
    private static final Instant NOW = Instant.parse("2026-10-17T09:00:00Z");
    private static final Instant FROM = NOW.minusSeconds(24 * 3600);

    /** An in-memory repository; every list is returned newest first within the asked range, like the SQL does. */
    static final class FakeRepository implements ChangeFeedRepository {
        final List<JobRow> jobs = new ArrayList<>();
        final List<PolicyInstallRow> installs = new ArrayList<>();
        final List<CrashAlertRow> alerts = new ArrayList<>();
        final List<EvidenceRow> evidence = new ArrayList<>();
        final Map<String, List<ChunkRow>> chunks = new LinkedHashMap<>();
        long cpEvidence = 0, panEvidence = 0;
        boolean fail = false;

        @Override public List<JobRow> jobs(Instant from, Instant to, Optional<String> deviceId, int limit) {
            if (fail) throw new IllegalStateException("db down");
            return jobs.stream().filter(j -> !j.submittedAt().isBefore(from) && j.submittedAt().isBefore(to))
                    .filter(j -> deviceId.isEmpty() || deviceId.get().equals(j.targetDeviceId()))
                    .sorted((a, b) -> b.submittedAt().compareTo(a.submittedAt())).limit(limit).toList();
        }
        @Override public List<PolicyInstallRow> policyInstalls(Instant from, Instant to, Optional<String> deviceId, int limit) {
            return installs.stream().filter(r -> !r.installedAt().isBefore(from) && r.installedAt().isBefore(to))
                    .filter(r -> deviceId.isEmpty() || deviceId.get().equals(r.deviceId())).limit(limit).toList();
        }
        @Override public List<CrashAlertRow> crashAlerts(Instant from, Instant to, Optional<String> deviceId, int limit) {
            return alerts.stream().filter(r -> !r.createdAt().isBefore(from) && r.createdAt().isBefore(to))
                    .filter(r -> deviceId.isEmpty() || deviceId.get().equals(r.deviceId())).limit(limit).toList();
        }
        @Override public List<EvidenceRow> evidence(Instant from, Instant to, int limit) {
            return evidence.stream().filter(r -> !r.observedAt().isBefore(from) && r.observedAt().isBefore(to)).limit(limit).toList();
        }
        @Override public long evidenceCount(String evidenceKind) {
            return "CP_SHOW_CHANGES".equals(evidenceKind) ? cpEvidence : panEvidence;
        }
        @Override public List<ChunkRow> chunks(String sourceKey, Instant from, Instant to, Optional<String> deviceId, int limit) {
            return chunks.getOrDefault(sourceKey, List.of()).stream()
                    .filter(c -> !c.collectedAt().isBefore(from) && c.collectedAt().isBefore(to))
                    .filter(c -> deviceId.isEmpty() || deviceId.get().equals(c.deviceId())).limit(limit).toList();
        }
    }

    final FakeRepository repository = new FakeRepository();
    final PolicyChangesService policy = mock(PolicyChangesService.class);
    final ChunkTextReader reader = new ChunkTextReader(mock(ArtefactStore.class));
    final FakeDeviceConfigurationRepository configRepo = new FakeDeviceConfigurationRepository();
    final ChangeFeedService service = new ChangeFeedService(repository, policy, reader, FeedFixtures::plain, FeedFixtures::masked, configRepo);
    final ChangeFeedService.Permissions all = new ChangeFeedService.Permissions(true);

    static ChangeFeedService.Request request(String kinds, String cursor, int limit) {
        return new ChangeFeedService.Request(FROM.toString(), NOW.toString(), kinds, "", "", cursor, limit);
    }

    static Map<String, Object> policyRow(long revision, String changedOn, String actor) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("revision", String.valueOf(revision)); row.put("policyId", "p1"); row.put("policyName", "Synthetic policy");
        row.put("targets", List.of(Map.of("deviceId", FeedFixtures.CP_DEVICE, "name", "gw-lab-07")));
        row.put("ruleId", "r" + revision); row.put("number", 7); row.put("name", "Synthetic rule"); row.put("changedOn", changedOn);
        row.put("observedAtCollection", false); row.put("changeType", "modified"); row.put("changedBy", actor);
        row.put("changes", List.of(Map.of("field", "action", "before", "allow", "after", "deny")));
        return row;
    }

    ChangeFeedRepository.JobRow job(String id, String type, String device, String state, Instant at) {
        return new ChangeFeedRepository.JobRow(id, type, device, "device", null, "fp-1", state, state, null, at, at.plusSeconds(30));
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> events(ChangeFeedResponse response) {
        return (List<Map<String, Object>>) response.body().get("events");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Map<String, Object>> coverage(ChangeFeedResponse response) {
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        for (Map<String, Object> c : (List<Map<String, Object>>) response.body().get("coverage")) out.put((String) c.get("source"), c);
        return out;
    }

    @Test
    void mergesEverySourceNewestFirstWithDeepLinksAndSaysWhatEachSourceCovered() {
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(policyRow(3, "2026-10-17T05:00:00Z", "alice")));
        repository.jobs.add(job("j1", "cp_gateway_backup", FeedFixtures.CP_DEVICE, "COMPLETED", Instant.parse("2026-10-17T04:00:00Z")));
        repository.alerts.add(new ChangeFeedRepository.CrashAlertRow("a1", FeedFixtures.CP_DEVICE, "fwk", 1, 1760677200L, "j-log",
                Instant.parse("2026-10-17T06:10:00Z")));
        repository.installs.add(new ChangeFeedRepository.PolicyInstallRow(FeedFixtures.CP_DEVICE, "Standard", "17Oct2026 03:00:00",
                Instant.parse("2026-10-17T00:00:00Z"), "cp_policy_install_cpstat", Instant.parse("2026-10-17T20:00:00Z")));
        repository.chunks.put("pan_config", List.of(new ChangeFeedRepository.ChunkRow("ch-pan", FeedFixtures.PAN_DEVICE, "pan_config", "j-x",
                Instant.parse("2026-10-17T03:05:00Z"), 100, 1, "art-1", new byte[8], null)));
        reader.preload("ch-pan", List.of(FeedFixtures.panConfigLine("2026/10/17 05:30:00", "bob", "commit-all", null, "Succeeded", null, null)));
        repository.chunks.put("cp_cpwd_elg", List.of(new ChangeFeedRepository.ChunkRow("ch-cpwd", FeedFixtures.CP_DEVICE, "cp_cpwd_elg", "j-y",
                Instant.parse("2026-10-17T03:05:00Z"), 100, 1, "art-2", new byte[8], null)));
        reader.preload("ch-cpwd", List.of("[cpwd 1 2]@gw-lab-07[17 Oct 05:41:12] Process FWD terminated abnormally, restarting"));

        ChangeFeedResponse response = service.feed(request("", "", 50), false, all, NOW);
        assertFalse(response.masked());
        List<String> order = events(response).stream().map(e -> (String) e.get("source")).toList();
        // 06:10 crash alert, 05:30 local = 02:30Z pan commit, 05:41 local = 02:41Z cpwd, 05:00Z policy, 04:00Z job, 00:00Z install
        assertEquals(List.of("device_crash_alert", "policy_rule_history", "jobs", "cp_cpwd_elg", "pan_config", "device_policy_install"), order);
        assertEquals("", response.body().get("next_cursor"));
        Map<String, Object> policyEvent = events(response).get(1);
        assertEquals("alice", policyEvent.get("actor"));
        assertEquals("gw-lab-07", policyEvent.get("device_name"));
        assertEquals("p1", ((Map<?, ?>) policyEvent.get("links")).get("policy_id"));
        assertEquals("r3", ((Map<?, ?>) policyEvent.get("links")).get("rule_id"));
        assertEquals(List.of(Map.of("op", "-", "text", "action: \"allow\""), Map.of("op", "+", "text", "action: \"deny\"")), policyEvent.get("diff"));
        assertEquals("j1", ((Map<?, ?>) events(response).get(2).get("links")).get("job_id"));
        assertEquals("?screen=inventory&device_id=dev-cp-1&tab=logs", ((Map<?, ?>) events(response).get(0).get("links")).get("device"));
        Map<String, Map<String, Object>> coverage = coverage(response);
        assertEquals(Set.of("policy_rule_history", "pan_config", "device_policy_install", "policy_change_evidence", "jobs", "cp_cpwd_elg",
                "device_crash_alert", "config_deviation"), coverage.keySet());
        assertEquals("EMPTY", coverage.get("config_deviation").get("state"), "no configuration run is stored in this fixture");
        assertEquals("OK", coverage.get("pan_config").get("state"));
        assertEquals("OFF", coverage.get("policy_change_evidence").get("state"));
        assertTrue(((String) coverage.get("policy_change_evidence").get("note")).contains("V163 reader is off by default"));
        assertEquals(ChangeFeedService.ORDERING_NOTE, response.body().get("ordering_note"));
    }

    @Test
    void pagesWithTheCursorWithoutDuplicatesOrLossEvenWhenTimesTie() {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (int i = 0; i < 7; i++) rows.add(policyRow(100 + i, "2026-10-17T05:00:00Z", "alice")); // seven revisions at one instant
        rows.add(policyRow(90, "2026-10-17T04:00:00Z", "alice"));
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(rows);
        for (int i = 0; i < 4; i++) {
            repository.jobs.add(job("j" + i, "cp_gateway_backup", FeedFixtures.CP_DEVICE, "COMPLETED", Instant.parse("2026-10-17T05:00:00Z")));
        }
        Set<String> seen = new HashSet<>();
        String cursor = "";
        int pages = 0;
        do {
            ChangeFeedResponse page = service.feed(request("", cursor, 3), false, all, NOW);
            for (Map<String, Object> e : events(page)) assertTrue(seen.add((String) e.get("key")), "duplicate " + e.get("key"));
            cursor = (String) page.body().get("next_cursor");
            pages++;
            assertTrue(pages < 20, "paging must end");
        } while (!cursor.isEmpty());
        // 7 policy rows + 1 older + 1 folded job line (4 identical jobs in one hour)
        assertEquals(9, seen.size());
        assertTrue(seen.stream().anyMatch(k -> k.startsWith("jobs:cp_gateway_backup:")), "jobs are folded");
    }

    @Test
    void kindsVendorAndDeviceNarrowTheFeedAndASourceOutsideTheVendorIsNotRead() {
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(policyRow(3, "2026-10-17T05:00:00Z", "alice")));
        repository.jobs.add(job("j1", "pan_device_state_backup", FeedFixtures.PAN_DEVICE, "FAILED", Instant.parse("2026-10-17T04:00:00Z")));
        ChangeFeedResponse jobsOnly = service.feed(request("NEXUS_JOB", "", 50), false, all, NOW);
        assertEquals(List.of("jobs"), events(jobsOnly).stream().map(e -> e.get("source")).toList());
        assertEquals(Set.of("jobs"), coverage(jobsOnly).keySet());
        assertEquals("BAD", events(jobsOnly).get(0).get("tone"));
        ChangeFeedResponse pan = service.feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "", "palo_alto", "", "", 50), false, all, NOW);
        assertEquals(List.of("jobs"), events(pan).stream().map(e -> e.get("source")).toList());
        assertEquals("not read: vendor filter", coverage(pan).get("cp_cpwd_elg").get("note"));
        ChangeFeedResponse device = service.feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "", "", FeedFixtures.CP_DEVICE, "", 50), false, all, NOW);
        assertEquals(List.of("policy_rule_history"), events(device).stream().map(e -> e.get("source")).toList());
    }

    @Test
    void aFailingSourceIsUnavailableNotZeroAndAMissingPermissionIsSaid() {
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of());
        repository.fail = true;
        ChangeFeedResponse response = service.feed(request("", "", 50), false, new ChangeFeedService.Permissions(false), NOW);
        assertEquals("UNAVAILABLE", coverage(response).get("jobs").get("state"));
        assertTrue(((String) coverage(response).get("jobs").get("note")).contains("IllegalStateException"));
        assertEquals("NOT_PERMITTED", coverage(response).get("pan_config").get("state"));
        assertEquals("NOT_PERMITTED", coverage(response).get("cp_cpwd_elg").get("state"));
        assertTrue(events(response).isEmpty());
    }

    @Test
    void withoutAnArtefactStoreTheStoredLogSourcesAreUnavailable() {
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of());
        ChangeFeedService noStore = new ChangeFeedService(repository, policy, new ChunkTextReader(null), FeedFixtures::plain, FeedFixtures::masked, configRepo);
        ChangeFeedResponse response = noStore.feed(request("", "", 50), false, all, NOW);
        assertEquals("UNAVAILABLE", coverage(response).get("pan_config").get("state"));
        assertTrue(((String) coverage(response).get("pan_config").get("note")).contains("SYSTEM_LOG_STORE_UNAVAILABLE"));
    }

    @Test
    void theAiviewProjectionShowsTokensAndPseudonymsNeverANameAndFailsClosedWithoutMasking() {
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenAnswer(call -> {
            // PolicyChangesService projects its own rows (PolicyPrivacy) when asked for the masked view.
            boolean masked = call.getArgument(3);
            Map<String, Object> row = policyRow(3, "2026-10-17T05:00:00Z", masked ? "masked-actor-token" : "alice");
            if (masked) row.put("targets", List.of(Map.of("deviceId", FeedFixtures.CP_DEVICE, "name", "FW-SYN-01")));
            return List.of(row);
        });
        repository.jobs.add(new ChangeFeedRepository.JobRow("j1", "cp_gateway_backup", FeedFixtures.CP_DEVICE, "device", null, "fp", "FAILED",
                "FAILED", "sftp fetch failed: gw-lab-07 (192.0.2.9)", Instant.parse("2026-10-17T04:00:00Z"), null));
        repository.chunks.put("pan_config", List.of(new ChangeFeedRepository.ChunkRow("ch-pan", FeedFixtures.PAN_DEVICE, "pan_config", "j-x",
                Instant.parse("2026-10-17T03:05:00Z"), 100, 1, "art-1", new byte[8], null)));
        reader.preload("ch-pan", List.of(FeedFixtures.panConfigLine("2026/10/17 05:30:00", "bob", "edit", " vsys  vsys1 address  a1", "Submitted", null, null)));

        ChangeFeedResponse masked = service.feed(request("", "", 50), true, all, NOW);
        assertTrue(masked.masked());
        String json = masked.body().toString();
        assertFalse(json.contains("alice") || json.contains("bob") || json.contains("gw-lab-07") || json.contains("192.0.2.9") || json.contains("edge-fw"), json);
        assertTrue(json.contains("USR-"), "the PAN admin is a keyed user token");
        assertTrue(json.contains("masked-actor-token"), "the policy row is asked for masked");

        ChangeFeedService closed = new ChangeFeedService(repository, policy, reader, FeedFixtures::plain, FeedFixtures::maskedWithoutText, configRepo);
        ChangeFeedResponse unavailable = closed.feed(request("", "", 50), true, all, NOW);
        assertEquals("UNAVAILABLE", coverage(unavailable).get("pan_config").get("state"));
        assertFalse(unavailable.body().toString().contains("bob"));
        // A failed job's reason is free text: it is UNKNOWN-safe (the source fails closed) rather than shown raw.
        assertEquals("UNAVAILABLE", coverage(unavailable).get("jobs").get("state"));
    }

    @Test
    void refusesABadRangeKindVendorCursorOrLimit() {
        assertEquals("RANGE_INVALID", refusal(new ChangeFeedService.Request(NOW.toString(), FROM.toString(), "", "", "", "", 10)));
        assertEquals("RANGE_TOO_LONG", refusal(new ChangeFeedService.Request(NOW.minusSeconds(40L * 86400).toString(), NOW.toString(), "", "", "", "", 10)));
        assertEquals("KIND_INVALID", refusal(request("USER,SOMETHING", "", 10)));
        assertEquals("VENDOR_INVALID", refusal(new ChangeFeedService.Request("", "", "", "cisco", "", "", 10)));
        assertEquals("CURSOR_INVALID", refusal(request("", "not-a-cursor", 10)));
        assertEquals("LIMIT_INVALID", refusal(request("", "", 999)));
        assertEquals("TIME_INVALID", refusal(new ChangeFeedService.Request("yesterday", "", "", "", "", "", 10)));
        assertEquals("DEVICE_ID_INVALID", refusal(new ChangeFeedService.Request("", "", "", "", "a b", "", 10)));
    }

    private static final String ASA_DEVICE = "dev-asa-1";
    private static final String ASA_DEVICE_2 = "dev-asa-2";
    private static final String FORTI_DEVICE = "dev-forti-1";

    private ChangeFeedService vendorService() {
        List<com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord> inventory = new ArrayList<>(FeedFixtures.inventory());
        inventory.add(FeedFixtures.device(ASA_DEVICE, "cisco_asa", "FW-TANGO-04", null));
        inventory.add(FeedFixtures.device(ASA_DEVICE_2, "cisco_asa", "FW-TANGO-05", null));
        inventory.add(FeedFixtures.device(FORTI_DEVICE, "fortinet", "FW-JULIET-06", null));
        return new ChangeFeedService(repository, policy, reader,
                () -> new DefaultProjection(false, inventory, FeedFixtures.names(), null, null), FeedFixtures::masked, configRepo);
    }

    private static Map<String, Object> policyRowOn(long revision, List<Map<String, Object>> targets) {
        Map<String, Object> row = policyRow(revision, "2026-10-17T05:00:00Z", "alice");
        row.put("targets", targets);
        return row;
    }

    private ChangeFeedResponse feedForVendor(ChangeFeedService svc, String vendor) {
        return svc.feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "USER", vendor, "", "", 50), false, all, NOW);
    }

    // ---------------------------------------------------------------- actor filter

    private static ChangeFeedService.Request actorRequest(String actor, String kinds, String cursor, int limit) {
        return new ChangeFeedService.Request(FROM.toString(), NOW.toString(), kinds, "", "", cursor, limit, actor);
    }

    /** Three user changes (named, no stored actor, "UNKNOWN (observed by collection)"), a job and a device event. */
    private void seedActorFeed() {
        Map<String, Object> noActor = policyRow(2, "2026-10-17T05:30:00Z", "x");
        noActor.remove("changedBy"); // the service then falls back to PolicyChangesService.UNKNOWN_ACTOR
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(
                policyRow(3, "2026-10-17T06:00:00Z", "alice"), noActor,
                policyRow(1, "2026-10-17T05:00:00Z", "UNKNOWN (observed by collection)")));
        repository.jobs.add(job("j1", "cp_gateway_backup", FeedFixtures.CP_DEVICE, "COMPLETED", Instant.parse("2026-10-17T04:00:00Z")));
        repository.alerts.add(new ChangeFeedRepository.CrashAlertRow("a1", FeedFixtures.CP_DEVICE, "fwk", 1, 1760677200L, "j-log",
                Instant.parse("2026-10-17T06:10:00Z")));
    }

    private static List<String> keys(ChangeFeedResponse response) {
        return events(response).stream().map(e -> (String) e.get("key")).toList();
    }

    @Test
    void theActorFilterKeepsOnlyUnknownOrOnlyKnownUserChangesAndAnEmptyValueKeepsAll() {
        seedActorFeed();
        ChangeFeedResponse unknown = service.feed(actorRequest("unknown", "", "", 50), false, all, NOW);
        assertEquals(List.of("policy:2", "policy:1"), keys(unknown));
        assertEquals("unknown", unknown.body().get("actor"));
        assertEquals(List.of("USER"), unknown.body().get("kinds"));
        ChangeFeedResponse known = service.feed(actorRequest("known", "", "", 50), false, all, NOW);
        assertEquals(List.of("policy:3"), keys(known));
        assertEquals("known", known.body().get("actor"));
        ChangeFeedResponse any = service.feed(actorRequest("", "", "", 50), false, all, NOW);
        assertEquals(5, events(any).size());
        assertNull(any.body().get("actor"));
        assertFalse(any.body().containsKey("actor_filter"));
        assertEquals(ChangeFeedService.ACTOR_FILTER_NOTE.formatted("unknown"), unknown.body().get("actor_filter"));
        // Kinds that include USER are accepted; the other kinds are dropped.
        ChangeFeedResponse mixed = service.feed(actorRequest("unknown", "USER,NEXUS_JOB", "", 50), false, all, NOW);
        assertEquals(List.of("policy:2", "policy:1"), keys(mixed));
        assertEquals(List.of("USER"), mixed.body().get("kinds"));
    }

    @Test
    void thePagesOfTheFilteredListCountOnlyMatchingEventsAndWalkEveryOneOnce() {
        seedActorFeed();
        List<String> seen = new ArrayList<>();
        String cursor = "";
        int pages = 0;
        do {
            ChangeFeedResponse page = service.feed(actorRequest("unknown", "", cursor, 1), false, all, NOW);
            assertTrue(events(page).size() <= 1);
            seen.addAll(keys(page));
            cursor = (String) page.body().get("next_cursor");
            pages++;
            assertTrue(pages < 10, "paging must end");
        } while (!cursor.isEmpty());
        assertEquals(List.of("policy:2", "policy:1"), seen);
        assertEquals(2, pages);
    }

    @Test
    void anActorFilterWithoutTheUserKindOrWithABadValueIsRefused() {
        assertEquals("ACTOR_INVALID", refusal(actorRequest("nobody", "", "", 10)));
        assertEquals("ACTOR_NEEDS_USER_KIND", refusal(actorRequest("unknown", "NEXUS_JOB", "", 10)));
        assertEquals("ACTOR_NEEDS_USER_KIND", refusal(actorRequest("known", "NEXUS_JOB,DEVICE_EVENT", "", 10)));
    }

    @Test
    void theActorFilterLeavesTheCoverageBlocksOfTheUserSourcesAsTheyAre() {
        seedActorFeed();
        ChangeFeedResponse plain = service.feed(actorRequest("", "USER", "", 50), false, all, NOW);
        ChangeFeedResponse filtered = service.feed(actorRequest("unknown", "", "", 50), false, all, NOW);
        assertEquals(plain.body().get("coverage"), filtered.body().get("coverage"));
        assertEquals(plain.body().get("coverage_by_device"), filtered.body().get("coverage_by_device"));
        assertEquals(plain.body().get("automatic_reads"), filtered.body().get("automatic_reads"));
    }

    @Test
    void theMaskedViewGetsTheSameActorFilter() {
        seedActorFeed();
        ChangeFeedResponse masked = service.feed(actorRequest("unknown", "", "", 50), true, all, NOW);
        assertTrue(masked.masked());
        assertEquals(List.of("policy:2", "policy:1"), keys(masked));
    }

    @Test
    void policyEventsCarryTheAdditiveAttributionBatchAndTargets() {
        ChangeFeedService svc = vendorService();
        Map<String, Object> row = policyRowOn(1, List.of(Map.of("deviceId", ASA_DEVICE, "name", "FW-TANGO-04")));
        row.put("policyId", "POLICY-ALPHA"); row.put("attributionState", "UNSUPPORTED"); row.put("actorReason", "VENDOR_RECORDS_NO_RULE_AUTHOR");
        row.put("changedAt", null); row.put("changedAtBasis", "OBSERVED_AT_COLLECTION"); row.put("observedAt", "2026-10-17T05:00:00Z");
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(row));
        Map<String, Object> event = events(feedForVendor(svc, "cisco_asa")).stream().filter(e -> "policy_rule_history".equals(e.get("source"))).findFirst().orElseThrow();
        assertEquals("UNSUPPORTED", event.get("actor_state")); assertEquals("VENDOR_RECORDS_NO_RULE_AUTHOR", event.get("actor_reason"));
        assertNull(event.get("changed_at")); assertEquals("OBSERVED_AT_COLLECTION", event.get("changed_at_basis"));
        assertEquals("2026-10-17T05:00:00Z", event.get("observed_at")); assertEquals(List.of("FW-TANGO-04"), event.get("targets"));
        Map<?, ?> batch = (Map<?, ?>) event.get("batch");
        assertEquals("batch:POLICY-ALPHA:2026-10-17T05:00:00Z", batch.get("key")); assertEquals("COLLECTION", batch.get("kind"));
        assertEquals("POLICY-ALPHA", batch.get("policy_id"));
        assertEquals("alice", event.get("actor")); // the legacy field is unchanged
    }

    @Test
    void ciscoAsaAndFortinetAreAcceptedVendorsAndFilterPolicyEvents() {
        ChangeFeedService svc = vendorService();
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(
                policyRowOn(1, List.of(Map.of("deviceId", ASA_DEVICE, "name", "FW-TANGO-04"))),
                policyRowOn(2, List.of(Map.of("deviceId", FORTI_DEVICE, "name", "FW-JULIET-06"))),
                policyRowOn(3, List.of(Map.of("deviceId", FeedFixtures.CP_DEVICE, "name", "gw-lab-07")))));
        List<Map<String, Object>> asa = events(feedForVendor(svc, "cisco_asa")).stream()
                .filter(e -> "policy_rule_history".equals(e.get("source"))).toList();
        assertEquals(1, asa.size());
        assertEquals("cisco_asa", asa.get(0).get("vendor"));
        assertEquals(ASA_DEVICE, asa.get(0).get("device_id"));
        assertTrue(String.valueOf(((Map<?, ?>) asa.get(0).get("links")).get("device")).contains(ASA_DEVICE));
        List<Map<String, Object>> forti = events(feedForVendor(svc, "fortinet")).stream()
                .filter(e -> "policy_rule_history".equals(e.get("source"))).toList();
        assertEquals(1, forti.size());
        assertEquals(FORTI_DEVICE, forti.get(0).get("device_id"));
        assertEquals("VENDOR_INVALID", refusal(new ChangeFeedService.Request("", "", "", "junos", "", "", 10)));
        var refused = assertThrows(ChangeFeedService.RefusedException.class,
                () -> service.window(new ChangeFeedService.Request("", "", "", "junos", "", "", 10), NOW));
        assertTrue(refused.refusal.message().contains("cisco_asa") && refused.refusal.message().contains("fortinet"));
    }

    @Test
    void aPolicyOnSeveralGatewaysIsNotOneGatewayAndTheVendorIsKeptOnlyWhenAllTargetsShareIt() {
        ChangeFeedService svc = vendorService();
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(
                policyRowOn(1, List.of(Map.of("deviceId", ASA_DEVICE, "name", "FW-TANGO-04"), Map.of("deviceId", ASA_DEVICE_2, "name", "FW-TANGO-05"))),
                policyRowOn(2, List.of(Map.of("deviceId", ASA_DEVICE, "name", "FW-TANGO-04"), Map.of("deviceId", FORTI_DEVICE, "name", "FW-JULIET-06")))));
        List<Map<String, Object>> asa = events(feedForVendor(svc, "cisco_asa"));
        assertEquals(1, asa.size());
        Map<String, Object> same = asa.get(0);
        assertEquals("cisco_asa", same.get("vendor"));
        assertNull(same.get("device_id"));
        assertNull(((Map<?, ?>) same.get("links")).get("device"));
        assertEquals("FW-TANGO-04, FW-TANGO-05", same.get("device_name"));
        assertEquals("installed on 2 gateways", same.get("detail"));
        assertTrue(events(feedForVendor(svc, "fortinet")).isEmpty(), "a mixed-vendor event matches no vendor filter");
        List<Map<String, Object>> everything = events(feedForVendor(svc, ""));
        assertEquals(2, everything.size());
        Map<String, Object> mixed = everything.stream().filter(e -> String.valueOf(e.get("key")).equals("policy:2")).findFirst().orElseThrow();
        assertNull(mixed.get("vendor"));
        assertNull(mixed.get("device_id"));
        assertNull(((Map<?, ?>) mixed.get("links")).get("device"));
        assertEquals("installed on 2 gateways", mixed.get("detail"));
    }

    @Test
    void theDeviceFilterKeepsAPolicyEventInstalledOnSeveralGatewaysIncludingTheFilteredOne() {
        ChangeFeedService svc = vendorService();
        when(policy.recent(any(), any(), anyString(), anyBoolean())).thenReturn(List.of(
                policyRowOn(1, List.of(Map.of("deviceId", ASA_DEVICE, "name", "FW-TANGO-04"), Map.of("deviceId", ASA_DEVICE_2, "name", "FW-TANGO-05")))));
        ChangeFeedResponse r = svc.feed(new ChangeFeedService.Request(FROM.toString(), NOW.toString(), "USER", "", ASA_DEVICE, "", 50), false, all, NOW);
        List<Map<String, Object>> ev = events(r).stream().filter(e -> "policy_rule_history".equals(e.get("source"))).toList();
        assertEquals(1, ev.size());
        assertNull(ev.get(0).get("device_id"));
        assertEquals("installed on 2 gateways", ev.get(0).get("detail"));
    }

    @Test
    void evidenceEventsCarryTheDeviceLinkOfTheirSource() {
        repository.evidence.add(new ChangeFeedRepository.EvidenceRow("ev1", FeedFixtures.CP_DEVICE, "check_point", "CP_SHOW_CHANGES", "ses-1", "j-1",
                Instant.parse("2026-10-17T05:00:00Z"), "e1", null, null, null, null, null, null, 1, 2, 3, false));
        repository.evidence.add(new ChangeFeedRepository.EvidenceRow("ev2", " ", "palo_alto", "PAN_CONFIG_LOG", null, null,
                Instant.parse("2026-10-17T04:00:00Z"), "e2", null, null, null, null, "commit", "Succeeded", null, null, null, false));
        List<Map<String, Object>> evidence = events(service.feed(request("USER", "", 50), false, all, NOW)).stream()
                .filter(e -> "policy_change_evidence".equals(e.get("source"))).toList();
        assertEquals(2, evidence.size());
        Map<String, Object> withLink = evidence.stream().filter(e -> "evidence:ev1".equals(e.get("key"))).findFirst().orElseThrow();
        assertTrue(String.valueOf(((Map<?, ?>) withLink.get("links")).get("device")).contains("device_id=" + FeedFixtures.CP_DEVICE));
        assertEquals("j-1", ((Map<?, ?>) withLink.get("links")).get("job_id"));
        Map<String, Object> blank = evidence.stream().filter(e -> "evidence:ev2".equals(e.get("key"))).findFirst().orElseThrow();
        assertNull(((Map<?, ?>) blank.get("links")).get("device"));
    }

    private static final String NAMED_ADMIN = "synthetic-admin";
    private static final String HASH = "3fa9c1d27b6e4c0a9d1e";

    private ChangeFeedRepository.EvidenceRow evidenceRow(String id, String kind, String adminRef, String adminName) {
        boolean cp = "CP_SHOW_CHANGES".equals(kind);
        return new ChangeFeedRepository.EvidenceRow(id, cp ? FeedFixtures.CP_DEVICE : FeedFixtures.PAN_DEVICE, cp ? "check_point" : "palo_alto",
                kind, null, null, Instant.parse("2026-10-17T05:00:00Z"), "e-" + id, null, null, adminRef, adminName,
                cp ? null : "edit", cp ? null : "Succeeded", cp ? 1 : null, cp ? 0 : null, cp ? 0 : null, false);
    }

    private Map<String, Object> evidenceEvent(ChangeFeedResponse response, String id) {
        return events(response).stream().filter(e -> ("evidence:" + id).equals(e.get("key"))).findFirst().orElseThrow();
    }

    @Test
    void aPanoramaChangeEntryShowsItsStoredAdministratorNameInThePlainView() {
        repository.panEvidence = 1;
        repository.evidence.add(evidenceRow("named", "PAN_CONFIG_LOG", HASH, NAMED_ADMIN));
        ChangeFeedResponse response = service.feed(request("USER", "", 50), false, all, NOW);
        assertEquals(NAMED_ADMIN, evidenceEvent(response, "named").get("actor"));
        assertFalse(response.body().toString().contains("admin ref"), "a stored name replaces the keyed reference words");
        String note = (String) coverage(response).get("policy_change_evidence").get("note");
        assertFalse(note.contains("never names"), note);
        assertTrue(note.contains("keyed reference"), note);
    }

    @Test
    void theAiviewProjectionShowsTheKeyedTokenOfTheAdministratorAndTheRawNameAppearsNowhere() throws Exception {
        repository.panEvidence = 1;
        repository.evidence.add(evidenceRow("named", "PAN_CONFIG_LOG", HASH, NAMED_ADMIN));
        ChangeFeedResponse masked = service.feed(request("USER", "", 50), true, all, NOW);
        assertTrue(masked.masked());
        String token = FeedFixtures.names().identityTokens().user(NAMED_ADMIN);
        assertTrue(token.startsWith("USR-"), token);
        assertEquals(token, evidenceEvent(masked, "named").get("actor"));
        String body = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(masked.body());
        assertFalse(body.contains(NAMED_ADMIN), body);
    }

    @Test
    void aNullNameKeepsTheKeyedReferenceWordsAndACheckPointRowNeverShowsAName() {
        repository.cpEvidence = 1;
        repository.panEvidence = 2;
        repository.evidence.add(evidenceRow("commit", "PAN_CONFIG_LOG", HASH, null));
        repository.evidence.add(evidenceRow("blank", "PAN_CONFIG_LOG", "masked:2", " "));
        // The read returns null for a Check Point row; were a name ever to reach the service it is still not shown.
        repository.evidence.add(evidenceRow("cp", "CP_SHOW_CHANGES", HASH, NAMED_ADMIN));
        for (boolean maskedView : new boolean[] {false, true}) {
            ChangeFeedResponse response = service.feed(request("USER", "", 50), maskedView, all, NOW);
            assertEquals("admin ref " + HASH.substring(0, 8), evidenceEvent(response, "commit").get("actor"));
            assertEquals("admin (masked)", evidenceEvent(response, "blank").get("actor"));
            assertEquals("admin ref " + HASH.substring(0, 8), evidenceEvent(response, "cp").get("actor"));
            assertFalse(response.body().toString().contains(NAMED_ADMIN));
        }
    }

    @Test
    void theNameFailsClosedToTheKeyedReferenceWhenTheProjectionCannotAnswer() {
        repository.panEvidence = 1;
        repository.evidence.add(evidenceRow("named", "PAN_CONFIG_LOG", HASH, NAMED_ADMIN));
        Projection broken = new Projection() {
            @Override public boolean masked() { return true; }
            @Override public String device(String deviceId) { return "UNKNOWN"; }
            @Override public String vendor(String deviceId) { return null; }
            @Override public String principal(String raw) { throw new IllegalStateException("token key unavailable"); }
            @Override public String text(String raw) { throw new IllegalStateException("masking unavailable"); }
        };
        assertEquals("admin ref " + HASH.substring(0, 8), ChangeFeedService.evidenceActor(repository.evidence.get(0), broken));
        Projection echo = new Projection() {
            @Override public boolean masked() { return true; }
            @Override public String device(String deviceId) { return "UNKNOWN"; }
            @Override public String vendor(String deviceId) { return null; }
            @Override public String principal(String raw) { return raw; }
            @Override public String text(String raw) { return raw; }
        };
        assertEquals("admin ref " + HASH.substring(0, 8), ChangeFeedService.evidenceActor(repository.evidence.get(0), echo),
                "a masked projection that returns the raw name is never shown");
    }

    private String refusal(ChangeFeedService.Request request) {
        var refused = assertThrows(ChangeFeedService.RefusedException.class, () -> service.window(request, NOW));
        assertNotNull(refused.refusal.message());
        assertEquals(400, refused.refusal.status());
        return refused.refusal.code();
    }

    @Test
    void defaultsToTheLast24HoursAndFiftyEvents() {
        ChangeFeedService.Window w = service.window(new ChangeFeedService.Request("", "", "", "", "", "", 0), NOW);
        assertEquals(FROM, w.from());
        assertEquals(NOW, w.to());
        assertEquals(50, w.limit());
        assertEquals(3, w.kinds().size());
    }

    @Test
    void chunkTextReaderResolvesRecoveryVolumePathWhenPresent() throws Exception {
        var requested = new java.util.concurrent.atomic.AtomicReference<String>();
        var store = org.mockito.Mockito.mock(com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore.class);
        when(store.retrieve(any(), any(), anyBoolean())).thenAnswer(call -> {
            com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef ref = call.getArgument(0);
            requested.set(ref.value());
            return new java.io.ByteArrayInputStream("line-one\nline-two\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        });
        var liveReader = new ChunkTextReader(store);
        var chunk = new ChangeFeedRepository.ChunkRow("ch-vol", FeedFixtures.PAN_DEVICE, "pan_config", "j-1",
                NOW, 32, 2, "00000000-0000-0000-0000-000000000001", new byte[8], "palo_alto/dev-pan/abc123.enc");
        assertEquals(List.of("line-one", "line-two"), liveReader.lines(chunk));
        assertEquals("palo_alto/dev-pan/abc123.enc", requested.get());
    }
}
