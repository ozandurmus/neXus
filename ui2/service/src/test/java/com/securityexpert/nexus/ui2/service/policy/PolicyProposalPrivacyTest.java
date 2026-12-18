package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The aiview planted-identity sweep of the proposal views: every identity and every piece of operator free text planted in a stored
 * proposal (rule names, a name-keyed rule key, the title, the note, the ticket, the reasons, the principals) is absent from the
 * masked projection, while the closed words, the opaque ids, the hashes, the digest and the counts survive.
 */
class PolicyProposalPrivacyTest {
    private static final String PLANTED_TITLE = "Cleanup for FW-REALHOST-PLANTED-01";
    private static final String PLANTED_NOTE = "Owner jane.planted@example.invalid asked for 203.0.113.77";
    private static final String PLANTED_REASON = "Needed by vendor ACME-PLANTED for the lab network";
    private static final String PLANTED_TICKET = "CHG-PLANTED-9";
    private static final String PLANTED_ACTOR = "actor-planted-principal";
    private static final String PLANTED_FALLBACK_NAME = "RULE-NOUUID-PLANTED-55";
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final ObjectMapper json = new ObjectMapper();

    private static PolicySnapshot snapshotWithAFallbackKeyRule() {
        PolicySnapshot base = PolicyProposalFixtures.snapshot();
        Section section = base.sections().get(0);
        List<Rule> rules = new ArrayList<>(section.rules());
        rules.add(new Rule("rule-5", "", 5, PLANTED_FALLBACK_NAME, true, new Cell(List.of("net-a"), false), new Cell(List.of("net-a"), false),
                new Cell(List.of("svc-https"), false), new Cell(List.of(), false), "Drop", "Log", "", Map.of()));
        return new PolicySnapshot(base.metadata(), List.of(new Section(section.id(), section.name(), section.source(), section.parentRuleId(), rules)),
                base.objects());
    }

    @Test
    void aMaskedProposalViewHoldsNoPlantedIdentityOrFreeTextAndKeepsTheClosedWordsAndPins() throws Exception {
        var repo = new InMemoryPolicyProposalRepository();
        var service = new PolicyProposalService(repo, id -> Optional.of(snapshotWithAFallbackKeyRule()),
                Clock.fixed(Instant.parse("2026-12-08T09:00:00Z"), ZoneOffset.UTC));
        Map<String, Object> body = new LinkedHashMap<>(PolicyProposalFixtures.body());
        body.put("title", PLANTED_TITLE);
        body.put("summaryNote", PLANTED_NOTE);
        body.put("changeTicketRef", PLANTED_TICKET);
        List<Object> items = new ArrayList<>((List<?>) body.get("items"));
        items.add(PolicyProposalFixtures.item("rule-4", "broad", "I6", "INDICATED", "KEEP_WITH_REASON", "RETENTION_NOTE", null, PLANTED_REASON));
        items.add(PolicyProposalFixtures.item("rule-5", "unused", "I10", "INDICATED", "DELETE_RULE", "BEHAVIOUR_MAY_CHANGE", null, null));
        body.put("items", items);
        var created = service.create(PLANTED_ACTOR, PolicyProposalFixtures.POLICY_ID, body);
        assertTrue(created.isOk(), () -> String.valueOf(created.refusal()));
        String id = (String) created.body().get("proposalId");
        assertTrue(service.submit(PLANTED_ACTOR, false, id).isOk());
        assertTrue(service.reject(PLANTED_ACTOR, id, Map.of("reason", PLANTED_REASON + " rejected")).isOk());

        var raw = service.get(id).body();
        String rawText = json.writeValueAsString(raw);
        for (String planted : new String[] {PLANTED_TITLE, PLANTED_NOTE, PLANTED_TICKET, PLANTED_ACTOR, PolicyProposalFixtures.PLANTED_RULE_NAME,
                PLANTED_FALLBACK_NAME, PLANTED_REASON}) {
            assertTrue(rawText.contains(planted), "the unmasked view carries it, so the sweep is meaningful: " + planted);
        }
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(new PolicyResponse(raw).body(), "", names, ips));
        String maskedText = masked.toString();
        for (String planted : new String[] {"REALHOST", "PLANTED", "planted", "jane", "ACME", "203.0.113.77", "NOUUID", "CHG-"}) {
            assertFalse(maskedText.contains(planted), "no planted value survives the aiview projection: " + planted);
        }
        assertEquals("reason present", masked.path("proposalTitle").asText());
        assertEquals("reason present", masked.path("summaryNote").asText());
        assertEquals("reference present", masked.path("changeTicketRef").asText());
        assertEquals("reason present", masked.path("rejectionReason").asText());
        assertEquals("REJECTED", masked.path("proposalState").asText());
        assertEquals("policy", masked.path("productModule").asText());
        assertEquals(raw.get("proposalDigest"), masked.path("proposalDigest").asText());
        assertEquals(raw.get("proposalId"), masked.path("proposalId").asText());
        assertEquals(raw.get("correlationId"), masked.path("correlationId").asText());
        assertEquals(5, masked.path("itemCount").asInt());
        JsonNode keep = masked.path("items").get(3);
        assertEquals("KEEP_WITH_REASON", keep.path("optionKind").asText());
        assertEquals("reason present", keep.path("decisionReason").asText());
        assertEquals(((Map<?, ?>) ((List<?>) raw.get("items")).get(3)).get("ruleHash"), keep.path("ruleHash").asText());
        assertEquals("RETENTION_NOTE", keep.path("changeEffect").asText());
        assertTrue(masked.path("createdBy").asText().length() > 0 && !masked.path("createdBy").asText().equals(PLANTED_ACTOR));
        JsonNode fallback = masked.path("items").get(4);
        assertFalse(fallback.path("ruleKey").asText().contains("NOUUID"), "a name-keyed rule key is masked");
        assertTrue(masked.path("items").get(0).path("ruleKey").asText().startsWith("uuid:"), "an opaque uuid key passes");
        assertTrue(masked.path("events").size() >= 3);
        assertFalse(masked.path("events").get(0).path("actor").asText().contains("planted"));
    }

    @Test
    void anUnknownWordInAClosedFieldReadsAsUnknownAndAHashThatIsNoHashIsWithheld() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("proposalState", "SECRET-STATE");
        view.put("optionKind", "format the disk");
        view.put("ruleHash", "not-a-hash");
        view.put("evidenceCodes", List.of("OK_TOKEN", "has a space and a name FW-REAL-01"));
        view.put("driftReason", "free text drift");
        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(view, "", names, ips));
        assertEquals("UNKNOWN", masked.path("proposalState").asText());
        assertEquals("UNKNOWN", masked.path("optionKind").asText());
        assertEquals("UNKNOWN", masked.path("ruleHash").asText());
        assertEquals("OK_TOKEN", masked.path("evidenceCodes").get(0).asText());
        assertEquals("UNKNOWN", masked.path("evidenceCodes").get(1).asText());
        assertEquals("UNKNOWN", masked.path("driftReason").asText());
    }

    @Test
    void mergeObservationInAiviewMasksNameFallbackKeysStripsHostileFieldsAndPreservesClosedS12Words() {
        Map<String, Object> fallbackCreated = new LinkedHashMap<>();
        fallbackCreated.put("newRuleObservation", "CREATED_OBSERVED");
        fallbackCreated.put("createdRuleKey", "name:[\"Pre rules\", \"Pre rules\", \"RULE-PLANTED-NEW-99\"]");
        fallbackCreated.put("createdRuleId", "r-created-99");
        fallbackCreated.put("createdRuleNumber", 3);
        fallbackCreated.put("driftReason", null);
        fallbackCreated.put("hostileField", "FW-PLANTED-SECRET-01");
        fallbackCreated.put("memberObservations", List.of(
                Map.of("ruleKey", "name:[\"Pre rules\", \"Pre rules\", \"RULE-PLANTED-MEM-01\"]",
                        "ruleId", "r-10", "number", 4, "memberObservation", "DISABLE_OBSERVED",
                        "leaked", "203.0.113.88"),
                Map.of("ruleKey", "uuid:00000000-0000-4000-8000-000000000011",
                        "ruleId", "r-11", "number", 5, "memberObservation", "DISABLE_OBSERVED")));

        JsonNode masked = json.valueToTree(PolicyPrivacy.mask(Map.of("mergeObservation", fallbackCreated), "", names, ips));
        String text = masked.toString();
        for (String planted : new String[] {"PLANTED", "SECRET", "203.0.113.88", "hostileField", "leaked"}) {
            assertFalse(text.contains(planted), "aiview mergeObservation must never leak: " + planted);
        }
        JsonNode mo = masked.path("mergeObservation");
        assertEquals("CREATED_OBSERVED", mo.path("newRuleObservation").asText());
        assertTrue(mo.path("createdRuleKey").asText().length() > 0);
        assertEquals("r-created-99", mo.path("createdRuleId").asText());
        assertEquals(3, mo.path("createdRuleNumber").asInt());
        assertTrue(mo.path("driftReason").isNull());
        assertEquals(2, mo.path("memberObservations").size());
        assertEquals("DISABLE_OBSERVED", mo.path("memberObservations").get(0).path("memberObservation").asText());
        assertEquals("uuid:00000000-0000-4000-8000-000000000011", mo.path("memberObservations").get(1).path("ruleKey").asText());

        Map<String, Object> drifted = Map.of(
                "mergeObservation", Map.of(
                        "newRuleObservation", "DRIFTED",
                        "driftReason", "POSITION_DIFFERS",
                        "memberObservations", List.of()),
                "bogusMerge", Map.of());
        JsonNode maskedDrifted = json.valueToTree(PolicyPrivacy.mask(drifted, "", names, ips));
        assertEquals("DRIFTED", maskedDrifted.path("mergeObservation").path("newRuleObservation").asText());
        assertEquals("POSITION_DIFFERS", maskedDrifted.path("mergeObservation").path("driftReason").asText());

        Map<String, Object> invalid = Map.of("mergeObservation", Map.of(
                "newRuleObservation", "INVENTED_OBS",
                "createdRuleKey", "uuid:00000000-0000-4000-8000-000000000099",
                "driftReason", "RAW_REASON_192.0.2.99",
                "memberObservations", List.of(Map.of("ruleKey", "uuid:1111", "number", 1, "memberObservation", "INVENTED_MEM"))));
        JsonNode maskedInvalid = json.valueToTree(PolicyPrivacy.mask(invalid, "", names, ips));
        assertEquals("UNKNOWN", maskedInvalid.path("mergeObservation").path("newRuleObservation").asText());
        assertTrue(maskedInvalid.path("mergeObservation").path("createdRuleKey").isNull());
        assertEquals("UNKNOWN", maskedInvalid.path("mergeObservation").path("driftReason").asText());
        assertEquals("UNKNOWN", maskedInvalid.path("mergeObservation").path("memberObservations").get(0).path("memberObservation").asText());
    }
}
