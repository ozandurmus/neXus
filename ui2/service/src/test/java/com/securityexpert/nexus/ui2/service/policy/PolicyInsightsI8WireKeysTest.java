package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cp;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneCheckPointScopeTest.cpObjects;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.NOW;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The wire contract between the I8 counter the server writes ({@code PolicyInsights.disabledRule}) and the Disabled queue of
 * the Policy Insights screen ({@code disabledObservation} in {@code policyInsightActions.ts}): the screen reads exactly these
 * keys, so a rename on either side must fail here instead of silently blanking the screen (every rule reading UNKNOWN).
 * The frontend side is pinned by {@code PolicyInsightsDisabledObservation.test.ts}. Synthetic fixtures only.
 */
class PolicyInsightsI8WireKeysTest {

    /** The counter keys the frontend reads for an I8 row. */
    private static final List<String> FRONTEND_KEYS = List.of("disabledSinceState", "observedDisabledSince", "observedDisabledDays",
            "firstCollectionAt", "attributionState", "actorName");

    private final ObjectMapper mapper = new ObjectMapper();
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyQueryService query = new PolicyQueryService(
            mock(TransactionBoundary.class), mapper, names, null, ips, Clock.fixed(NOW, ZoneOffset.UTC));

    private static Rule disabled(Rule r) {
        return new Rule(r.id(), r.uuid(), r.number(), r.name(), false, r.source(), r.destination(),
                r.service(), r.application(), r.action(), r.log(), r.comment(), new LinkedHashMap<>(r.extras()), r.hitCounts());
    }

    @Test
    void theI8CounterCarriesTheKeysTheDisabledQueueReadsInTheRawAndTheAiviewForm() {
        String rawAdmin = "adm.raw.alpha";
        Rule observed = disabled(cp("r-obs", 1, "Accept", "host", "any"));
        Rule first = disabled(cp("r-first", 2, "Drop", "net", "any"));
        Rule unknown = disabled(cp("r-unk", 3, "Accept", "any", "any"));
        Metadata m = new Metadata("pol-wire", "src-1", "MGR-BRAVO-01", "CP", "dom-1", "DOM-ALPHA-01", "PKG-ALPHA-01", "2026-12-07T12:00:00Z", null, List.of());
        PolicySnapshot snapshot = new PolicySnapshot(m,
                List.of(new Section("sec-dis", "SEC-RAW-DISABLED", "CP access layer", null, List.of(observed, first, unknown))), cpObjects());
        query.disabledRulesReader = s -> Map.of(
                "r-obs", new PolicyInsights.DisabledFact("OBSERVED", "2026-09-01T12:00:00Z", 97L, null, null, "MATCHED", rawAdmin, null),
                "r-first", new PolicyInsights.DisabledFact("FIRST_COLLECTION", null, null, "2026-03-15T08:00:00Z",
                        "Disabled at first collection 2026-03-15", "UNKNOWN", null, "NO_LINK_RECORDED"),
                "r-unk", new PolicyInsights.DisabledFact("UNKNOWN", null, null, null, null, "UNKNOWN", null, "NO_LINK_RECORDED"));

        Object body = query.insights(snapshot, 0, "I8", "", 90).body();
        JsonNode raw = mapper.valueToTree(body);
        JsonNode masked = mapper.valueToTree(PolicyPrivacy.mask(mapper.convertValue(body, Map.class), "", names, ips));
        assertEquals(3, raw.path("insights").size());
        assertEquals(3, masked.path("insights").size());

        for (JsonNode form : List.of(raw, masked)) {
            for (JsonNode row : form.path("insights")) {
                assertEquals("I8", row.path("insightType").asText());
                JsonNode counter = row.path("counter");
                for (String key : FRONTEND_KEYS) assertTrue(counter.has(key), "I8 counter lacks the key the screen reads: " + key);
                for (String invented : List.of("disabledSince", "disabledSinceKind", "disabledAgeDays", "lastModifierAttribution",
                        "actorAttribution", "disabledAtFirstCollection")) {
                    assertFalse(counter.has(invented), "I8 counter carries a key nobody reads: " + invented);
                }
            }
        }

        // Row 0: observed, matched. The day count stays a number and the actor name is the pseudonym in the masked form only.
        JsonNode rawObserved = raw.path("insights").get(0).path("counter");
        JsonNode maskedObserved = masked.path("insights").get(0).path("counter");
        for (JsonNode c : List.of(rawObserved, maskedObserved)) {
            assertEquals("OBSERVED", c.path("disabledSinceState").asText());
            assertEquals("2026-09-01T12:00:00Z", c.path("observedDisabledSince").asText());
            assertTrue(c.path("observedDisabledDays").isIntegralNumber());
            assertEquals(97L, c.path("observedDisabledDays").asLong());
            assertEquals("MATCHED", c.path("attributionState").asText());
        }
        assertEquals(rawAdmin, rawObserved.path("actorName").asText());
        assertEquals(names.maskPolicyName("last-modifier", rawAdmin), maskedObserved.path("actorName").asText());
        assertFalse(masked.toString().contains(rawAdmin), "an unmasked actor name reached the AIView form");

        // Rows 1 and 2: no day count, no observed date, in both forms.
        for (int i = 1; i <= 2; i++) {
            for (JsonNode form : List.of(raw, masked)) {
                JsonNode c = form.path("insights").get(i).path("counter");
                assertTrue(c.path("observedDisabledDays").isNull());
                assertTrue(c.path("observedDisabledSince").isNull());
                assertEquals("UNKNOWN", c.path("attributionState").asText());
                assertTrue(c.path("actorName").isNull());
            }
        }
        assertEquals("FIRST_COLLECTION", masked.path("insights").get(1).path("counter").path("disabledSinceState").asText());
        assertEquals("2026-03-15T08:00:00Z", masked.path("insights").get(1).path("counter").path("firstCollectionAt").asText());
        assertEquals("UNKNOWN", masked.path("insights").get(2).path("counter").path("disabledSinceState").asText());
    }

    @Test
    void aTamperedAttributionWordOrActorNameDoesNotReachTheAiviewForm() {
        assertEquals("UNKNOWN", PolicyPrivacy.mask("TRUSTED_ADMIN", "attributionState", names, ips));
        assertEquals("MATCHED", PolicyPrivacy.mask("MATCHED", "attributionState", names, ips));
        assertEquals("UNCLASSIFIED", PolicyPrivacy.mask("adm.raw.alpha", "actorReason", names, ips));
        assertFalse(String.valueOf(PolicyPrivacy.mask("adm.raw.alpha", "actorName", names, ips)).contains("adm.raw.alpha"));
        // A day count is a number and passes unchanged.
        assertEquals(97L, PolicyPrivacy.mask(97L, "observedDisabledDays", names, ips));
    }
}
