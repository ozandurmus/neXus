package com.securityexpert.nexus.ui2.persistence.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

/** What makes a stored policy "changed": rules and objects, never times, hit counts, page splits or rulebase interleaving. */
class CpPolicyContentDigestTest {

    private static String rule(String uid, String action, String hits, String modified, String... refs) {
        return "{\"id\":\"r-" + uid + "\",\"uuid\":\"" + uid + "\",\"number\":1,\"action\":\"" + action + "\",\"source\":{\"refs\":[\""
                + String.join("\",\"", refs) + "\"],\"negated\":false},\"extras\":{\"layer-name\":[\"Network\"],\"last-modified\":[\""
                + modified + "\"],\"last-modifier\":[\"" + modified + "\"]},\"hitCounts\":{\"total\":" + hits + "}}";
    }

    private static String section(String id, String source, String name, String... rules) {
        return "{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"rules\":[" + String.join(",", rules)
                + "],\"source\":\"" + source + "\",\"parentRuleId\":null}";
    }

    private static String document(String collectedAt, String object, String... sections) {
        return "{\"metadata\":{\"collectedAt\":\"" + collectedAt + "\"},\"objects\":{\"o-1\":{\"name\":\"" + object
                + "\",\"type\":\"group\",\"members\":[\"b\",\"a\"]}},\"failures\":[],\"sections\":[" + String.join(",", sections) + "]}";
    }

    private static String digest(String document) {
        return CpPolicyContentDigest.of(document, Set.of()).orElseThrow().sha256();
    }

    private static final String ACCESS = "CP access layer", NAT = "CP NAT rulebase";

    @Test
    void timesHitCountsPageSplitsAndInterleavingDoNotCount() {
        String before = document("2026-12-01T00:00:00Z", "g", section("s1", ACCESS, "A",
                rule("u1", "Accept", "1", "t1", "x", "y"), rule("u2", "Drop", "2", "t1", "x")),
                section("n1", NAT, "N", rule("u3", "NAT", "0", "t1", "x")));
        // Later collection, new hit counts and times, the access section split over two pages with the NAT page between them.
        String after = document("2026-12-02T00:00:00Z", "g", section("s9", ACCESS, "A", rule("u1", "Accept", "9", "t2", "y", "x")),
                section("n9", NAT, "N", rule("u3", "NAT", "7", "t2", "x")),
                section("s8", ACCESS, "A", rule("u2", "Drop", "8", "t2", "x")));
        assertEquals(digest(before), digest(after));
    }

    @Test
    void aRuleAnObjectTheRuleOrderOrANewSectionDoCount() {
        String one = rule("u1", "Accept", "1", "t", "x"), two = rule("u2", "Drop", "1", "t", "x");
        String base = digest(document("c", "g", section("s", ACCESS, "A", one, two)));
        for (String changed : List.of(
                document("c", "g", section("s", ACCESS, "A", rule("u1", "Drop", "1", "t", "x"), two)),
                document("c", "g", section("s", ACCESS, "A", two, one)),
                document("c", "renamed", section("s", ACCESS, "A", one, two)),
                document("c", "g", section("s", ACCESS, "B", one, two)),
                document("c", "g", section("s", ACCESS, "A", one, two), section("e", ACCESS, "Empty")))) {
            assertNotEquals(base, digest(changed), changed);
        }
    }

    @Test
    void theAskedUidsFoundAmongTheRulesAreReportedAndAnUnreadableDocumentHasNoDigest() {
        String document = document("c", "g", section("s", ACCESS, "A", rule("u1", "Accept", "1", "t", "x")));
        assertEquals(Set.of("u1"), CpPolicyContentDigest.of(document, Set.of("u1", "o-1")).orElseThrow().foundRuleUids());
        assertTrue(CpPolicyContentDigest.of("{}", Set.of()).isEmpty());
        assertTrue(CpPolicyContentDigest.of("[", Set.of()).isEmpty());
    }
}
