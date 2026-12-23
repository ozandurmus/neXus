package com.securityexpert.nexus.ui2.service.label;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

/** The name part table with the seeded parts (V420). Every name here is made up. */
class LabelNameMatcherTest {

    private static LabelNameMatcher seeded() {
        Map<String, List<String>> parts = new LinkedHashMap<>();
        parts.put("internet", List.of("internet", "inet"));
        parts.put("dmz", List.of("dmz"));
        parts.put("app", List.of("app", "apps", "application"));
        parts.put("db", List.of("db", "database"));
        parts.put("mf", List.of("mf", "mainframe"));
        parts.put("intranet", List.of("intranet", "intra"));
        parts.put("partner", List.of("partner", "extranet"));
        parts.put("management", List.of("management", "mgmt", "mgt", "mng"));
        parts.put("production", List.of("production", "prod", "prd"));
        parts.put("test", List.of("test", "tst", "uat", "odm"));
        parts.put("disaster", List.of("dr", "disaster"));
        return new LabelNameMatcher(parts);
    }

    private static Set<String> labels(String name) {
        return seeded().match(name).hits().keySet();
    }

    @Test
    void aWholePartSaysItsLabelAndShowsThePart() {
        LabelNameMatcher.Result result = seeded().match("FW-DMZ-04");
        assertEquals(Map.of("dmz", "dmz"), result.hits());
        assertEquals(Set.of(), result.ambiguous());
        assertEquals(Set.of("app", "production"), labels("app_prd_07"));
        assertEquals(Set.of("db"), labels("Tango.DB.02"));
    }

    @Test
    void interIntraAndInternetAreNotConfused() {
        assertEquals(Set.of("internet"), labels("FW-INTERNET-01"));
        assertEquals(Set.of("intranet"), labels("FW-INTRA-01"));
        assertEquals(Set.of("intranet"), labels("FW-INTRANET-01"));
        LabelNameMatcher.Result inter = seeded().match("FW-INTER-01");
        assertEquals(Set.of(), inter.hits().keySet());
        assertEquals(Set.of("inter"), inter.ambiguous());
        assertEquals(Set.of(), labels("FW-INTERCONNECT-01"));
        assertEquals(Set.of(), seeded().match("FW-INTERCONNECT-01").ambiguous());
    }

    @Test
    void aShortPartCountsOnlyAsAWholePart() {
        assertEquals(Set.of(), labels("FW-WHATSAPP-01"));
        assertEquals(Set.of(), labels("FW-APPOLLO-01"));
        assertEquals(Set.of(), labels("FW-SANDBOX-01"));
        assertEquals(Set.of(), labels("FW-DBXY-01"));
        assertEquals(Set.of(), labels("FW-DRAGON-01"));
        assertEquals(Set.of(), labels("FW-HDMF-01"));
        assertEquals(Set.of(), labels("FW-PRODUCT-01"));
        assertEquals(Set.of("disaster"), labels("FW-DR-01"));
        assertEquals(Set.of("mf"), labels("fw-mf-01"));
    }

    @Test
    void aLongPartAlsoCountsAtTheStartOrEndOfAPiece() {
        assertEquals(Set.of("partner"), labels("FW-PARTNERGW-01"));
        assertEquals(Set.of("internet"), labels("edgeinternet"));
    }

    @Test
    void camelCaseIsSplitOnlyWhenTheWholePieceSaysNothing() {
        assertEquals(Set.of("app", "test"), labels("AppTest"));
        assertEquals(Set.of("db"), labels("coreDB"));
        assertEquals(Set.of("intranet"), labels("Intranet"));
    }

    @Test
    void aPartTwoLabelsClaimIsAmbiguousAndSuggestsNothing() {
        LabelNameMatcher matcher = new LabelNameMatcher(Map.of("one", List.of("edge"), "two", List.of("edge")));
        LabelNameMatcher.Result result = matcher.match("FW-EDGE-01");
        assertEquals(Set.of(), result.hits().keySet());
        assertEquals(Set.of("edge"), result.ambiguous());
    }

    @Test
    void noNameSaysNothing() {
        assertEquals(Set.of(), labels(null));
        assertEquals(Set.of(), labels("192.0.2.10"));
    }
}
