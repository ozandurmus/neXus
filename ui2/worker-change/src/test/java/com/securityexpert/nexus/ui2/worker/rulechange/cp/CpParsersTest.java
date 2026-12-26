package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

class CpParsersTest {

    private static JsonNode json(String text) {
        try {
            return CpParsers.JSON.readTree(text.replace('\'', '"'));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String RULE = "{'uid':'r1','layer':'l1','enabled':true,'comments':'',"
            + "'source':[{'uid':'a','name':'host-tango-1'},{'uid':'b','name':'host-tango-2'}],"
            + "'destination':[{'uid':'c'}],'service':[{'uid':'d'}],'action':{'uid':'e'},"
            + "'track':{'type':{'uid':'f'},'per-session':false}}";

    private static String digest(String rule) {
        return CpParsers.contentDigest((ObjectNode) json(rule));
    }

    @Test
    void theDigestIsOverUidsAndNotOverNamesOrderOrTheFieldsADisableWrites() {
        String same = RULE.replace("'enabled':true,'comments':''", "'enabled':false,'comments':'job'")
                .replace("{'uid':'a','name':'host-tango-1'},{'uid':'b','name':'host-tango-2'}", "'b','a'")
                .replace("'uid':'r1'", "'uid':'r1','meta-info':{'lock':'unlocked'}");
        assertEquals(digest(RULE), digest(same));
        assertNotEquals(digest(RULE), digest(RULE.replace("'uid':'c'", "'uid':'c2'")));
        assertNotEquals(digest(RULE), digest(RULE.replace("'per-session':false", "'per-session':true")));
        assertNotEquals(digest(RULE), digest(RULE.replace("'uid':'r1'", "'uid':'r1','unknown-field':1")));
    }

    @Test
    void anUnreadLockIsUnknownAndAnAnswerOfAnotherShapeIsNotARule() {
        assertEquals(CpLockState.UNKNOWN, CpParsers.rule(json(RULE)).orElseThrow().lock());
        assertTrue(CpParsers.rule(json(RULE.replace("'enabled':true,", ""))).isEmpty());
        assertTrue(CpParsers.rule(json(RULE.replace("'layer':'l1',", ""))).isEmpty());
        assertTrue(CpParsers.rule(json("[]")).isEmpty());
    }

    @Test
    void anUnknownTaskWordIsNotSuccess() {
        CpTask task = CpParsers.task(json("{'tasks':[{'task-id':'t','status':'succeeded with warnings'}]}"), "t")
                .orElseThrow();
        assertEquals(CpTask.State.UNKNOWN, task.state());
        assertTrue(CpParsers.task(json("{'tasks':[{'task-id':'u','status':'succeeded'}]}"), "t").isEmpty());
        assertTrue(CpParsers.task(json("{'tasks':[]}"), "t").isEmpty());
    }

    @Test
    void aPageThatDoesNotAddUpIsNotUnderstood() {
        String page = "{'uid':'l1','total':2,'from':1,'to':2,'rulebase':["
                + "{'type':'access-rule','uid':'r1','rule-number':1,'enabled':true},"
                + "{'type':'access-rule','uid':'r2','rule-number':2,'enabled':false}]}";
        assertTrue(CpParsers.page(json(page), "l1", 0).isPresent());
        assertTrue(CpParsers.page(json(page), "other", 0).isEmpty());
        assertTrue(CpParsers.page(json(page), "l1", 500).isEmpty());
        assertTrue(CpParsers.page(json(page.replace("'to':2", "'to':3")), "l1", 0).isEmpty());
        assertTrue(CpParsers.page(json(page.replace("'access-rule','uid':'r2'", "'other','uid':'r2'")), "l1", 0)
                .isEmpty());
        assertTrue(CpParsers.page(json("{'uid':'l1','total':0,'rulebase':[]}"), "l1", 0).isPresent());
        assertTrue(CpParsers.page(json("{'uid':'l1','total':3,'rulebase':[]}"), "l1", 0).isEmpty());
    }
}
