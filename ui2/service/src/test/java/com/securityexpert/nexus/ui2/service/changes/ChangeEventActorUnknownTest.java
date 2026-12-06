package com.securityexpert.nexus.ui2.service.changes;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

/** The one actor predicate of the change feed; the frontend's {@code actorUnknown} (attentionRules.ts) is the same rule. */
class ChangeEventActorUnknownTest {
    private static ChangeEvent event(String actor) {
        return new ChangeEvent("k", ChangeEvent.Kind.USER, "policy_rule_history", Instant.parse("2026-10-17T05:00:00Z"), "UTC", null, null,
                null, null, actor, "what", null, null, List.of(), null);
    }

    @Test
    void anActorIsUnknownWhenMissingBlankOrStartingWithUnknownInAnyCase() {
        String[] unknown = {null, "", "   ", "UNKNOWN", "unknown (x)", "  Unknown (observed by collection)", "UNKNOWN (observed by collection)"};
        for (String actor : unknown) assertEquals(true, event(actor).actorUnknown(), "actor " + actor);
        String[] known = {"alice", "USR-3f9a", "someone-unknown", "not unknown", "UNKNOW", "admin (unknown)", "UNKNOWNUSER"};
        for (String actor : known) assertEquals(false, event(actor).actorUnknown(), "actor " + actor);
    }
}
