package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import java.time.Instant;
import java.util.*;

/**
 * The one proof both rule engines use to leave a rule out: the Policy lookup and the Trace hop evaluation (PO decision
 * 2026-12-01 08:25, item 8). A rule is skipped only when it is PROVEN expired; everything else keeps its own answer.
 */
final class PolicyScheduleExpiry {
    private PolicyScheduleExpiry() {}

    /**
     * True only when the rule names schedules and every one is a stored, resolved schedule object (not a group) whose status at
     * {@code asOf} is {@code expired} (PolicySchedule proves expiry only past the end, and 26 h past it when the time zone is
     * unknown). A group, an unresolved or stub object, the {@code any} object, or a schedule that is unknown, upcoming, active,
     * recurring or always keeps the rule on the normal path.
     */
    static boolean provenExpired(Map<String, PolicyObject> objects, Rule rule, Instant asOf, PolicyNormalization.Budget budget) {
        List<String> refs = new ArrayList<>(rule.extras().getOrDefault("time", List.of()));
        refs.addAll(rule.extras().getOrDefault("schedule", List.of()));
        if (refs.isEmpty()) return false;
        for (String id : refs) {
            if (budget != null) budget.spend();
            var object = objects.get(id);
            if (object == null || !"RESOLVED".equals(object.status()) || "time-group".equals(object.type()) || object.schedule() == null
                    || !"expired".equals(object.schedule().status(asOf))) return false;
        }
        return true;
    }

    /** The same proof without a work budget. */
    static boolean provenExpired(Map<String, PolicyObject> objects, Rule rule, Instant asOf) {
        return provenExpired(objects, rule, asOf, null);
    }
}
