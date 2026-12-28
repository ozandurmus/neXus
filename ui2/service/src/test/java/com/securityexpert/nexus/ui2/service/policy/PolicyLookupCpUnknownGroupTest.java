package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * A Check Point group whose members nobody told is stored UNRESOLVED (CheckPointPolicyMapper, CpNatGroupMembersTest): a
 * lookup through it answers unknown, never passes it over as "no match". Synthetic only.
 */
class PolicyLookupCpUnknownGroupTest {
    @Test void aLookupThroughAGroupWithUnknownMembersAnswersUnknown() {
        var through = edit(cpRule("r1", "Accept"), cell("nat-group"), Map.of());
        var base = sections("CP", cpSection("s1", null, through, cpRule("r2", "Drop")));
        var objects = new HashMap<>(base.objects());
        objects.put("nat-group", new PolicyObject("nat-group", "OBJ-GROUP-02", "group", List.of(), List.of(), "UNRESOLVED"));
        var snapshot = new PolicySnapshot(base.metadata(), base.sections(), objects);
        var body = PolicyLookupTest.run(snapshot, PolicyLookupTest.query("192.0.2.8"));
        assertEquals("UNKNOWN", body.get("verdict"));
        assertTrue(body.toString().contains("unresolved object"), body.toString());
    }
}
