package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;

/** The proposal digest is a SHA-256 of the canonical content: stable for equal content, different for any decided field. */
class PolicyProposalDigestTest {
    private static final String H = "a".repeat(64);

    private static HeaderRow header(String title, Instant createdAt, String createdBy) {
        return new HeaderRow("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "pol", "src", "dom", "CP", title,
                null, null, Instant.parse("2026-12-07T10:00:00Z"), true, H, null, false, "CHANGES", "DRAFT", "NOT_APPLICABLE", null, createdBy,
                createdAt, null, null, null, null, null, null, null, null, null, null);
    }

    private static ItemRow item(String itemId, int step, String option, String ruleHash) {
        return new ItemRow(itemId, "00000000-0000-4000-8000-000000000001", step, "uuid:r" + step, "rule-" + step, "", false, step, "RULE-" + step,
                "sec", 1, ruleHash, H, false, "disabled", "I8", "PROVEN", List.of("A_1"), option, null, null, null, "BEHAVIOUR_MAY_CHANGE",
                List.of(), null, "PENDING", null);
    }

    @Test
    void equalContentHasOneDigestWhateverTheItemIdsTimesAndActorsAre() {
        Proposal a = new Proposal(header("T", Instant.parse("2026-12-08T01:00:00Z"), "actor-a"), List.of(item("i1", 1, "DELETE_RULE", H)));
        Proposal b = new Proposal(header("T", Instant.parse("2026-12-09T05:00:00Z"), "actor-b"), List.of(item("i2", 1, "DELETE_RULE", H)));
        assertEquals(PolicyProposalDigest.of(a), PolicyProposalDigest.of(b));
        assertTrue(PolicyProposalDigest.of(a).matches("[0-9a-f]{64}"));
    }

    @Test
    void anyDecidedFieldChangesTheDigest() {
        Proposal base = new Proposal(header("T", Instant.EPOCH, "a"), List.of(item("i1", 1, "DELETE_RULE", H), item("i2", 2, "DISABLE_RULE", H)));
        String digest = PolicyProposalDigest.of(base);
        assertNotEquals(digest, PolicyProposalDigest.of(new Proposal(header("T2", Instant.EPOCH, "a"), base.items())), "title");
        assertNotEquals(digest, PolicyProposalDigest.of(new Proposal(base.header(), List.of(item("i1", 1, "DISABLE_RULE", H), base.items().get(1)))), "option");
        assertNotEquals(digest, PolicyProposalDigest.of(new Proposal(base.header(), List.of(item("i1", 1, "DELETE_RULE", "b".repeat(64)), base.items().get(1)))), "rule hash");
        assertNotEquals(digest, PolicyProposalDigest.of(new Proposal(base.header(), List.of(base.items().get(0)))), "an item removed");
        assertNotEquals(digest, PolicyProposalDigest.of(new Proposal(base.header(), List.of(base.items().get(1), base.items().get(0)))), "order");
    }

    @Test
    void theSnapshotEvidenceIsAHashOfTheReadNotOfTheRules() {
        assertEquals(PolicyProposalDigest.snapshotEvidence("p", "2026-12-07T10:00:00Z", 4), PolicyProposalDigest.snapshotEvidence("p", "2026-12-07T10:00:00Z", 4));
        assertNotEquals(PolicyProposalDigest.snapshotEvidence("p", "2026-12-07T10:00:00Z", 4), PolicyProposalDigest.snapshotEvidence("p", "2026-12-07T11:00:00Z", 4));
    }
}
