package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The closed order form. It carries ids, a pattern-checked request number and typed operations; it has no field for a
 * command, a name or a comment text. An order that exists is valid: every refusal happens in a constructor.
 */
public record EditOrder(String managerId, String targetId, Basis basis, Origin origin, List<EditOperation> operations) {

    public static final int MAX_OPERATIONS = 500;

    public enum Basis {
        NARROWING;

        public static Basis of(String word) {
            return Checks.word(Basis.class, word);
        }
    }

    /** Where the order comes from. */
    public record Origin(String orderId, String requestNumber, String requesterId, Optional<String> proposalRef) {
        public Origin {
            Checks.matching(orderId, Checks.ID, EditRefusal.BAD_ID, "orderId");
            Checks.matching(requestNumber, Checks.REQUEST_NUMBER, EditRefusal.BAD_REQUEST_NUMBER, "requestNumber");
            Checks.matching(requesterId, Checks.ID, EditRefusal.BAD_ID, "requesterId");
            Checks.present(proposalRef, "proposalRef")
                    .ifPresent(ref -> Checks.matching(ref, Checks.ID, EditRefusal.BAD_ID, "proposalRef"));
        }
    }

    public EditOrder {
        Checks.matching(managerId, Checks.ID, EditRefusal.BAD_ID, "managerId");
        Checks.matching(targetId, Checks.ID, EditRefusal.BAD_ID, "targetId");
        Checks.present(basis, "basis");
        Checks.present(origin, "origin");
        if (operations == null || operations.isEmpty()) {
            throw new EditRefusedException(EditRefusal.NO_OPERATIONS, "operations");
        }
        if (operations.size() > MAX_OPERATIONS) {
            throw new EditRefusedException(EditRefusal.TOO_MANY_OPERATIONS, "operations");
        }
        operations.forEach(operation -> Checks.present(operation, "operations"));
        operations = List.copyOf(operations);
        checkAnchors(operations);
    }

    /** One digest per anchor; at most one comment per rule, and only on a rule a new rule is placed above. */
    private static void checkAnchors(List<EditOperation> operations) {
        Map<String, String> anchors = new HashMap<>();
        for (EditOperation operation : operations) {
            if (operation instanceof EditOperation.AddRule add) {
                String before = anchors.put(add.place().anchorUid(), add.place().anchorDigest());
                if (before != null && !before.equals(add.place().anchorDigest())) {
                    throw new EditRefusedException(EditRefusal.ANCHOR_DIGEST_CONFLICT, "anchorDigest");
                }
            }
        }
        Set<String> commented = new HashSet<>();
        for (EditOperation operation : operations) {
            if (operation instanceof EditOperation.SetComment comment) {
                if (!commented.add(comment.ruleUid())) {
                    throw new EditRefusedException(EditRefusal.SECOND_COMMENT, "ruleUid");
                }
                String digest = anchors.get(comment.ruleUid());
                if (digest == null) {
                    throw new EditRefusedException(EditRefusal.COMMENT_NOT_ON_ANCHOR, "ruleUid");
                }
                if (!digest.equals(comment.ruleDigest())) {
                    throw new EditRefusedException(EditRefusal.ANCHOR_DIGEST_CONFLICT, "ruleDigest");
                }
            }
        }
    }
}
