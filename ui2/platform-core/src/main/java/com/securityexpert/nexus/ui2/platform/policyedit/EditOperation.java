package com.securityexpert.nexus.ui2.platform.policyedit;

import java.time.LocalDate;
import java.util.List;
import java.util.Optional;

/** One operation of an order. */
public sealed interface EditOperation {

    enum Kind {
        ADD_RULE, SET_COMMENT;

        public static Kind of(String word) {
            return Checks.word(Kind.class, word);
        }
    }

    enum CommentKind {
        LABEL;

        public static CommentKind of(String word) {
            return Checks.word(CommentKind.class, word);
        }
    }

    Kind kind();

    /** A new rule directly above the anchor, with its three cells and an optional end date. */
    record AddRule(Place place, List<CellTerm> source, List<CellTerm> destination, List<CellTerm> service,
            Optional<LocalDate> end) implements EditOperation {
        public AddRule {
            Checks.present(place, "place");
            source = cell(source, "source", false);
            destination = cell(destination, "destination", false);
            service = cell(service, "service", true);
            Checks.present(end, "end");
        }

        @Override
        public Kind kind() {
            return Kind.ADD_RULE;
        }

        private static List<CellTerm> cell(List<CellTerm> terms, String name, boolean isService) {
            if (terms == null || terms.isEmpty()) {
                throw new EditRefusedException(EditRefusal.EMPTY_CELL, name);
            }
            for (CellTerm term : terms) {
                Checks.present(term, name);
                if (term instanceof CellTerm.Same) {
                    if (terms.size() > 1) {
                        throw new EditRefusedException(EditRefusal.SAME_NOT_ALONE, name);
                    }
                } else if (term instanceof CellTerm.Port != isService) {
                    throw new EditRefusedException(EditRefusal.TERM_IN_WRONG_CELL, name);
                }
            }
            return List.copyOf(terms);
        }
    }

    /** A label at the end of the comment of an existing rule. {@code labelKey} names a label of the settings. */
    record SetComment(String ruleUid, String ruleDigest, CommentKind commentKind, String labelKey)
            implements EditOperation {
        public SetComment {
            Checks.matching(ruleUid, Checks.ID, EditRefusal.BAD_ID, "ruleUid");
            Checks.matching(ruleDigest, Checks.DIGEST, EditRefusal.BAD_DIGEST, "ruleDigest");
            Checks.present(commentKind, "commentKind");
            Checks.matching(labelKey, Checks.LABEL, EditRefusal.BAD_LABEL, "labelKey");
        }

        @Override
        public Kind kind() {
            return Kind.SET_COMMENT;
        }
    }
}
