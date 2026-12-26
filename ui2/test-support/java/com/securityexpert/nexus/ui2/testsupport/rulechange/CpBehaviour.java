package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.util.ArrayList;
import java.util.List;

/**
 * What nobody has measured on a real Check Point manager yet. The simulator has no default: a test says which answer it
 * wants, and a client is tested against every one ({@link #everyVariant}).
 *
 * @param comment            what the manager does with a comment longer than {@code commentLength}
 * @param commentLength      the longest comment; not used with {@link Comment#ANY_LENGTH}
 * @param logoutWithChanges  what a logout does with a session that still has unpublished changes
 */
public record CpBehaviour(Comment comment, int commentLength, LogoutWithChanges logoutWithChanges) {

    public enum Comment {
        ANY_LENGTH, LONGER_REFUSED, LONGER_CUT
    }

    public enum LogoutWithChanges {
        SESSION_AND_LOCKS_STAY, CHANGES_ARE_DISCARDED
    }

    public static List<CpBehaviour> everyVariant(int commentLength) {
        List<CpBehaviour> all = new ArrayList<>();
        for (Comment comment : Comment.values()) {
            for (LogoutWithChanges logout : LogoutWithChanges.values()) {
                all.add(new CpBehaviour(comment, commentLength, logout));
            }
        }
        return all;
    }
}
