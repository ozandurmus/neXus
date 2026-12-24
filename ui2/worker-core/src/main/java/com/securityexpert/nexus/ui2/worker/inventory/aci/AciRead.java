package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.util.List;
import java.util.Set;

/**
 * One APIC class read across its pages. Only a {@link #usable()} read carries objects: a read that is not complete is never used
 * in part (TS design 2.6).
 *
 * @param classesNotSeen the {@code rsp-subtree-class} classes of the literal that no object of the answer carried: "not seen",
 *                       never "does not exist"
 */
public record AciRead<T>(State state, List<T> objects, Set<String> classesNotSeen) {

    public enum State {
        /** Every object the answers count was read. */
        COMPLETE,
        /** Answered with zero objects; the consumer must not read this as "none" where the contract says so (vzAny, M-A1). */
        EMPTY,
        /** Fewer objects than {@code totalCount}: a page is missing. */
        INCOMPLETE,
        /** The total changed between pages, a {@code dn} came twice, or more objects than the total. */
        INCONSISTENT,
        /** More than 200 pages. */
        TRUNCATED,
        /** APIC answered with an {@code error} object; its text is not kept. */
        ERROR_ANSWER,
        NOT_JSON,
        /** JSON, but not the answer shape (no {@code imdata}, no readable {@code totalCount}, a wrong element). */
        MALFORMED,
        /** Over the size, depth or count limit. */
        OVER_LIMIT,
        /** A class the literal does not name. */
        UNEXPECTED_CONTENT,
        /** A secret-shaped property name anywhere in the answer. */
        SECRET_SHAPED
    }

    public AciRead {
        objects = List.copyOf(objects);
        classesNotSeen = Set.copyOf(classesNotSeen);
    }

    public boolean usable() { return state == State.COMPLETE || state == State.EMPTY; }
}
