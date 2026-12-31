package com.securityexpert.nexus.ui2.service.change;

import java.util.List;

/**
 * What merging the rules of one finding would write, as {@link MergeCompiler} computed it from stored data. Nothing in it was
 * read from a manager now and nothing in it is sent; a merge job keeps it as its plan. It holds object names and addresses as the policy has them: a
 * caller that shows it has to mask it.
 *
 * @param objectsCollectedAt the oldest stored object list of the policy's own domain that was read; null when there is none
 * @param rule               the merged rule; null when the old rules cannot be merged at all, which {@code refusals} says
 * @param oldRules           the rules that would be disabled, in policy order
 * @param notWider           whether the merged rule is proven to allow nothing that no old rule allows
 * @param nothingLost        whether it is proven to allow everything the old rules allow
 */
record MergePlan(String policyCollectedAt, String objectsCollectedAt, State state, Merged rule, List<OldRule> oldRules,
        Place place, EditPlan.Proof notWider, EditPlan.Proof nothingLost, List<EditPlan.Notice> warnings,
        List<EditPlan.Notice> refusals) {

    MergePlan {
        oldRules = List.copyOf(oldRules);
        warnings = List.copyOf(warnings);
        refusals = List.copyOf(refusals);
    }

    /** PROVEN: both proofs hold and the place is safe. CANNOT_TELL: nothing speaks against it, but not all is proven. */
    enum State {
        PROVEN, CANNOT_TELL, REFUSED
    }

    record Merged(String name, String comment, String action, List<String> track, List<String> installOn,
            List<Entry> source, List<Entry> destination, List<Entry> service) {
        Merged {
            track = List.copyOf(track);
            installOn = List.copyOf(installOn);
            source = List.copyOf(source);
            destination = List.copyOf(destination);
            service = List.copyOf(service);
        }
    }

    /** One existing object. {@code uid} is null when no stored object list holds it, {@code value} when it has no single one. */
    record Entry(String name, String type, String value, String uid) {
    }

    /** An old rule and what happens to it: it stays and is disabled. */
    record OldRule(String uid, Integer number, String name, String comment, List<Entry> source, List<Entry> destination,
            List<Entry> service, String after) {
        OldRule {
            source = List.copyOf(source);
            destination = List.copyOf(destination);
            service = List.copyOf(service);
        }
    }

    enum PlaceState {
        SAFE, UNSAFE, CANNOT_TELL
    }

    /**
     * Directly above the first old rule.
     *
     * @param rulesBetween how many rules that are not disabled stand between the first and the last old rule
     * @param inTheWay     those of them that make the place unsafe or undecided
     * @param betweenUids  the UIDs of all of them, in policy order
     */
    record Place(String anchorUid, Integer number, String name, String layer, PlaceState state, int rulesBetween,
            List<InTheWay> inTheWay, List<String> betweenUids) {
        Place {
            inTheWay = List.copyOf(inTheWay);
            betweenUids = List.copyOf(betweenUids);
        }
    }

    record InTheWay(String uid, Integer number, String name, String action, PlaceState state, String reason) {
    }
}
