package com.securityexpert.nexus.ui2.persistence.label;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Labels for firewalls and policies (V420, PO 2026-12-23): groups, labels and the assignment of a label to a device or a
 * policy. A label is an operator's classification, never evidence and never an identity or authorization input. A group or
 * label is retired, never deleted, and its assignments are ended with it.
 */
public interface LabelRepository {

    String WRITE_ACTION = "estate_label_write";
    String ASSIGN_ACTION = "estate_label_assign";
    String SUGGEST_ACTION = "estate_label_suggest";

    String DEVICE = "DEVICE";
    String POLICY = "POLICY";
    /**
     * An IPAM network (V425); its suggestions come from the network's zone, role and environment values and are stored in
     * {@code ipam_network_label}, not in the V420 assignment table.
     */
    String NETWORK = "NETWORK";
    String SUGGESTED = "SUGGESTED";
    String APPROVED = "APPROVED";
    String REJECTED = "REJECTED";
    String NAME_SUGGESTION = "NAME_SUGGESTION";
    String OPERATOR = "OPERATOR";
    String NETWORK_VALUE = "NETWORK_VALUE";
    /**
     * A firewall's suggestion from the IPAM networks it is directly connected to (V430, stored in the {@code origin}
     * column); its reason kind is {@link #CONNECTED_NETWORK}. The reason itself is derived from stored data when read.
     */
    String NETWORK_SUGGESTION = "NETWORK_SUGGESTION";
    String CONNECTED_NETWORK = "CONNECTED_NETWORK";
    /** The reason kinds of a suggestion that comes from a network's values: its source is {@link #NETWORK_VALUE}. */
    String NETWORK_REASON_PREFIX = "NETWORK_";

    record Group(String id, String name, int position, String seedKey, boolean retired) {
    }

    /** {@code nameParts}: the lower-case name parts that make Overwatch suggest the label. */
    record Label(String id, String groupId, String name, int position, String seedKey, List<String> nameParts,
            boolean retired) {
        public Label {
            nameParts = List.copyOf(nameParts);
        }
    }

    /** One live (not ended) assignment. */
    record Assignment(String id, String labelId, String targetKind, String targetId, String state, String source,
            String reasonKind, String matchedPart) {
    }

    /** A derived suggestion to store. */
    record Suggestion(String labelId, String targetKind, String targetId, String reasonKind, String matchedPart) {
    }

    /** A person's decision: {@code state} is APPROVED or REJECTED. */
    record Decision(String labelId, String targetKind, String targetId, String state) {
    }

    /** Every group, retired ones included, in display order. */
    List<Group> groups();

    /** Every label, retired ones included, in display order. */
    List<Label> labels();

    /** The live (not ended) assignments of firewalls and policies; networks are read with {@link #networkAssignments()}. */
    List<Assignment> assignments();

    /** The live (not ended) assignments of networks. */
    List<Assignment> networkAssignments();

    /** The live assignments of these networks only (one page of the list). */
    List<Assignment> networkAssignments(List<String> networkIds);

    /** How many networks carry each label (approved). */
    Map<String, Integer> networkApprovedCounts();

    /**
     * Decides the undecided suggestions of these networks, of one label or (null) of every label, in one transaction.
     * {@code state} is APPROVED or REJECTED. Returns the number of assignments changed.
     */
    int decideNetworkSuggestions(String actor, List<String> networkIds, String labelId, String state);

    /** Appended after the last group. A second live group of the same name (any case) violates the unique index. */
    String createGroup(String actor, String name);

    boolean renameGroup(String actor, String groupId, String name);

    /** Retires the group, its live labels and their assignments, all with one timestamp. */
    boolean retireGroup(String actor, String groupId);

    /** Brings back the group with exactly the labels and assignments its retirement ended. */
    boolean restoreGroup(String actor, String groupId);

    void reorderGroups(String actor, List<String> groupIds);

    /** Appended after the group's last label; empty when the group is unknown or retired. */
    Optional<String> createLabel(String actor, String groupId, String name, List<String> nameParts);

    boolean updateLabel(String actor, String labelId, String name, List<String> nameParts);

    boolean retireLabel(String actor, String labelId);

    /** False when the label is not retired, or its group still is. */
    boolean restoreLabel(String actor, String labelId);

    void reorderLabels(String actor, String groupId, List<String> labelIds);

    /**
     * Stores a person's decisions in one transaction. An approved suggestion keeps its source and reason; a label a person
     * adds (or re-adds after a rejection) is OPERATOR. A rejected or removed label stays as a REJECTED row, so the
     * suggestion does not come back.
     */
    void decide(String actor, List<Decision> decisions);

    /**
     * Stores new suggestions and drops live ones that are no longer derived. A pair that already has a row is left alone,
     * so a rejected suggestion never comes back.
     */
    void reconcile(String actor, List<Suggestion> added, List<String> staleAssignmentIds);
}
