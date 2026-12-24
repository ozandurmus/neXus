package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.label.PolicyLabelMatchRepository;
import com.securityexpert.nexus.ui2.service.label.LabelService;
import java.util.*;
import java.util.function.Function;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * The label filter of Policy &gt; Insights, the risky-rules table, the object search across containers and the reports
 * (PO 2026-12-23): the {@code labels=} parameter, read
 * the same way as the label filter of the lists ({@code labelModel.ts}). Its values are label ids and {@code none.<groupId>}
 * ("no label of this group"). A policy matches by its own APPROVED labels only: what a firewall it is installed on carries
 * is only a suggestion on the policy until a person approves it.
 *
 * <p>The names and the set of labels in use come from the answer the label routes give the same caller
 * ({@link LabelService#approved}), so a masked caller reads here what it reads there. A value that names no label or group in
 * use is refused: an answer is never unfiltered while it looks filtered.</p>
 */
@Service
public class PolicyLabelFilter {
    /** One value on the wire: a label id, or {@code none.} and a group id (V420: ids are 36 characters). */
    static final Pattern VALUE = Pattern.compile("(?:none\\.)?[0-9a-fA-F-]{36}");
    static final int MAX_VALUES = 100;
    private static final String NONE = "none.";
    public static final String UNKNOWN_LABEL = "UNKNOWN_LABEL";
    public static final String UNKNOWN_LABEL_MESSAGE =
        "A chosen label does not exist or was removed. Nothing is shown for this filter; clear the label filter and choose again.";

    /** A value of the filter names no label or group in use. */
    public static final class UnknownLabel extends RuntimeException {
        UnknownLabel() { super(UNKNOWN_LABEL); }
    }

    /** The matching read, as a seam for tests: (policy ids, label ids, "not labelled" group ids) to the ids that pass. */
    interface Matching {
        Set<String> matching(Collection<String> policyIds, Collection<String> labelIds, Collection<String> unlabelledGroupIds);
    }

    /** A chosen, checked filter. */
    public static final class Chosen {
        private final List<String> values, labelIds, unlabelledGroupIds;
        private final String words;
        private final Matching matching, deviceMatching;

        private Chosen(List<String> values, List<String> labelIds, List<String> unlabelledGroupIds, String words, Matching matching,
                Matching deviceMatching) {
            this.deviceMatching = deviceMatching;
            this.values = values;
            this.labelIds = labelIds;
            this.unlabelledGroupIds = unlabelledGroupIds;
            this.words = words;
            this.matching = matching;
        }

        /** The values as chosen, once each: echoed so that a screen knows its answer is the filtered one. */
        public List<String> values() { return values; }

        /** The filter in words, by group: what an export names in its header. Names are those the caller may see. */
        public String words() { return words; }

        /** The members of {@code policyIds} that pass the filter. */
        public Set<String> matching(Collection<String> policyIds) {
            return matching.matching(policyIds, labelIds, unlabelledGroupIds);
        }

        /** The members of {@code deviceIds} that pass the filter by their own approved labels: the same rule, over firewalls. */
        public Set<String> matchingDevices(Collection<String> deviceIds) {
            return deviceMatching.matching(deviceIds, labelIds, unlabelledGroupIds);
        }
    }

    private final Function<Boolean, Map<String, Object>> catalog;
    private final Matching matching, deviceMatching;

    @Autowired
    public PolicyLabelFilter(LabelService labels, TransactionBoundary transactions) {
        this(labels::approved, new PolicyLabelMatchRepository(transactions)::matching,
            new PolicyLabelMatchRepository(transactions)::matchingDevices);
    }

    /** For tests of the policy reads: no firewall passes. */
    PolicyLabelFilter(Function<Boolean, Map<String, Object>> catalog, Matching matching) {
        this(catalog, matching, (ids, labelIds, groupIds) -> Set.of());
    }

    private PolicyLabelFilter(Function<Boolean, Map<String, Object>> catalog, Matching matching, Matching deviceMatching) {
        this.catalog = Objects.requireNonNull(catalog, "catalog");
        this.matching = Objects.requireNonNull(matching, "matching");
        this.deviceMatching = Objects.requireNonNull(deviceMatching, "deviceMatching");
    }

    /** A filter over the given reads, for tests outside this package. Synthetic data only. */
    public static PolicyLabelFilter over(Function<Boolean, Map<String, Object>> catalog,
            java.util.function.BiFunction<Collection<String>, Collection<String>, Set<String>> policies,
            java.util.function.BiFunction<Collection<String>, Collection<String>, Set<String>> devices) {
        return new PolicyLabelFilter(catalog, (ids, labelIds, groupIds) -> policies.apply(ids, labelIds),
            (ids, labelIds, groupIds) -> devices.apply(ids, labelIds));
    }

    /**
     * Empty when the parameter chooses nothing: the caller then answers exactly as without labels.
     *
     * @throws UnknownLabel when a value names no label or group in use, or there are more than {@link #MAX_VALUES}
     */
    public Optional<Chosen> choose(String raw, boolean masked) {
        if (raw == null || raw.isEmpty()) return Optional.empty();
        List<String> values = Arrays.stream(raw.split(",")).filter(value -> !value.isEmpty()).distinct().toList();
        if (values.isEmpty()) return Optional.empty();
        if (values.size() > MAX_VALUES || values.stream().anyMatch(value -> !VALUE.matcher(value).matches())) throw new UnknownLabel();

        Set<String> remaining = new LinkedHashSet<>(values);
        List<String> labelIds = new ArrayList<>(), groupIds = new ArrayList<>(), words = new ArrayList<>();
        for (Object item : list(catalog.apply(masked).get("groups"))) {
            Map<?, ?> group = (Map<?, ?>) item;
            List<String> names = new ArrayList<>();
            for (Object one : list(group.get("labels"))) {
                Map<?, ?> label = (Map<?, ?>) one;
                if (remaining.remove(String.valueOf(label.get("id")))) {
                    labelIds.add(String.valueOf(label.get("id")));
                    names.add(String.valueOf(label.get("name")));
                }
            }
            if (remaining.remove(NONE + group.get("id"))) {
                groupIds.add(String.valueOf(group.get("id")));
                names.add("not labelled");
            }
            if (!names.isEmpty()) words.add(group.get("name") + ": " + String.join(" or ", names));
        }
        if (!remaining.isEmpty()) throw new UnknownLabel();
        return Optional.of(new Chosen(values, List.copyOf(labelIds), List.copyOf(groupIds), String.join("; ", words), matching, deviceMatching));
    }

    private static List<?> list(Object value) {
        return value instanceof List<?> list ? list : List.of();
    }
}
