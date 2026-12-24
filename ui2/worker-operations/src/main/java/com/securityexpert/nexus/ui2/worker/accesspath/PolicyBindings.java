package com.securityexpert.nexus.ui2.worker.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;

/**
 * Which firewalls, and which of their virtual systems, Overwatch binds to each collected policy: the targets of the stored
 * snapshot and, for Check Point, the {@code policy_target_binding} rows (V185). Management intent only; no claim that the
 * policy is installed. Lives for one run.
 */
final class PolicyBindings {

    /**
     * {@code deviceId}: an enrolled device, or an opaque reference for a target that is none; {@code context} '' = no virtual
     * system; {@code name}: the target's name in the snapshot, '' for a stored binding. Two targets are the same by device and
     * context; the name only finds a target in the Tufin list.
     */
    record Target(String deviceId, String context, String name) {
        @Override
        public boolean equals(Object other) {
            return other instanceof Target t && deviceId.equals(t.deviceId) && context.equals(t.context);
        }

        @Override
        public int hashCode() {
            return Objects.hash(deviceId, context);
        }

        @Override
        public String toString() {
            return "Target[" + context + "]";
        }
    }

    /**
     * {@code vendor}: {@code CP}, {@code PAN}, {@code ASA} or {@code FGT}; {@code container}: the management domain or
     * device group; {@code allFirewalls}: the installation target is "All".
     */
    record Policy(String id, String vendor, String name, String container, List<Target> targets, boolean allFirewalls) {
    }

    static final PolicyBindings NONE = new PolicyBindings(List::of, id -> List.of());

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final Supplier<List<String>> metadata;
    private final Function<String, List<PolicyCollectionRepository.TargetBinding>> bindings;
    private List<Policy> read;

    /** {@code metadata}: the metadata document of every stored snapshot; {@code bindings}: the rows of one package. */
    PolicyBindings(Supplier<List<String>> metadata,
            Function<String, List<PolicyCollectionRepository.TargetBinding>> bindings) {
        this.metadata = Objects.requireNonNull(metadata, "metadata");
        this.bindings = Objects.requireNonNull(bindings, "bindings");
    }

    List<Policy> policies() {
        if (read == null) {
            List<Policy> out = new ArrayList<>();
            for (String document : metadata.get()) {
                JsonNode node;
                try {
                    node = MAPPER.readTree(document);
                } catch (IOException unreadable) {
                    throw new IllegalStateException("TUFIN_RULE_QUERY_POLICY_METADATA_UNREADABLE");
                }
                List<Target> targets = new ArrayList<>();
                boolean all = false;
                for (JsonNode target : node.path("targets")) {
                    String context = target.path("context").asText("");
                    // The collector's one entry for "installation targets: all" (CheckPointPolicyCollector).
                    if (context.isEmpty() && "ALL".equals(target.path("name").asText(""))) all = true;
                    else targets.add(new Target(target.path("deviceId").asText(""), context, target.path("name").asText("")));
                }
                out.add(new Policy(node.path("id").asText(""), node.path("vendor").asText(""), node.path("name").asText(""),
                        node.path("containerName").asText(""), targets, all));
            }
            read = out;
        }
        return read;
    }

    /** The snapshot's targets and the stored bindings of one policy, each pair of device and context once. */
    Set<Target> targets(Policy policy) {
        Set<Target> out = new LinkedHashSet<>(policy.targets());
        if ("CP".equals(policy.vendor())) {
            bindings.apply(policy.id()).forEach(b -> out.add(new Target(b.deviceId(), b.context(), "")));
        }
        return out;
    }
}
