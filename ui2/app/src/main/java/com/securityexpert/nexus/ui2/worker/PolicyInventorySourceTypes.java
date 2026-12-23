package com.securityexpert.nexus.ui2.worker;

import java.io.IOException;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.SourceTypes;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;

/**
 * The object type of a name in the stored Check Point object inventory of the management domain that holds a firewall: how the
 * access path report recognises an access role, never by a name prefix. The firewall is matched by its exact gateway object
 * name. A firewall in no inventory, a name that inventory does not hold, and two domains that disagree all give no type. Reads
 * only the database, keeps names and types only, and lives for one run.
 */
final class PolicyInventorySourceTypes implements SourceTypes {

    private static final String GATEWAYS = "gateways-and-servers";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private record Domain(String source, String domain) {
    }

    private final PolicyCollectionRepository policies;
    private Map<String, Set<Domain>> domainsByGateway;
    private final Map<Domain, Map<String, String>> types = new HashMap<>();

    PolicyInventorySourceTypes(PolicyCollectionRepository policies) {
        this.policies = policies;
    }

    @Override
    public synchronized Optional<String> typeOf(String firewall, String objectName) {
        Set<String> found = new LinkedHashSet<>();
        for (Domain domain : gateways().getOrDefault(firewall, Set.of())) {
            String type = types.computeIfAbsent(domain, this::read).get(objectName);
            if (type != null) found.add(type);
        }
        return found.size() == 1 && !found.contains("") ? Optional.of(found.iterator().next()) : Optional.empty();
    }

    private Map<String, Set<Domain>> gateways() {
        if (domainsByGateway == null) {
            Map<String, Set<Domain>> out = new HashMap<>();
            for (var ref : policies.resolvedInventories(GATEWAYS, Instant.EPOCH)) {
                Domain domain = new Domain(ref.sourceId(), ref.domainRef());
                Map<String, String> names = new HashMap<>();
                try {
                    policies.readInventory(ref.sourceId(), ref.domainRef(), GATEWAYS, document -> collect(document.document(), names));
                } catch (RuntimeException unreadable) {
                    continue;
                }
                names.keySet().forEach(name -> out.computeIfAbsent(name, n -> new LinkedHashSet<>()).add(domain));
            }
            domainsByGateway = out;
        }
        return domainsByGateway;
    }

    private Map<String, String> read(Domain domain) {
        Map<String, String> names = new HashMap<>();
        try {
            policies.readInventories(domain.source(), domain.domain(), document -> collect(document.document(), names));
        } catch (RuntimeException unreadable) {
            // A partly read domain proves nothing: every name of it stays unverified.
            return Map.of();
        }
        return names;
    }

    /** Streams one inventory document's {@code objects} into name to native type; two types for one name become "". */
    static void collect(java.io.Reader document, Map<String, String> names) {
        try (var parser = MAPPER.createParser(document)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) throw new IllegalStateException("POLICY_INVENTORY_INVALID");
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                boolean objects = "objects".equals(parser.currentName());
                if (parser.nextToken() == JsonToken.START_ARRAY && objects) {
                    while (parser.nextToken() == JsonToken.START_OBJECT) {
                        JsonNode item = parser.readValueAsTree();
                        String name = item.path("name").asText("");
                        String type = item.path("type").asText("");
                        if (!name.isEmpty() && !type.isEmpty()) names.merge(name, type, (a, b) -> a.equals(b) ? a : "");
                    }
                } else {
                    parser.skipChildren();
                }
            }
        } catch (IOException invalid) {
            throw new IllegalStateException("POLICY_INVENTORY_INVALID");
        }
    }

    /** A fresh lookup per run, so a new collection is used by the next run. */
    static java.util.function.Supplier<SourceTypes> perRun(PolicyCollectionRepository policies) {
        return () -> new PolicyInventorySourceTypes(policies);
    }
}
