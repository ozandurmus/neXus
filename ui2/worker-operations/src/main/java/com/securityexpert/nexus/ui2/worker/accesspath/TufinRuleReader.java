package com.securityexpert.nexus.ui2.worker.accesspath;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine.Failure;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData;
import com.securityexpert.nexus.ui2.worker.accesspath.TufinPathClient.Listing;

/**
 * The device list, the whole rule, object and service lists of a device and, for a Cisco ASA, the access lists its interface
 * list names. A list is read page by page, up to
 * {@link #PARALLEL} pages at once, until a page holds fewer than {@value TufinPathClient#PAGE_ROWS} rows. Anything that could
 * leave it short (a page that keeps failing, fewer rows than the server's own total, a server that repeats a page, more than
 * the bound) is a {@link Failure}: a part is never passed on as the whole. Each element is reduced to the fields the queries
 * read as its page arrives; no answer is kept.
 */
final class TufinRuleReader {

    static final int PARALLEL = 3;
    static final int MAX_RULES = 100_000;
    static final int MAX_OBJECTS = 200_000;

    private final TufinPathClient client;

    TufinRuleReader(TufinPathClient client) {
        this.client = client;
    }

    List<TufinDevice> devices() throws Failure, InterruptedException {
        JsonNode root = client.readPage(TufinPathClient.DEVICES);
        List<TufinDevice> out = new ArrayList<>();
        for (JsonNode d : list(listNode(root, "devices"), "device")) {
            String id = text(d, "id");
            String name = text(d, "name");
            if (id == null || name == null || !TufinPathClient.isId(id)) continue;
            out.add(new TufinDevice(id, name, text(d, "vendor"), text(d, "model"), text(d, "virtual_type"), text(d, "domain_name"),
                    text(d, "parent_id"), text(d, "installed_policy"), text(d, "ip")));
        }
        if (out.isEmpty()) throw new Failure("DEVICE_LIST_EMPTY", false);
        return out;
    }

    List<PolicyData.Rule> rules(String deviceId) throws Failure, InterruptedException {
        List<PolicyData.Rule> out = new ArrayList<>();
        pages(deviceId, Listing.RULES, MAX_RULES, node -> out.add(rule(node)));
        return out;
    }

    List<PolicyData.NetworkObject> networkObjects(String deviceId) throws Failure, InterruptedException {
        List<PolicyData.NetworkObject> out = new ArrayList<>();
        pages(deviceId, Listing.NETWORK_OBJECTS, MAX_OBJECTS, o -> out.add(new PolicyData.NetworkObject(text(o, "id"),
                text(o, "uid"), text(o, "name"), text(o, "display_name"), text(o, "type"), text(o, "class_name"), text(o, "ip"),
                text(o, "netmask"), text(o, "first_ip"), text(o, "last_ip"), refs(o, "member", List.of()),
                refs(o, "exclusion", List.of()))));
        return out;
    }

    List<PolicyData.ServiceObject> serviceObjects(String deviceId) throws Failure, InterruptedException {
        List<PolicyData.ServiceObject> out = new ArrayList<>();
        pages(deviceId, Listing.SERVICES, MAX_OBJECTS, o -> out.add(new PolicyData.ServiceObject(text(o, "id"), text(o, "uid"),
                text(o, "name"), text(o, "display_name"), text(o, "type"), text(o, "class_name"), text(o, "protocol"),
                text(o, "min"), text(o, "max"), flag(o, "negate"), refs(o, "member", List.of()))));
        return out;
    }

    /** One interface as far as its access list goes; {@code direction} is the server's own word. */
    record InterfaceAcl(String name, String aclName, String direction, boolean global) {
    }

    /** The interface list, asked in one request; these four fields are read and nothing else is kept. */
    List<InterfaceAcl> interfaces(String deviceId) throws Failure, InterruptedException {
        JsonNode node = listNode(client.readPage(TufinPathClient.interfaces(deviceId)), "interfaces");
        List<InterfaceAcl> out = new ArrayList<>();
        for (JsonNode i : elements(node.isArray() ? node : node.get("interface"))) {
            out.add(new InterfaceAcl(text(i, "name"), text(i, "acl_name"), text(i, "direction"), flag(i, "global")));
        }
        return out;
    }

    // ------------------------------------------------------------------ paging

    private record Page(List<JsonNode> rows, Integer total) {
    }

    private Page page(String deviceId, Listing listing, int number) throws Failure, InterruptedException {
        JsonNode root = client.readPage(TufinPathClient.page(deviceId, listing, number * TufinPathClient.PAGE_ROWS));
        JsonNode node = listNode(root, listing.list);
        String total = node.isObject() ? text(node, "total") : null;
        return new Page(list(node, listing.item),
                total != null && total.matches("[0-9]{1,9}") ? Integer.valueOf(total) : null);
    }

    private void pages(String deviceId, Listing listing, int bound, Consumer<JsonNode> row)
            throws Failure, InterruptedException {
        Page first = page(deviceId, listing, 0);
        String firstId = first.rows().isEmpty() ? null : text(first.rows().get(0), "id");
        first.rows().forEach(row);
        int read = first.rows().size();
        boolean more = read >= TufinPathClient.PAGE_ROWS;
        if (more) {
            try (ExecutorService pool = Executors.newFixedThreadPool(PARALLEL)) {
                for (int next = 1; more; next += PARALLEL) {
                    List<Future<Page>> batch = new ArrayList<>();
                    for (int i = 0; i < PARALLEL; i++) {
                        int number = next + i;
                        batch.add(pool.submit(() -> page(deviceId, listing, number)));
                    }
                    for (Future<Page> future : batch) {
                        Page page = await(pool, future);
                        // A row behind a short page, or page 0 again, means the pages do not add up to the list.
                        if (!more && !page.rows().isEmpty()) throw new Failure("PAGING_UNRELIABLE", false);
                        if (firstId != null && !page.rows().isEmpty() && firstId.equals(text(page.rows().get(0), "id"))) {
                            throw new Failure("PAGING_UNRELIABLE", false);
                        }
                        page.rows().forEach(row);
                        read += page.rows().size();
                        if (page.rows().size() < TufinPathClient.PAGE_ROWS) more = false;
                        if (read > bound) throw new Failure("LIST_TOO_LARGE", false);
                    }
                }
            }
        }
        if (first.total() != null && read < first.total()) throw new Failure("LIST_INCOMPLETE", false);
    }

    private static Page await(ExecutorService pool, Future<Page> future) throws Failure, InterruptedException {
        try {
            return future.get();
        } catch (ExecutionException failed) {
            pool.shutdownNow();
            if (failed.getCause() instanceof Failure failure) throw failure;
            if (failed.getCause() instanceof InterruptedException interrupted) throw interrupted;
            throw new IllegalStateException("TUFIN_LIST_FAILED");
        } catch (InterruptedException interrupted) {
            pool.shutdownNow();
            throw interrupted;
        }
    }

    // ------------------------------------------------------------------ one rule

    private static PolicyData.Rule rule(JsonNode r) {
        List<PolicyData.Binding> bindings = new ArrayList<>();
        for (JsonNode b : elements(r.get("binding"))) {
            JsonNode policy = b.path("policy");
            JsonNode acl = b.path("acl");
            JsonNode interfaces = acl.path("interfaces");
            List<String> names = new ArrayList<>();
            for (JsonNode i : elements(interfaces.has("interface") ? interfaces.get("interface") : interfaces)) {
                String name = i.isTextual() ? i.asText() : text(i, "name");
                if (name != null && !name.isBlank()) names.add(name);
            }
            bindings.add(new PolicyData.Binding(text(policy, "name"), text(b, "sub_policy_name"), text(acl, "name"),
                    flag(acl, "global"), names, text(b, "direction"), text(b, "display_name")));
        }
        return new PolicyData.Rule(text(r, "id"), text(r, "uid"), text(r, "rule_number"), text(r, "name"), text(r, "comment"),
                text(r, "action"), flag(r, "disabled"), text(r, "rule_type"), bindings, strings(r, "src_zone"),
                strings(r, "dst_zone"), refs(r, "src_network", null), flag(r, "src_networks_negated"),
                refs(r, "dst_network", null), flag(r, "dest_networks_negated"), refs(r, "dst_service", null),
                flag(r, "dest_services_negated"), refs(r, "application", List.of()), refs(r, "url_category", List.of()),
                refs(r, "users", List.of()));
    }

    // ------------------------------------------------------------------ JSON

    /** The list element of an answer; an empty list is also written as an empty text. */
    private static JsonNode listNode(JsonNode root, String name) throws Failure {
        JsonNode node = root.get(name);
        if (node == null || !(node.isObject() || node.isArray() || node.isTextual() && node.asText().isEmpty())) {
            throw new Failure("ANSWER_UNREADABLE", false);
        }
        return node;
    }

    private static List<JsonNode> list(JsonNode parent, String field) {
        return elements(parent.get(field));
    }

    /** A list, also when the server writes a single element without brackets. */
    private static List<JsonNode> elements(JsonNode node) {
        if (node == null || node.isNull() || node.isTextual() && node.asText().isEmpty()) return List.of();
        if (!node.isArray()) return List.of(node);
        List<JsonNode> out = new ArrayList<>();
        node.forEach(out::add);
        return out;
    }

    private static List<PolicyData.Ref> refs(JsonNode parent, String field, List<PolicyData.Ref> absent) {
        if (!parent.has(field)) return absent;
        List<PolicyData.Ref> out = new ArrayList<>();
        for (JsonNode node : elements(parent.get(field))) {
            if (node.isTextual()) {
                out.add(new PolicyData.Ref(null, null, node.asText()));
            } else if (node.isObject()) {
                String name = text(node, "display_name");
                if (name == null || name.isEmpty()) name = text(node, "name");
                out.add(new PolicyData.Ref(text(node, "id"), text(node, "uid"), name));
            }
        }
        return out;
    }

    private static List<String> strings(JsonNode parent, String field) {
        List<String> out = new ArrayList<>();
        for (JsonNode node : elements(parent.get(field))) {
            String value = node.isObject() ? text(node, "name") : node.asText();
            if (value != null && !value.isBlank()) out.add(value);
        }
        return out;
    }

    private static String text(JsonNode parent, String field) {
        JsonNode node = parent == null ? null : parent.get(field);
        return node == null || node.isNull() || node.isContainerNode() ? null : node.asText();
    }

    private static boolean flag(JsonNode parent, String field) {
        return "true".equalsIgnoreCase(text(parent, field));
    }
}
