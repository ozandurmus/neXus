package com.securityexpert.nexus.ui2.worker.accesspath;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEngine.Failure;
import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.accesspath.PathAnswer;
import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.worker.accesspath.TufinPathClient.Kind;

/**
 * The full rules and group members behind the rules of a path answer, read from SecureTrack and kept for one run. What was
 * measured against the server on 2026-12-23 and is relied on here:
 * <ul>
 *   <li>A rule lives on the management domain or device group, not on the gateway: the {@code parent_id} chain is walked until
 *       the rule search finds the uid. The device's own {@code rules?uid=} filter answers empty for rules that exist.</li>
 *   <li>The object lookup by id can answer empty for objects that exist: the object is then searched by name and matched by
 *       uid, else by its exact name.</li>
 * </ul>
 * A rule or object that could not be read is reported as such and never guessed. Ids and uids stay opaque; two uids are the
 * same when they differ only in braces or letter case, as the server writes them in both forms.
 */
final class TufinRuleDetails {

    interface Reader {
        JsonNode read(String request) throws Failure, InterruptedException;
    }

    private interface Work<T, R> {
        R run(T item) throws Failure, InterruptedException;
    }

    static final int PARALLEL = 3;
    /** Objects kept for one run; what would pass it stays unread. */
    static final int MAX_OBJECTS = 50_000;

    private static final Set<String> ROLES = Set.of("identity_role", "access_role");
    private static final Set<String> PORTED = Set.of("6", "17", "132");

    private record RuleKey(String device, String uid) {
    }

    private record FullRule(String owner, JsonNode rule) {
    }

    private record ObjectKey(String owner, Kind kind, String id) {
    }

    private record Ref(ObjectKey key, String name, String uid) {
    }

    private final Reader reader;
    private Map<String, String> parents;
    /** Empty: the whole chain answered and none of it knows the uid. */
    private final Map<RuleKey, Optional<FullRule>> rules = new HashMap<>();
    /** Empty: asked by id and by name, and the server does not give the object. */
    private final Map<ObjectKey, Optional<JsonNode>> objects = new HashMap<>();

    TufinRuleDetails(Reader reader) {
        this.reader = reader;
    }

    RuleDetails of(PathAnswer answer) throws Failure, InterruptedException {
        Map<RuleKey, String> wanted = new LinkedHashMap<>();
        for (PathAnswer.Device device : answer.devices()) {
            if (!"mgmt".equals(device.type()) || !TufinPathClient.isId(device.id())) continue;
            for (PathAnswer.RuleList list : device.ruleLists()) {
                for (PathAnswer.Rule rule : list.rules()) {
                    // A rule with users is left out by the evaluation whatever its detail says.
                    if (!uid(rule.uid()).isEmpty() && AccessPathEvaluator.isAll(rule.users())) {
                        wanted.put(new RuleKey(device.id(), uid(rule.uid())), bare(rule.uid()));
                    }
                }
            }
        }
        if (!wanted.isEmpty()) {
            readDevices();
            readRules(wanted);
            readObjects(wanted.keySet());
        }
        Map<RuleKey, RuleDetails.Detail> built = new HashMap<>();
        for (RuleKey key : wanted.keySet()) {
            built.put(key, rules.getOrDefault(key, Optional.empty()).map(this::detail).orElseGet(RuleDetails.Detail::notRead));
        }
        return (device, rule) -> Optional.of(device.id() == null ? RuleDetails.Detail.notRead()
                : built.getOrDefault(new RuleKey(device.id(), uid(rule.uid())), RuleDetails.Detail.notRead()));
    }

    // ------------------------------------------------------------------ reading

    /** Null: not read. A failure that stops the run is thrown. */
    private JsonNode tryRead(String request) throws Failure, InterruptedException {
        try {
            return reader.read(request);
        } catch (Failure failure) {
            if (failure.stopsRun()) throw failure;
            return null;
        }
    }

    private void readDevices() throws Failure, InterruptedException {
        if (parents != null) return;
        JsonNode body = tryRead(TufinPathClient.DEVICES);
        if (body == null) return;
        Map<String, String> read = new HashMap<>();
        for (JsonNode device : list(body.path("devices"), "device")) {
            String id = text(device, "id");
            if (id != null) read.put(id, text(device, "parent_id"));
        }
        // An empty list is no device list; it is asked again for the next pair.
        if (!read.isEmpty()) parents = read;
    }

    private List<String> chain(String deviceId) {
        Set<String> out = new LinkedHashSet<>();
        for (String id = deviceId; parents != null && id != null && parents.containsKey(id) && out.add(id); id = parents.get(id)) {
            if (!TufinPathClient.isId(id)) {
                out.remove(id);
                break;
            }
        }
        return new ArrayList<>(out);
    }

    private record Searched(Optional<FullRule> rule, boolean complete) {
    }

    private void readRules(Map<RuleKey, String> wanted) throws Failure, InterruptedException {
        List<RuleKey> missing = wanted.keySet().stream().filter(k -> !rules.containsKey(k)).toList();
        Map<RuleKey, Searched> found = parallel(missing, key -> {
            boolean complete = true;
            List<String> owners = chain(key.device());
            String written = wanted.get(key);
            for (String owner : owners) {
                if (written.length() > 80) break;
                JsonNode body = tryRead(TufinPathClient.ruleSearch(owner, written));
                if (body == null) {
                    complete = false;
                    continue;
                }
                for (JsonNode rule : list(body.path("rules"), "rule")) {
                    if (key.uid().equals(uid(text(rule, "uid")))) {
                        return new Searched(Optional.of(new FullRule(owner, rule)), true);
                    }
                }
            }
            return new Searched(Optional.empty(), complete && !owners.isEmpty());
        });
        // A lookup that failed is not remembered: the next pair asks again.
        found.forEach((key, searched) -> {
            if (searched.rule().isPresent() || searched.complete()) rules.put(key, searched.rule());
        });
    }

    private static final List<Map.Entry<String, Kind>> SIDES = List.of(Map.entry("src_network", Kind.NETWORK_OBJECTS),
            Map.entry("dst_network", Kind.NETWORK_OBJECTS), Map.entry("dst_service", Kind.SERVICES));

    /** Reads the objects of the wanted rules and, level by level, the members of their groups. */
    private void readObjects(Collection<RuleKey> wanted) throws Failure, InterruptedException {
        Map<ObjectKey, Ref> level = new LinkedHashMap<>();
        for (RuleKey key : wanted) {
            Optional<FullRule> full = rules.getOrDefault(key, Optional.empty());
            if (full.isEmpty()) continue;
            for (Map.Entry<String, Kind> side : SIDES) {
                for (JsonNode node : list(full.get().rule(), side.getKey())) add(level, ref(full.get().owner(), side.getValue(), node));
            }
        }
        Set<ObjectKey> seen = new HashSet<>();
        while (!level.isEmpty()) {
            seen.addAll(level.keySet());
            readLevel(level);
            Map<ObjectKey, Ref> next = new LinkedHashMap<>();
            for (ObjectKey key : level.keySet()) {
                for (JsonNode node : list(objects.getOrDefault(key, Optional.empty()).orElse(null), "member")) {
                    Ref member = ref(key.owner(), key.kind(), node);
                    if (member.key() != null && !seen.contains(member.key())) add(next, member);
                }
            }
            // Members of an object read for an earlier pair are followed too, so that a failed member is asked again.
            level = next;
        }
    }

    private static void add(Map<ObjectKey, Ref> level, Ref ref) {
        if (ref.key() != null && !isAnything(ref.name())) level.putIfAbsent(ref.key(), ref);
    }

    private void readLevel(Map<ObjectKey, Ref> level) throws Failure, InterruptedException {
        Map<Map.Entry<String, Kind>, List<String>> byOwner = new LinkedHashMap<>();
        level.keySet().stream().filter(k -> !objects.containsKey(k)).limit(Math.max(0, MAX_OBJECTS - objects.size()))
                .forEach(k -> byOwner.computeIfAbsent(Map.entry(k.owner(), k.kind()), x -> new ArrayList<>()).add(k.id()));
        List<Map.Entry<Map.Entry<String, Kind>, List<String>>> batches = new ArrayList<>();
        byOwner.forEach((owner, ids) -> {
            for (int i = 0; i < ids.size(); i += TufinPathClient.IDS_PER_REQUEST) {
                batches.add(Map.entry(owner, ids.subList(i, Math.min(ids.size(), i + TufinPathClient.IDS_PER_REQUEST))));
            }
        });
        Map<Map.Entry<Map.Entry<String, Kind>, List<String>>, Optional<JsonNode>> answers = parallel(batches,
                batch -> Optional.ofNullable(tryRead(TufinPathClient.objects(batch.getKey().getKey(), batch.getKey().getValue(),
                        batch.getValue()))));
        answers.forEach((batch, answer) -> {
            Kind kind = batch.getKey().getValue();
            for (JsonNode object : list(answer.map(a -> a.path(kind.list)).orElse(null), kind.item)) {
                String id = text(object, "id");
                if (id != null && batch.getValue().contains(id)) {
                    objects.put(new ObjectKey(batch.getKey().getKey(), kind, id), Optional.of(object));
                }
            }
        });
        List<Ref> byName = level.values().stream()
                .filter(r -> !objects.containsKey(r.key()) && !r.name().isBlank() && r.name().length() <= 255)
                .limit(Math.max(0, MAX_OBJECTS - objects.size())).toList();
        Map<Ref, Optional<Optional<JsonNode>>> named = parallel(byName, ref -> {
            Kind kind = ref.key().kind();
            JsonNode body = tryRead(TufinPathClient.objectsByName(ref.key().owner(), kind, ref.name()));
            return body == null ? Optional.empty() : Optional.of(match(ref, list(body.path(kind.list), kind.item)));
        });
        named.forEach((ref, answer) -> answer.ifPresent(object -> objects.put(ref.key(), object)));
    }

    /** By uid, else the one object of exactly this name; several of one name are not told apart, so none is taken. */
    private static Optional<JsonNode> match(Ref ref, List<JsonNode> found) {
        if (!uid(ref.uid()).isEmpty()) {
            for (JsonNode object : found) {
                if (uid(ref.uid()).equals(uid(text(object, "uid")))) return Optional.of(object);
            }
        }
        List<JsonNode> same = found.stream().filter(o -> ref.name().equals(name(o))).toList();
        return same.size() == 1 ? Optional.of(same.get(0)) : Optional.empty();
    }

    private <T, R> Map<T, R> parallel(List<T> items, Work<T, R> work) throws Failure, InterruptedException {
        Map<T, R> out = new LinkedHashMap<>();
        if (items.isEmpty()) return out;
        try (ExecutorService pool = Executors.newFixedThreadPool(PARALLEL)) {
            List<Future<R>> futures = items.stream().map(item -> pool.submit(() -> work.run(item))).toList();
            for (int i = 0; i < items.size(); i++) {
                try {
                    out.put(items.get(i), futures.get(i).get());
                } catch (ExecutionException failed) {
                    pool.shutdownNow();
                    if (failed.getCause() instanceof Failure failure) throw failure;
                    if (failed.getCause() instanceof InterruptedException interrupted) throw interrupted;
                    throw new IllegalStateException("ACCESS_PATH_DETAIL_FAILED");
                } catch (InterruptedException interrupted) {
                    pool.shutdownNow();
                    throw interrupted;
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ building one rule

    /** The leaves of one side of one rule. */
    private static final class Side {
        private final List<RuleDetails.Member> members = new ArrayList<>();
        private int total;
        private int budget;
        private boolean unread;
        private boolean role;

        private Side(int budget) {
            this.budget = budget;
        }

        private void add(String group, String member, String value, List<String> path) {
            total++;
            if (budget > 0) {
                budget--;
                members.add(new RuleDetails.Member(group, member, value, path));
            }
        }

        private RuleDetails.Members result() {
            return new RuleDetails.Members(total, members);
        }
    }

    private RuleDetails.Detail detail(FullRule full) {
        JsonNode rule = full.rule();
        // A rule without its lists cannot be checked for user roles.
        if (!rule.has("src_network") || !rule.has("dst_network")) return RuleDetails.Detail.notRead();
        // The cap is for the whole rule; services are few and go first.
        Side services = side(full.owner(), Kind.SERVICES, rule, "dst_service", RuleDetails.MEMBER_CAP);
        Side sources = side(full.owner(), Kind.NETWORK_OBJECTS, rule, "src_network", services.budget);
        Side destinations = side(full.owner(), Kind.NETWORK_OBJECTS, rule, "dst_network", sources.budget);
        boolean unread = services.unread || sources.unread || destinations.unread;
        return new RuleDetails.Detail(text(rule, "rule_number"), text(rule, "id"), flag(rule, "src_networks_negated"),
                flag(rule, "dest_networks_negated"), flag(rule, "dest_services_negated"), sources.result(), destinations.result(),
                services.result(), sources.role || destinations.role,
                unread ? RuleDetails.Unreadable.OBJECT_NOT_READ : null);
    }

    private Side side(String owner, Kind kind, JsonNode rule, String field, int budget) {
        Side side = new Side(budget);
        for (JsonNode node : list(rule, field)) {
            Ref ref = ref(owner, kind, node);
            JsonNode object = ref.key() == null ? null : objects.getOrDefault(ref.key(), Optional.empty()).orElse(null);
            walk(side, ref, object != null && isGroup(object) ? ref.name() : "", List.of(), new HashSet<>());
        }
        return side;
    }

    /** A group is opened once below each name of the rule, so a cycle ends and a shared group is not counted twice. */
    private void walk(Side side, Ref ref, String group, List<String> path, Set<String> opened) {
        if (isAnything(ref.name())) {
            side.add(group, ref.name(), "", path);
            return;
        }
        JsonNode object = ref.key() == null ? null : objects.getOrDefault(ref.key(), Optional.empty()).orElse(null);
        if (object == null) {
            side.unread = true;
            side.add(group, ref.name(), null, path);
            return;
        }
        String className = text(object, "class_name");
        if (className != null && ROLES.contains(className.toLowerCase(Locale.ROOT))) side.role = true;
        String name = name(object).isEmpty() ? ref.name() : name(object);
        if (!isGroup(object)) {
            side.add(group, name, value(object), path);
            return;
        }
        if (!opened.add(ref.key().id())) return;
        List<String> below = new ArrayList<>(path);
        below.add(name);
        for (JsonNode member : list(object, "member")) walk(side, ref(ref.key().owner(), ref.key().kind(), member), group, below, opened);
    }

    private static boolean isGroup(JsonNode object) {
        return object.has("member") || "group".equalsIgnoreCase(text(object, "type"));
    }

    /** The address, network, range or port of an object; empty when it has none. */
    private static String value(JsonNode object) {
        String type = text(object, "type");
        String ip = text(object, "ip");
        if ("host".equals(type)) return ip == null ? "" : ip;
        if ("subnet".equals(type) && ip != null) {
            Integer length = ip.contains(":") ? null : prefix(text(object, "netmask"));
            return length == null ? ip : ip + "/" + length;
        }
        if ("range".equals(type)) {
            String first = text(object, "first_ip");
            String last = text(object, "last_ip");
            return first == null || last == null ? "" : first + " - " + last;
        }
        String min = text(object, "min");
        if (min != null) {
            String protocol = text(object, "protocol");
            String word = "6".equals(protocol) ? "tcp" : "17".equals(protocol) ? "udp" : protocol == null ? "" : protocol;
            String max = text(object, "max");
            return (word.isEmpty() ? "" : word + " ") + min + (max == null || max.equals(min) ? "" : "-" + max);
        }
        // A service of a protocol that has no ports (ESP, AH, GRE; ICMP as a whole). TCP, UDP or SCTP without a port
        // is not taken to mean every port, so it stays undefined.
        String protocol = text(object, "protocol");
        if (ip == null && protocol != null && protocol.matches("[0-9]{1,3}") && !PORTED.contains(protocol)) return "ip " + protocol;
        return "";
    }

    private static Integer prefix(String netmask) {
        if (netmask == null) return null;
        if (netmask.matches("[0-9]{1,2}")) return Integer.parseInt(netmask);
        String[] parts = netmask.split("\\.");
        if (parts.length != 4) return null;
        int bits = 0;
        for (String part : parts) {
            if (!part.matches("[0-9]{1,3}") || Integer.parseInt(part) > 255) return null;
            bits += Integer.bitCount(Integer.parseInt(part));
        }
        return bits;
    }

    // ------------------------------------------------------------------ JSON

    private static Ref ref(String owner, Kind kind, JsonNode node) {
        String id = text(node, "id");
        return new Ref(TufinPathClient.isId(id) ? new ObjectKey(owner, kind, id) : null, name(node), text(node, "uid"));
    }

    private static boolean isAnything(String name) {
        return !name.isEmpty() && AccessPathEvaluator.isAll(List.of(name));
    }

    /** A list, also when the server writes a single element without brackets. */
    private static List<JsonNode> list(JsonNode parent, String field) {
        JsonNode node = parent == null ? null : parent.get(field);
        if (node == null || node.isNull()) return List.of();
        if (!node.isArray()) return node.isObject() ? List.of(node) : List.of();
        List<JsonNode> out = new ArrayList<>();
        node.forEach(out::add);
        return out;
    }

    private static String text(JsonNode parent, String field) {
        JsonNode node = parent.get(field);
        return node == null || node.isNull() || node.isContainerNode() ? null : node.asText();
    }

    private static String name(JsonNode node) {
        String shown = text(node, "display_name");
        if (shown == null || shown.isEmpty()) shown = text(node, "name");
        return shown == null ? "" : shown;
    }

    private static boolean flag(JsonNode parent, String field) {
        return "true".equalsIgnoreCase(text(parent, field));
    }

    private static String bare(String uid) {
        if (uid == null) return "";
        String out = uid.strip();
        if (out.startsWith("{")) out = out.substring(1);
        return out.endsWith("}") ? out.substring(0, out.length() - 1) : out;
    }

    private static String uid(String uid) {
        return bare(uid).toLowerCase(Locale.ROOT);
    }
}
