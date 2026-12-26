package com.securityexpert.nexus.ui2.service.device;

import static com.securityexpert.nexus.ui2.service.device.DeviceTable.col;
import static com.securityexpert.nexus.ui2.service.device.DeviceTable.row;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassCount;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Run;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;

/**
 * The tables of an F5 BIG-IP, from the stored read (F5_REGULAR_READ_CONTRACT_2026_12_25.md sections 6 and 7). Virtual
 * servers are {@code VS-} labels and pools {@code POOL-} pseudonyms for every viewer (names are not stored), addresses are
 * masked for the replay viewer, stored join keys are never returned. A part that was not read says so and is never a zero,
 * a "none" or an OK.
 */
final class F5DeviceTables {

    private static final String UNKNOWN = "UNKNOWN";
    private static final String NOT_READ = "not read";
    static final String NEVER = "TOPOLOGY_SOURCE_NOT_READ: this unit has not been read yet.";

    private final Snapshot snapshot;
    private final Map<Request, Outcome> outcomes;
    private final DeviceValues values;

    private F5DeviceTables(Snapshot snapshot, Map<Request, Outcome> outcomes, DeviceValues values) {
        this.snapshot = snapshot;
        this.outcomes = outcomes;
        this.values = values;
        snapshot.rows("ts_address").forEach(r -> values.register(r.get("address")));
        snapshot.rows("ts_route").forEach(r -> values.register(r.get("destination")));
    }

    /**
     * @param run      the newest ended run, or null when the unit was never read
     * @param outcomes that run's outcome per command
     * @param objects  that run's object count per command, where one was recorded
     * @param stored   the object count and age of the last complete answer per command
     */
    static List<DeviceTable> tables(Snapshot snapshot, Run run, Map<Request, Outcome> outcomes,
            Map<Request, Integer> objects, List<ClassCount> stored, DeviceValues values) {
        F5DeviceTables view = new F5DeviceTables(snapshot, outcomes, values);
        return List.of(view.readRows(run, objects, stored), view.limits(run, stored), view.virtualServers(),
                view.ownAddresses(), view.routes(), view.routeDomains(), view.translationPools(objects));
    }

    // ---- what the read returned ----------------------------------------------------------------------------------------

    private DeviceTable readRows(Run run, Map<Request, Integer> objects, List<ClassCount> stored) {
        List<DeviceTable.Column> columns = List.of(col("command", "Row"), col("part", "Part"),
                col("state", "Last run"), col("objects", "Objects"), col("read_at", "Data read at"),
                col("meaning", "What this means"));
        if (run == null) return DeviceTable.notRead("read_rows", "What the last read returned", columns, NEVER);
        Map<Request, ClassCount> complete = new HashMap<>();
        stored.forEach(count -> complete.put(count.request(), count));
        List<Supplier<Map<String, Object>>> rows = new ArrayList<>();
        for (Request request : Request.values()) {
            if (request.kind() != run.kind() || !request.data()) continue;
            Outcome outcome = outcomes.get(request);
            ClassCount held = complete.get(request);
            boolean countOnly = outcome == Outcome.PARSER_NOT_VALIDATED;
            Integer count = countOnly ? objects.get(request) : held == null ? null : held.objects();
            Instant at = countOnly ? run.finishedAt() : held == null ? null : held.readAt();
            rows.add(() -> row("command", request.name(), "part", TopologyDeviceTables.PARTS.get(request),
                    "state", outcomeWords(outcome),
                    "objects", count == null ? NOT_READ : count.toString(),
                    "read_at", at == null ? NOT_READ : at.toString(),
                    "meaning", meaning(outcome, held != null)));
        }
        return DeviceTable.of("read_rows", "What the last read returned", columns, run.finishedAt(), 0, null, rows);
    }

    static String outcomeWords(Outcome outcome) {
        if (outcome == null) return NOT_READ;
        return switch (outcome) {
            case OK -> "read";
            case NO_OBJECTS_RETURNED -> "no objects returned, not confirmed empty";
            case PARSER_NOT_VALIDATED -> "objects returned, parser not validated";
            case NOT_SENT -> "not sent";
            case DEVICE_ERROR -> "refused";
            case TIMEOUT -> "timed out";
            case TRUNCATED -> "over the size limit";
            case UNREADABLE -> "unreadable or not complete";
            case UNEXPECTED_CONTENT -> "discarded: a secret-shaped property";
            case HTTP_ERROR, INCONSISTENT -> DeviceValues.words(outcome.name());
        };
    }

    private static String meaning(Outcome outcome, boolean earlier) {
        if (outcome == Outcome.OK) return null;
        if (outcome == Outcome.NO_OBJECTS_RETURNED) {
            return "NO_OBJECTS_RETURNED: not confirmed empty" + (earlier ? "; earlier data kept" : "");
        }
        if (outcome == Outcome.PARSER_NOT_VALIDATED) {
            return "PARSER_NOT_VALIDATED: count only; members and source addresses UNKNOWN";
        }
        return earlier ? "earlier data kept, shown with its age" : "TOPOLOGY_SOURCE_NOT_READ";
    }

    // ---- what the read cannot tell -------------------------------------------------------------------------------------

    /** Section 7's caveats that hold for this unit, one row each. */
    private DeviceTable limits(Run run, List<ClassCount> stored) {
        List<DeviceTable.Column> columns = List.of(col("code", "Code"), col("meaning", "What this means"),
                col("affects", "Affects"));
        if (run == null) return DeviceTable.notRead("limits", "What this read cannot tell", columns, NEVER);
        List<Map<String, Object>> found = new ArrayList<>();
        found.add(row("code", "LB_PAIR_SYNC_NOT_READ",
                "meaning", "Unit identity, high-availability role and sync state are UNKNOWN; no command reads them.",
                "affects", "the whole unit"));
        Integer partitions = stored.stream().filter(c -> c.request() == Request.S2).map(ClassCount::objects)
                .filter(Objects::nonNull).findFirst().orElse(null);
        if (partitions == null || partitions != 1) {
            found.add(row("code", "TOPOLOGY_SOURCE_SCOPE_NOT_READ",
                    "meaning", "Other partitions may not be returned: something not found is not absent.",
                    "affects", partitions == null ? "partition count not read" : partitions + " partitions"));
        }
        List<Map<String, String>> servers = snapshot.rows("ts_virtual_server");
        add(found, "LB_CONTEXT_UNPROVEN", "The route domain could not be proven.",
                count(List.of("ts_virtual_server", "ts_address", "ts_route"), r -> r.get("td") == null), "stored entries");
        add(found, "LB_SOURCE_TRANSLATION_UNKNOWN",
                "The source address the unit uses towards the servers is UNKNOWN.",
                servers.stream().filter(r -> !"automap".equals(r.get("source_translation"))
                        && !"none".equals(r.get("source_translation"))).count(), "virtual servers");
        add(found, "LB_PROGRAMMABLE_LOGIC", "Rules or policies are attached: they may change where traffic goes.",
                servers.stream().filter(r -> "yes".equals(r.get("rules_present"))
                        || "yes".equals(r.get("policies_present"))).count(), "virtual servers");
        add(found, "PARSER_NOT_VALIDATED", "The virtual server names a pool whose members are not read: members UNKNOWN.",
                servers.stream().filter(r -> "yes".equals(r.get("pool_present"))).count(), "virtual servers");
        List<Supplier<Map<String, Object>>> rows = found.stream()
                .<Supplier<Map<String, Object>>>map(value -> () -> value).toList();
        return DeviceTable.of("limits", "What this read cannot tell", columns, run.finishedAt(), 0, null, rows);
    }

    private long count(List<String> tables, java.util.function.Predicate<Map<String, String>> match) {
        return tables.stream().flatMap(t -> snapshot.rows(t).stream()).filter(match).count();
    }

    private static void add(List<Map<String, Object>> found, String code, String meaning, long affected, String what) {
        if (affected > 0) found.add(row("code", code, "meaning", meaning, "affects", affected + " " + what));
    }

    // ---- the stored facts ----------------------------------------------------------------------------------------------

    private DeviceTable virtualServers() {
        Map<String, String> pools = new HashMap<>();
        snapshot.rows("ts_binding").forEach(r -> pools.put(r.get("server_key"), r.get("target_key")));
        return table("virtual_servers", "Virtual servers", List.of(col("name", "Virtual server"), col("kind", "Kind"),
                        col("address", "Address"), col("mask", "Mask"), col("port", "Port"), col("protocol", "Protocol"),
                        col("state", "Configured state"), col("source", "Source filter"), col("route_domain", "Route domain"),
                        col("vlans", "VLAN mode"), col("pool", "Pool"), col("translation", "Source translation"),
                        col("translate_address", "Translate address"), col("translate_port", "Translate port"),
                        col("logic", "Rules / policies")),
                List.of(Request.S7), rows("ts_virtual_server", Request.S7),
                r -> row("name", known(r.get("label")), "kind", known(r.get("kind")),
                        "address", address(r.get("address")), "mask", known(r.get("ip_mask")), "port", known(r.get("port")),
                        "protocol", known(r.get("service_type")), "state", state(r.get("enabled")),
                        "source", address(r.get("source_network")), "route_domain", known(r.get("td")),
                        "vlans", known(r.get("vlan_mode")),
                        "pool", pool(r.get("pool_present"), pools.get(r.get("server_key"))),
                        "translation", known(r.get("source_translation")),
                        "translate_address", yesNo(r.get("translate_address")),
                        "translate_port", yesNo(r.get("translate_port")),
                        "logic", "rules " + yesNo(r.get("rules_present")) + ", policies "
                                + yesNo(r.get("policies_present"))));
    }

    /** "none" only where the read said so; a pool is a pseudonym of its stored key, its members are not read. */
    private static String pool(String present, String key) {
        if ("no".equals(present)) return "none";
        if (!"yes".equals(present) || key == null) return UNKNOWN;
        return poolPseudonym(key) + " (members UNKNOWN)";
    }

    static String poolPseudonym(String key) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(("generic-device-pool:" + key).getBytes(StandardCharsets.UTF_8));
            return "POOL-" + HexFormat.of().formatHex(hash, 0, 6);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private DeviceTable ownAddresses() {
        return table("own_addresses", "Own addresses",
                List.of(col("address", "Address"), col("floating", "Floating"), col("route_domain", "Route domain")),
                List.of(Request.S4), rows("ts_address", Request.S4),
                r -> row("address", address(r.get("address")), "floating", yesNo(r.get("floating")),
                        "route_domain", known(r.get("td"))));
    }

    /** S5 and S6 are both shown, each with its grade; a disagreement is not resolved. */
    private DeviceTable routes() {
        List<Map<String, String>> items = new ArrayList<>(rows("ts_route", Request.S5));
        items.addAll(rows("ts_route", Request.S6));
        return table("routes", "Routes", List.of(col("destination", "Destination"), col("next_hop_kind", "Next-hop type"),
                        col("next_hop", "Next hop"), col("grade", "Source"), col("route_domain", "Route domain")),
                List.of(Request.S5, Request.S6), items,
                r -> row("destination", address(r.get("destination")), "next_hop_kind", nextHop(r.get("next_hop_kind")),
                        "next_hop", "IP".equals(r.get("next_hop_kind")) ? address(r.get("next_hop")) : null,
                        "grade", Request.S6.name().equals(r.get("request_id")) ? "device table" : "configured",
                        "route_domain", known(r.get("td"))));
    }

    private DeviceTable routeDomains() {
        return table("route_domains", "Route domains",
                List.of(col("id", "Route domain"), col("parent", "Parent"), col("strict", "Strict")),
                List.of(Request.S3), rows("ts_route_domain", Request.S3),
                r -> row("id", known(r.get("td")), "parent", r.get("parent_td"), "strict", yesNo(r.get("strict"))));
    }

    /** S9 and S10 have no validated parser yet: their count only, never an address list. */
    private DeviceTable translationPools(Map<Request, Integer> objects) {
        List<DeviceTable.Column> columns = List.of(col("address", "Source address"));
        List<String> notes = new ArrayList<>();
        for (Request request : List.of(Request.S9, Request.S10)) {
            String part = TopologyDeviceTables.PARTS.get(request);
            Outcome outcome = outcomes.get(request);
            if (outcome == Outcome.PARSER_NOT_VALIDATED) {
                Integer count = objects.get(request);
                notes.add("PARSER_NOT_VALIDATED: " + part + ", " + (count == null ? "objects" : count + " object(s)")
                        + " returned; source addresses UNKNOWN.");
            } else {
                notes.add("Not read: " + part + (outcome == null ? " (TOPOLOGY_SOURCE_NOT_READ)."
                        : " (" + outcomeWords(outcome) + ")."));
            }
        }
        return DeviceTable.notRead("translation_pools", "Address translation pools", columns, String.join(" ", notes));
    }

    // ---- shared --------------------------------------------------------------------------------------------------------

    private <T> DeviceTable table(String key, String title, List<DeviceTable.Column> columns, List<Request> own,
            List<T> items, Function<T, Map<String, Object>> toRow) {
        List<String> notes = new ArrayList<>();
        for (Request request : own) {
            String note = TopologyDeviceTables.note(snapshot, outcomes, request);
            if (note != null) {
                notes.add(snapshot.classes().containsKey(request) ? note : "TOPOLOGY_SOURCE_NOT_READ. " + note);
            }
        }
        String note = notes.isEmpty() ? null : String.join(" ", notes);
        Instant oldest = own.stream().map(snapshot.classes()::get).filter(Objects::nonNull)
                .map(c -> c.readAt()).min(Instant::compareTo).orElse(null);
        if (oldest == null) return DeviceTable.notRead(key, title, columns, note);
        List<Supplier<Map<String, Object>>> rows = items.stream()
                .<Supplier<Map<String, Object>>>map(item -> () -> toRow.apply(item)).toList();
        return DeviceTable.of(key, title, columns, oldest, 0, note, rows);
    }

    private List<Map<String, String>> rows(String table, Request request) {
        return snapshot.rows(table).stream().filter(r -> request.name().equals(r.get("request_id"))).toList();
    }

    private String address(String value) {
        return value == null ? UNKNOWN : values.address(value);
    }

    private static String known(String value) {
        return value == null || "unknown".equals(value) ? UNKNOWN : value;
    }

    private static String yesNo(String value) {
        return "yes".equals(value) || "no".equals(value) ? value : UNKNOWN;
    }

    private static String state(String enabled) {
        return "yes".equals(enabled) ? "enabled" : "no".equals(enabled) ? "disabled" : UNKNOWN;
    }

    private static String nextHop(String kind) {
        return switch (kind == null ? "" : kind) {
            case "IP" -> "address";
            case "INTERFACE" -> "interface";
            case "DISCARD" -> "discard";
            case "POOL" -> "pool";
            default -> UNKNOWN;
        };
    }

    /** The hold on refused logins of the unit's credential reference (contract 4.3); null while none is set. One refused unit alone sets none. */
    static Map<String, Object> hold(boolean held) {
        if (!held) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", "F5_CREDENTIAL_HOLD");
        out.put("reason", "Logins with the account of this unit were refused, so scheduled reads and bulk runs do not use it.");
        out.put("how_cleared", "A security administrator starts one unit by itself; a login that succeeds clears the hold. "
                + "The account is shared: another refusal counts against it.");
        return out;
    }
}
