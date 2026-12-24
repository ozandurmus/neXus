package com.securityexpert.nexus.ui2.service.ipam;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Assigned;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Attributes;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.BlockKey;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Filter;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.ImportRow;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Mapping;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Network;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Assignment;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Group;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Label;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Suggestion;

/**
 * The bank's IPAM network list (PO 2026-12-23): the CSV import (dry run, then commit), the list with server-side filters and
 * pages, a person's zone, role and environment values, and the label suggestions that follow from them.
 *
 * <p>A network row is an operator classification: never evidence, never an identity or authorization input, and nothing here
 * places an address in a Zone Matrix zone. Log lines and refusals carry counts and closed words, never a value of the file.
 * With {@code masked} true (aiview) a row has no block, VLAN, description, view or IPAM detail, and a value outside the
 * known IPAM words is shown as {@code Other}.</p>
 */
public final class IpamNetworkService {

    public static final int MAX_PAGE = 500;
    public static final int MAX_IDS = 5000;
    public static final int MAX_VALUE = 64;
    public static final int MAX_MAPPING_VALUE = 30;
    public static final int MAX_MAPPING_ENTRIES = 500;
    public static final String OTHER = "Other";

    private static final Logger LOG = LoggerFactory.getLogger(IpamNetworkService.class);
    /** The IPAM's own vocabulary; anything else is operator or bank text and is not shown to aiview. */
    private static final Set<String> KNOWN_WORDS = Set.of("intranet", "extranet", "dmz", "public", "atm", "sube", "3rdparty",
            "interface net", "client", "app/web", "pos", "db", "management", "app", "lbvirt", "mf", "web", "node", "nat",
            "production", "test", "odm");

    /** An answer that is not 200: {@code body} always carries {@code error} and {@code message}. */
    public static final class Refusal extends RuntimeException {
        private final int status;
        private final transient Map<String, Object> body;

        Refusal(int status, String code, String message, Map<String, Object> extra) {
            super(code);
            this.status = status;
            this.body = new LinkedHashMap<>();
            this.body.put("error", code);
            this.body.put("message", message);
            this.body.putAll(extra);
        }

        public int status() {
            return status;
        }

        public Map<String, Object> body() {
            return body;
        }
    }

    /** Either named rows or everything the filter matches. Filter keys: see {@link #filter}. */
    public record Selection(List<String> ids, Map<String, String> filter) {
    }

    public record MappingInput(String attribute, String value, String labelId) {
    }

    private final IpamNetworkRepository networks;
    private final LabelRepository labels;
    private final Function<String, String> actorName;
    private final Clock clock;

    /** {@code actorName}: the display name of a stored actor fingerprint, or the fingerprint itself. */
    public IpamNetworkService(IpamNetworkRepository networks, LabelRepository labels, Function<String, String> actorName,
            Clock clock) {
        this.networks = Objects.requireNonNull(networks, "networks");
        this.labels = Objects.requireNonNull(labels, "labels");
        this.actorName = Objects.requireNonNull(actorName, "actorName");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    // ------------------------------------------------------------------------------------------------ import

    /** The dry run: what an import of this file would do, as counts only. Nothing is written. */
    public Map<String, Object> preview(byte[] file) {
        IpamCsv.Parsed parsed = parse(file);
        Map<String, Object> body = summary(file, parsed, networks.all(), rules());
        body.put("committed", false);
        return body;
    }

    /** The commit step: the same file as the dry run answered for (its digest), written and then re-derived. */
    public Map<String, Object> commit(String actor, byte[] file, String reviewedSha256) {
        if (reviewedSha256 == null || !reviewedSha256.equals(sha256(file))) {
            throw new Refusal(409, "FILE_NOT_REVIEWED", "Run the dry run on this exact file and send its fileSha256.", Map.of());
        }
        IpamCsv.Parsed parsed = parse(file);
        if (parsed.rows().isEmpty()) {
            throw new Refusal(422, "NO_VALID_ROW", "The file holds no valid network row; nothing was changed.",
                    Map.of("rows", parsed.dataRows(), "refusedByReason", parsed.refusedByReason()));
        }
        Map<String, Object> body = summary(file, parsed, networks.all(), rules());
        networks.apply(actor, IpamNetworkRepository.SOURCE_CSV, clock.instant(), parsed.rows(), parsed.alsoSeen());
        Map<String, Object> derived = derive(actor);
        body.put("committed", true);
        body.putAll(derived);
        LOG.info("ipam_import rows={} accepted={} refused={} new={} changed={} missing={}", parsed.dataRows(), parsed.rows().size(),
                parsed.refused(), body.get("new"), body.get("changed"), body.get("missing"));
        return body;
    }

    private static IpamCsv.Parsed parse(byte[] file) {
        try {
            return IpamCsv.parse(file);
        } catch (IpamCsv.Rejected rejected) {
            throw new Refusal("FILE_TOO_LARGE".equals(rejected.code()) ? 413 : 422, rejected.code(), rejected.getMessage(), Map.of());
        }
    }

    private Map<String, Object> summary(byte[] file, IpamCsv.Parsed parsed, List<Network> stored, IpamRules rules) {
        Map<BlockKey, Network> existing = new LinkedHashMap<>();
        stored.forEach(network -> existing.put(new BlockKey(network.row().view(), network.row().block()), network));
        Set<BlockKey> inFile = new LinkedHashSet<>(parsed.alsoSeen());
        Set<String> views = new LinkedHashSet<>();
        int added = 0;
        int changed = 0;
        int unchanged = 0;
        int returned = 0;
        int conflicts = 0;
        int suggestions = 0;
        Map<Field, Integer> needsDecision = new LinkedHashMap<>();
        for (Field field : Field.values()) {
            needsDecision.put(field, 0);
        }
        for (ImportRow row : parsed.rows()) {
            BlockKey key = new BlockKey(row.view(), row.block());
            inFile.add(key);
            views.add(row.view());
            Network before = existing.get(key);
            if (before == null) {
                added++;
            } else {
                if (before.row().equals(row)) {
                    unchanged++;
                } else {
                    changed++;
                }
                if (before.missingSince() != null) {
                    returned++;
                }
            }
            String zone = effective(before == null ? null : before.zone(), IpamRules.ipamZone(row.attributes().zone()));
            String role = effective(before == null ? null : before.role(), row.attributes().role());
            String environment = effective(before == null ? null : before.environment(), row.attributes().environment());
            count(needsDecision, rules, zone, role, environment);
            if (rules.conflict(row.comment(), zone, role, environment) != null) {
                conflicts++;
            }
            suggestions += rules.suggestions("", zone, role, environment).size();
        }
        long missing = stored.stream().filter(n -> n.missingSince() == null && views.contains(n.row().view())
                && !inFile.contains(new BlockKey(n.row().view(), n.row().block()))).count();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("fileSha256", sha256(file));
        body.put("rows", parsed.dataRows());
        body.put("accepted", parsed.rows().size());
        body.put("refused", parsed.refused());
        body.put("refusedByReason", parsed.refusedByReason());
        body.put("unknownColumns", parsed.unknownColumns());
        body.put("views", views.size());
        body.put("new", added);
        body.put("changed", changed);
        body.put("unchanged", unchanged);
        body.put("returned", returned);
        body.put("missing", missing);
        body.put("needsDecision", words(needsDecision));
        body.put("conflicts", conflicts);
        body.put("suggestions", suggestions);
        return body;
    }

    private static String effective(Assigned assigned, String ipam) {
        return assigned != null && assigned.value() != null ? assigned.value() : ipam;
    }

    private static void count(Map<Field, Integer> needsDecision, IpamRules rules, String zone, String role, String environment) {
        if (rules.needsDecision(Field.ZONE, zone)) {
            needsDecision.merge(Field.ZONE, 1, Integer::sum);
        }
        if (rules.needsDecision(Field.ROLE, role)) {
            needsDecision.merge(Field.ROLE, 1, Integer::sum);
        }
        if (rules.needsDecision(Field.ENVIRONMENT, environment)) {
            needsDecision.merge(Field.ENVIRONMENT, 1, Integer::sum);
        }
    }

    private static Map<String, Integer> words(Map<Field, Integer> counts) {
        Map<String, Integer> out = new LinkedHashMap<>();
        counts.forEach((field, n) -> out.put(field.column(), n));
        return out;
    }

    /**
     * Brings the derived facts up to date with the stored values: the comment conflicts, new label suggestions, and the
     * undecided suggestions the values no longer give. A decided assignment is never touched.
     */
    private Map<String, Object> derive(String actor) {
        IpamRules rules = rules();
        List<Network> all = networks.all();
        Map<String, String> conflicts = new LinkedHashMap<>();
        Map<String, Suggestion> derived = new LinkedHashMap<>();
        for (Network n : all) {
            String conflict = rules.conflict(n.row().comment(), n.effectiveZone(), n.effectiveRole(), n.effectiveEnvironment());
            if (!Objects.equals(conflict, n.conflict())) {
                conflicts.put(n.id(), conflict);
            }
            rules.suggestions(n.id(), n.effectiveZone(), n.effectiveRole(), n.effectiveEnvironment())
                    .forEach(s -> derived.put(s.labelId() + '\n' + s.targetId(), s));
        }
        networks.storeConflicts(actor, conflicts);
        List<Assignment> existing = labels.networkAssignments();
        Set<String> known = existing.stream().map(a -> a.labelId() + '\n' + a.targetId()).collect(Collectors.toSet());
        List<Suggestion> added = derived.entrySet().stream().filter(e -> !known.contains(e.getKey())).map(Map.Entry::getValue).toList();
        List<String> stale = existing.stream().filter(a -> a.state().equals(LabelRepository.SUGGESTED)
                && !derived.containsKey(a.labelId() + '\n' + a.targetId())).map(Assignment::id).toList();
        labels.reconcile(actor, added, stale);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("suggestionsAdded", added.size());
        out.put("suggestionsWithdrawn", stale.size());
        return out;
    }

    private IpamRules rules() {
        return new IpamRules(networks.mapping(), activeLabelIds());
    }

    private Set<String> activeLabelIds() {
        Set<String> groups = labels.groups().stream().filter(g -> !g.retired()).map(Group::id).collect(Collectors.toSet());
        return labels.labels().stream().filter(l -> !l.retired() && groups.contains(l.groupId())).map(Label::id)
                .collect(Collectors.toSet());
    }

    // ------------------------------------------------------------------------------------------------ list

    /** One page of the filtered list with the values of each column and the totals. */
    public Map<String, Object> list(Map<String, String> filterInput, int page, int size, boolean canManage, boolean masked) {
        Filter filter = filter(filterInput, masked);
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE));
        int pageNumber = Math.max(0, Math.min(page, IpamCsv.MAX_ROWS));
        IpamNetworkRepository.Page result = networks.page(filter, pageNumber * pageSize, pageSize);
        IpamNetworkRepository.Facets facets = networks.facets();
        IpamRules rules = rules();
        Set<String> active = activeLabelIds();
        List<String> ids = result.rows().stream().map(Network::id).toList();
        Map<String, List<Assignment>> byNetwork = ids.isEmpty() ? Map.of() : labels.networkAssignments(ids).stream()
                .filter(a -> active.contains(a.labelId()) && !a.state().equals(LabelRepository.REJECTED))
                .collect(Collectors.groupingBy(Assignment::targetId));
        Map<String, String> names = new LinkedHashMap<>();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("total", result.total());
        body.put("page", pageNumber);
        body.put("size", pageSize);
        body.put("rows", result.rows().stream()
                .map(n -> row(n, byNetwork.getOrDefault(n.id(), List.of()), masked, names)).toList());
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("zone", facet(facets.zones(), masked));
        values.put("role", facet(facets.roles(), masked));
        values.put("environment", facet(facets.environments(), masked));
        values.put("state", facet(facets.states(), false));
        body.put("values", values);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("all", facets.total());
        Map<String, Integer> needsDecision = new LinkedHashMap<>();
        needsDecision.put("zone", undecided(facets.zones(), rules, Field.ZONE));
        needsDecision.put("role", undecided(facets.roles(), rules, Field.ROLE));
        needsDecision.put("environment", undecided(facets.environments(), rules, Field.ENVIRONMENT));
        counts.put("needsDecision", needsDecision);
        counts.put("conflicts", facets.conflicts());
        counts.put("missing", facets.states().getOrDefault(IpamNetworkRepository.MISSING, 0));
        body.put("counts", counts);
        body.put("lastImportAt", facets.lastImportAt() == null ? null : facets.lastImportAt().toString());
        body.put("canManage", canManage && !masked);
        body.put("masked", masked);
        return body;
    }

    private static int undecided(Map<String, Integer> values, IpamRules rules, Field field) {
        return values.entrySet().stream().filter(e -> rules.needsDecision(field, e.getKey())).mapToInt(Map.Entry::getValue).sum();
    }

    private static List<Map<String, Object>> facet(Map<String, Integer> values, boolean masked) {
        Map<String, Integer> shown = new LinkedHashMap<>();
        values.forEach((value, n) -> shown.merge(shownValue(value, masked), n, Integer::sum));
        return shown.entrySet().stream().map(e -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("value", e.getKey());
            entry.put("count", e.getValue());
            return entry;
        }).toList();
    }

    /** For aiview a value outside the known IPAM words is operator or bank text and reads {@link #OTHER}. */
    public static String shownValue(String value, boolean masked) {
        return !masked || value == null || KNOWN_WORDS.contains(value.toLowerCase(Locale.ROOT)) ? value : OTHER;
    }

    private Map<String, Object> row(Network n, List<Assignment> assigned, boolean masked, Map<String, String> names) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", n.id());
        if (!masked) {
            row.put("block", n.row().block());
            row.put("vlan", n.row().vlan());
            row.put("description", n.row().comment());
        }
        row.put("zone", shownValue(n.effectiveZone(), masked));
        row.put("role", shownValue(n.effectiveRole(), masked));
        row.put("environment", shownValue(n.effectiveEnvironment(), masked));
        row.put("state", n.state());
        row.put("conflict", n.conflict() != null);
        row.put("labels", assigned.stream().map(a -> {
            Map<String, Object> label = new LinkedHashMap<>();
            label.put("labelId", a.labelId());
            label.put("state", a.state());
            label.put("reason", a.reasonKind());
            return label;
        }).toList());
        if (masked) {
            return row;
        }
        row.put("view", n.row().view());
        row.put("source", n.source());
        row.put("importedAt", n.importedAt().toString());
        row.put("missingSince", n.missingSince() == null ? null : n.missingSince().toString());
        row.put("conflicts", n.conflict() == null ? List.of() : List.of(n.conflict().split(",")));
        Attributes a = n.row().attributes();
        Map<String, Object> ipam = new LinkedHashMap<>();
        ipam.put("zone", a.zone());
        ipam.put("role", a.role());
        ipam.put("environment", a.environment());
        ipam.put("ipType", a.ipType());
        ipam.put("lbRole", a.lbRole());
        ipam.put("company", a.company());
        ipam.put("location", a.location());
        ipam.put("node", a.node());
        ipam.put("applicationOrigin", a.applicationOrigin());
        ipam.put("internalDependencyStatus", a.dependencyStatus());
        ipam.put("disabled", n.row().disabled());
        row.put("ipam", ipam);
        Map<String, Object> byPerson = new LinkedHashMap<>();
        person(byPerson, "zone", n.zone(), names);
        person(byPerson, "role", n.role(), names);
        person(byPerson, "environment", n.environment(), names);
        row.put("assigned", byPerson);
        return row;
    }

    private void person(Map<String, Object> out, String field, Assigned assigned, Map<String, String> names) {
        if (assigned.by() == null) {
            return;
        }
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("value", assigned.value());
        entry.put("by", names.computeIfAbsent(assigned.by(), actorName));
        entry.put("at", instant(assigned.at()));
        out.put(field, entry);
    }

    private static String instant(Instant at) {
        return at == null ? null : at.toString();
    }

    /**
     * Keys: {@code block}, {@code vlan}, {@code description} (text inside), {@code zone}, {@code role}, {@code environment},
     * {@code state} (exact), {@code conflict=true}, {@code suggested} (a label id or {@code any}). {@code ~empty} matches no
     * value. aiview never filters by block, VLAN, description or a free value: a filter would say whether it exists.
     */
    private static Filter filter(Map<String, String> input, boolean masked) {
        Map<String, String> values = input == null ? Map.of() : input;
        if (masked && (blank(values.get("block")) != null || blank(values.get("vlan")) != null
                || blank(values.get("description")) != null)) {
            throw new Refusal(403, "NOT_PERMITTED", "Block, VLAN and description cannot be searched in this view.", Map.of());
        }
        for (String value : values.values()) {
            if (value != null && value.length() > 200) {
                throw invalid("A filter is at most 200 characters.");
            }
        }
        for (Field field : Field.values()) {
            String value = blank(values.get(field.column()));
            if (masked && value != null && !IpamNetworkRepository.EMPTY.equals(value)
                    && !KNOWN_WORDS.contains(value.toLowerCase(Locale.ROOT))) {
                // The count of a free value would tell this view whether the value exists.
                throw new Refusal(403, "NOT_PERMITTED", "Only the known IPAM values can be filtered in this view.", Map.of());
            }
        }
        return new Filter(blank(values.get("block")), blank(values.get("vlan")), blank(values.get("description")),
                blank(values.get("zone")), blank(values.get("role")), blank(values.get("environment")), blank(values.get("state")),
                "true".equals(values.get("conflict")), blank(values.get("suggested")), null);
    }

    private static String blank(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    // ------------------------------------------------------------------------------------------ a person's values

    /**
     * Gives the selected networks a zone, role or environment, or (value null or blank) removes the person's value so the
     * IPAM value shows again. {@code expected} is the count the person confirmed; another count changes nothing.
     */
    public Map<String, Object> assign(String actor, Selection selection, String field, String value, Integer expected) {
        Field target = field(field);
        String checked = blank(value);
        if (checked != null && (checked.length() > MAX_VALUE || checked.chars().anyMatch(Character::isISOControl)
                || checked.startsWith("~"))) {
            throw invalid("A value is 1 to " + MAX_VALUE + " characters and does not start with ~.");
        }
        Filter filter = selected(selection);
        int confirmed = confirmed(expected);
        int matched = networks.assign(actor, filter, target, checked, confirmed, clock.instant());
        requireSameSelection(matched, confirmed);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("networks", matched);
        // Warn, never refuse: a value no mapping knows gives no label suggestion.
        body.put("warnings", checked != null && rules().needsDecision(target, checked) ? List.of("VALUE_SUGGESTS_NO_LABEL") : List.of());
        body.putAll(derive(actor));
        LOG.info("ipam_assign field={} removed={} networks={}", target.column(), checked == null, matched);
        return body;
    }

    /** Approves or rejects the undecided label suggestions of the selected networks, of one label or of every label. */
    public Map<String, Object> decide(String actor, Selection selection, String labelId, String action, Integer expected) {
        String state = "APPROVE".equals(action) ? LabelRepository.APPROVED
                : "REJECT".equals(action) ? LabelRepository.REJECTED : null;
        if (state == null) {
            throw invalid("A change is APPROVE or REJECT.");
        }
        String label = blank(labelId);
        if (label != null && !activeLabelIds().contains(label)) {
            throw new Refusal(409, "LABEL_NOT_ACTIVE", "The chosen label was removed. Reload the page.", Map.of());
        }
        int confirmed = confirmed(expected);
        List<String> ids = networks.ids(selected(selection));
        requireSameSelection(ids.size(), confirmed);
        int changed = labels.decideNetworkSuggestions(actor, ids, label, state);
        LOG.info("ipam_label_decision state={} networks={} changed={}", state, ids.size(), changed);
        return Map.of("networks", ids.size(), "changed", changed);
    }

    private static Field field(String name) {
        for (Field field : Field.values()) {
            if (field.column().equals(name)) {
                return field;
            }
        }
        throw invalid("The field is zone, role or environment.");
    }

    private static Filter selected(Selection selection) {
        boolean byIds = selection != null && selection.ids() != null;
        boolean byFilter = selection != null && selection.filter() != null;
        if (byIds == byFilter) {
            throw invalid("Give either the chosen rows (ids) or a filter.");
        }
        if (byFilter) {
            return filter(selection.filter(), false);
        }
        if (selection.ids().isEmpty() || selection.ids().size() > MAX_IDS || selection.ids().stream().anyMatch(Objects::isNull)) {
            throw invalid("Choose between 1 and " + MAX_IDS + " networks, or use the filter.");
        }
        return Filter.ofIds(List.copyOf(new LinkedHashSet<>(selection.ids())));
    }

    private static int confirmed(Integer expected) {
        if (expected == null || expected < 1) {
            throw invalid("Say how many networks you confirmed (expectedCount).");
        }
        return expected;
    }

    private static void requireSameSelection(int matched, int expected) {
        if (matched != expected) {
            throw new Refusal(409, "SELECTION_CHANGED", "The selection no longer holds the confirmed number of networks.",
                    Map.of("networks", matched));
        }
    }

    // ------------------------------------------------------------------------------------------------ mapping

    public Map<String, Object> mapping(boolean canManage, boolean masked) {
        List<Map<String, Object>> entries = networks.mapping().stream()
                .filter(m -> !masked || KNOWN_WORDS.contains(m.value().toLowerCase(Locale.ROOT)))
                .map(m -> {
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("attribute", m.attribute().name());
                    entry.put("value", m.value());
                    entry.put("labelId", m.labelId());
                    return entry;
                }).toList();
        return Map.of("entries", entries, "canManage", canManage && !masked);
    }

    /** Adds or changes entries of the value-to-label mapping, then re-derives the suggestions. */
    public Map<String, Object> saveMapping(String actor, List<MappingInput> inputs) {
        if (inputs == null || inputs.isEmpty() || inputs.size() > MAX_MAPPING_ENTRIES) {
            throw invalid("Give between 1 and " + MAX_MAPPING_ENTRIES + " entries.");
        }
        Set<String> active = activeLabelIds();
        Map<String, Mapping> entries = new LinkedHashMap<>();
        for (MappingInput input : inputs) {
            String value = input == null ? null : blank(input.value());
            if (value == null || value.length() > MAX_MAPPING_VALUE || value.chars().anyMatch(Character::isISOControl)) {
                throw invalid("A value is 1 to " + MAX_MAPPING_VALUE + " characters.");
            }
            Field attribute = field(input.attribute() == null ? null : input.attribute().toLowerCase(Locale.ROOT));
            if (attribute == Field.ZONE && IpamRules.UNCONFIRMED_ZONE.equals(value)) {
                throw invalid("The meaning of this zone value is not confirmed; it cannot suggest a label.");
            }
            String label = blank(input.labelId());
            if (label != null && !active.contains(label)) {
                throw new Refusal(409, "LABEL_NOT_ACTIVE", "A chosen label was removed. Reload the page.", Map.of());
            }
            entries.put(attribute.name() + '\n' + value.toLowerCase(Locale.ROOT), new Mapping(attribute, value, label));
        }
        networks.saveMapping(actor, new ArrayList<>(entries.values()));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("saved", entries.size());
        body.putAll(derive(actor));
        return body;
    }

    private static Refusal invalid(String message) {
        return new Refusal(400, "INVALID", message, Map.of());
    }

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
