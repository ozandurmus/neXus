package com.securityexpert.nexus.ui2.policy;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import org.w3c.dom.Element;
import java.util.*;

/** Offline management-intent mapper, with a separate stored local-firewall projection. */
public final class PanoramaPolicyMapper {
    /**
     * Object elements read from a shared or device-group scope. The first seven are the original set; the rest were
     * added by the policy-completeness plan (G9) and are parsed from the same approved shared/device-group reads.
     * External-list credentials (auth/*) are never read; see {@link #objectValues}.
     */
    private static final List<String> OBJECT_TYPES = List.of("address", "address-group", "service", "service-group",
            "application", "application-filter", "application-group", "external-list", "region", "dynamic-user-group",
            "profile-group", "tag", "schedule");
    /** The original object set, still used by the stored local-firewall projection. */
    private static final List<String> LOCAL_OBJECT_TYPES = List.of("address", "address-group", "service", "service-group",
            "application-group", "tag", "schedule");

    /** Parent relationships and precedence are explicit collection inputs, not inferred from firewall configuration. */
    public PolicySnapshot map(Metadata metadata, String xml, String deviceGroup,
            Map<String, String> parents, boolean ancestorObjectsTakePrecedence) {
        return map(metadata, PolicyXml.parse(xml).getDocumentElement(), deviceGroup, parents, ancestorObjectsTakePrecedence);
    }

    public PolicySnapshot map(Metadata metadata, Element root, String deviceGroup,
            Map<String, String> parents, boolean ancestorObjectsTakePrecedence) {
        if (root.getTagName().equals("response")) {
            var configs = PolicyXml.selectRelative(root, "result/config");
            if (configs.size() != 1) throw new IllegalArgumentException("Missing Panorama configuration");
            root = configs.get(0);
        }
        if (!root.getTagName().equals("config")) throw new IllegalArgumentException("Expected Panorama configuration");
        Map<String, Element> groups = new LinkedHashMap<>();
        for (Element group : PolicyXml.selectRelative(root, "devices/entry/device-group/entry"))
            groups.put(group.getAttribute("name"), group);
        List<String> lineage = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        String current = deviceGroup;
        while (current != null && !current.isEmpty()) {
            if (!visited.add(current) || lineage.size() >= 32 || !groups.containsKey(current))
                throw new IllegalArgumentException("Incomplete or cyclic device-group hierarchy");
            lineage.add(current);
            current = parents.get(current);
        }
        Collections.reverse(lineage);
        List<Element> scopes = new ArrayList<>(PolicyXml.selectRelative(root, "shared"));
        for (String name : lineage) scopes.add(groups.get(name));
        if (scopes.isEmpty()) throw new IllegalArgumentException("No management policy scope");
        /*
         * Object scope of a device-group snapshot: Shared, then every ancestor from the top down, then the group itself
         * (scopes above). A sibling's or a descendant's objects are never visible. Panorama "Device Groups"
         * (https://docs.paloaltonetworks.com/panorama/getting-started/panorama-overview/centrally-manage-firewall-configuration-and-updates-with-panorama/device-groups):
         * a device-group object is one "only the rules in that device group and its descendant device groups can reference".
         * Same name in several scopes (https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-device-groups/manage-precedence-of-inherited-objects):
         * by default "policy rules in a descendant device group use the object values in that descendant" (put: the
         * last, most specific scope wins); with "Objects defined in ancestors will take higher precedence" "you can reverse
         * this order of precedence to push values from the highest ancestor containing the object" (putIfAbsent: Shared
         * first, then the top ancestor). The approved reads do not carry that setting, so the collector maps both orders
         * and marks every object they disagree on UNKNOWN (mapUnverifiedPrecedence).
         * A name defined in none of these scopes stays UNRESOLVED (type "unresolved"). Predefined content that the
         * approved reads do not return -- App-ID applications, the standard country regions, the built-in external
         * dynamic lists -- is not given a definition: the documentation names no XML identifiers for the regions or the
         * built-in lists (it gives display names only), and the App-ID set is content-release data. Only names the
         * documentation proves are resolved without a definition (see object()).
         */
        Map<String, PanScopeItem> definitions = new LinkedHashMap<>();
        for (Element scope : scopes) {
            for (PanScopeItem item : definitions(scope, OBJECT_TYPES, true, null, null)) {
                String key = item.family() + ":" + item.name();
                if (ancestorObjectsTakePrecedence) definitions.putIfAbsent(key, item);
                else definitions.put(key, item);
            }
        }
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        for (var entry : definitions.entrySet()) {
            object(metadata, entry.getValue().family(), entry.getValue().name(), definitions, objects, 0);
        }
        List<Section> sections = new ArrayList<>();
        for (Element scope : scopes) section(metadata, scope, "pre-rulebase", definitions, objects, sections);
        Collections.reverse(scopes);
        for (Element scope : scopes) section(metadata, scope, "post-rulebase", definitions, objects, sections);
        // NAT and default security rules follow the security sections and carry their own section names, so security
        // evaluation (lookup, shadowing, hit joins) can skip them; see PolicySnapshot.panNonSecurity.
        for (Element scope : scopes.reversed()) natSection(metadata, scope, "pre-rulebase", definitions, objects, sections);
        for (Element scope : scopes) natSection(metadata, scope, "post-rulebase", definitions, objects, sections);
        for (Element scope : scopes.reversed()) defaultSection(metadata, scope, "pre-rulebase", sections);
        for (Element scope : scopes) defaultSection(metadata, scope, "post-rulebase", sections);
        return new PolicySnapshot(metadata, sections, objects);
    }
    /** Approved reads do not expose the global object-precedence setting: retain uncertainty on collisions. */
    public PolicySnapshot mapUnverifiedPrecedence(Metadata metadata, Element config, String group, Map<String, String> parents) {
        var descendant = map(metadata, config, group, parents, false);
        var ancestor = map(metadata, config, group, parents, true);
        Map<String, PolicyObject> objects = new LinkedHashMap<>(descendant.objects());
        objects.replaceAll((id, object) -> object.equals(ancestor.objects().get(id)) ? object :
                new PolicyObject(id, object.name(), object.type(), List.of(), List.of(), "UNKNOWN"));
        return new PolicySnapshot(metadata, descendant.sections(), objects);
    }

    /**
     * The standard ports of the predefined App-ID applications a snapshot names (PO approval 2026-11-14, catalogue read
     * {@code type=config&action=get&xpath=/config/predefined/application}). For every application the mapper left
     * without a definition -- an UNRESOLVED object of type unresolved under {@code ref(snapshot, "application", name)},
     * left exactly as it is -- whose name the catalogue lists, one more object is added under
     * {@code ref(snapshot, "predefined-application", name)}: type {@code application-defaults}, status RESOLVED, the
     * catalogue's kept values ({@code default/port: tcp/80,443}, ...). The application's own reference and identity do
     * not change; only the legacy shadowing analysis reads the added object. An empty or null catalogue changes nothing.
     */
    public static PolicySnapshot withPredefinedApplications(PolicySnapshot snapshot, Map<String, List<String>> catalogue) {
        if (catalogue == null || catalogue.isEmpty()) return snapshot;
        String id = snapshot.metadata().id();
        Map<String, PolicyObject> objects = new LinkedHashMap<>(snapshot.objects());
        for (var object : snapshot.objects().values()) {
            if (!object.type().equals("unresolved") || !object.status().equals("UNRESOLVED") || !object.members().isEmpty()
                    || !object.values().isEmpty() || !object.id().equals(ref(id, "application", object.name()))) continue;
            List<String> values = catalogue.get(object.name());
            if (values == null) continue;
            String defaults = ref(id, "predefined-application", object.name());
            objects.put(defaults, new PolicyObject(defaults, object.name(), "application-defaults", List.of(), values, "RESOLVED"));
        }
        return new PolicySnapshot(snapshot.metadata(), snapshot.sections(), objects, snapshot.failures());
    }

    /** Stored effective-running only; never fetches a firewall or treats inherited rules as local. */
    public List<PolicySnapshot> local(String deviceId, String collectedAt, String artefactRef, String xml) {
        return local(deviceId, collectedAt, artefactRef,
                PolicyXml.parse(new java.io.ByteArrayInputStream(xml.getBytes(java.nio.charset.StandardCharsets.UTF_8)), true).getDocumentElement());
    }
    public List<PolicySnapshot> local(String deviceId, String collectedAt, String artefactRef, Element root) {
        if (root.getTagName().equals("response")) {
            if (!"success".equals(root.getAttribute("status"))) throw new IllegalArgumentException("Invalid stored configuration");
            var configs = PolicyXml.selectRelative(root, "result/config");
            if (configs.size() != 1) throw new IllegalArgumentException("Missing stored configuration");
            root = configs.get(0);
        }
        if (!root.getTagName().equals("config")) throw new IllegalArgumentException("Missing stored configuration");
        List<PolicySnapshot> snapshots = new ArrayList<>();
        // Schedules are read in the firewall's stored configured timezone when the stored document states exactly one;
        // otherwise they stay UNKNOWN (never UTC).
        var zones = PolicyXml.selectRelative(root, "devices/entry/deviceconfig/system/timezone");
        java.time.ZoneId zone = zones.size() == 1 && PolicyXml.selectRelative(root, "devices/entry").size() == 1
                ? PolicySnapshot.configuredZone(zones.get(0).getTextContent()).orElse(null) : null;
        for (Element vsys : PolicyXml.selectRelative(root, "devices/entry/vsys/entry")) {
            String context = vsys.getAttribute("name");
            if (context.isEmpty()) throw new IllegalArgumentException("Missing virtual system");
            String id = ref(deviceId, "local-firewall-policy", context);
            var metadata = new Metadata(id, deviceId, "Local firewall " + deviceId, "PAN", ref(deviceId, context), context,
                    "Local firewall policy", collectedAt, artefactRef, List.of(new Target(deviceId, "Local firewall " + deviceId, context, "UNKNOWN")));
            Map<String, PanScopeItem> definitions = new LinkedHashMap<>();
            var scopes = new ArrayList<>(PolicyXml.selectRelative(root, "shared"));
            scopes.add(vsys);
            for (Element scope : scopes)
                for (PanScopeItem item : definitions(scope, LOCAL_OBJECT_TYPES, false, null, null))
                    definitions.put(item.family() + ":" + item.name(), item);
            Element localScope = (Element) vsys.cloneNode(true);
            // An unmanaged effective-running document can still carry provenance; exclude explicit manager sources.
            for (String rulebase : List.of("security", "nat", "default-security-rules")) {
                for (Element rules : PolicyXml.selectRelative(localScope, "rulebase/" + rulebase + "/rules")) {
                    for (Element rule : new ArrayList<>(PolicyXml.selectRelative(rules, "entry"))) {
                        String provenance = rule.getAttribute("src");
                        if (!provenance.isEmpty() && !provenance.equals("local")) rules.removeChild(rule);
                    }
                }
            }
            Map<String, PolicyObject> objects = new LinkedHashMap<>();
            List<Section> sections = new ArrayList<>();
            section(metadata, localScope, "rulebase", definitions, objects, sections);
            // Path analysis A2 (G3): the NAT rulebase and the overridden default rules of the same stored document, in the
            // same shape as the Panorama sections and only when present (PATH_ANALYSIS_VENDOR_SEMANTICS.md 4b, 4c). The
            // firewall level is the only level of an unmanaged firewall, so these overrides are complete for it.
            natSection(metadata, localScope, "rulebase", definitions, objects, sections);
            defaultSection(metadata, localScope, "rulebase", sections);
            snapshots.add(new PolicySnapshot(metadata, sections, objects).withScheduleZone(zone));
        }
        return snapshots;
    }

    private void section(Metadata meta, Element scope, String phase, Map<String, PanScopeItem> definitions,
            Map<String, PolicyObject> objects, List<Section> sections) {
        String source = scopeName(scope);
        String id = ref(meta.id(), source, phase);
        List<Rule> rules = new ArrayList<>();
        for (Element entry : PolicyXml.selectRelative(scope, phase + "/security/rules/entry")) {
            Map<String, List<String>> extras = new LinkedHashMap<>();
            for (String key : List.of("from", "to", "source-user", "category", "tag", "schedule", "rule-type", "log-setting", "target/negate", "profile-setting/group", "profile-setting/profiles/virus", "profile-setting/profiles/spyware", "profile-setting/profiles/vulnerability", "profile-setting/profiles/url-filtering", "profile-setting/profiles/file-blocking", "profile-setting/profiles/wildfire-analysis")) {
                List<String> values = members(entry, key);
                if (!values.isEmpty()) extras.put(key, values);
            }
            if (extras.containsKey("schedule")) extras.put("schedule", extras.get("schedule").stream()
                    .map(name -> object(meta, "schedule", name, definitions, objects, 0)).toList());
            targets(entry, extras);
            // PAN-OS config XML omits default values: a rule entry with no <disabled> leaf is enabled ("no" is the
            // schema default). Only an explicit value other than yes/no stays unknown.
            String disabled = PolicyXml.firstRelativeText(entry, "disabled").orElse("no").trim();
            String uuid = entry.getAttribute("uuid");
            rules.add(new Rule(ref(id, uuid.isEmpty() ? entry.getAttribute("name") : uuid), uuid, rules.size() + 1,
                    entry.getAttribute("name"), switch (disabled) { case "yes" -> false; case "no" -> true; default -> null; },
                    cell(meta, entry, "source", "address", definitions, objects),
                    cell(meta, entry, "destination", "address", definitions, objects),
                    cell(meta, entry, "service", "service", definitions, objects),
                    cell(meta, entry, "application", "application", definitions, objects),
                    text(entry, "action").isEmpty() ? "UNKNOWN" : text(entry, "action"),
                    logText(entry), text(entry, "description"), extras));
        }
        sections.add(new Section(id, phase.equals("pre-rulebase") ? "Pre rules" : phase.equals("post-rulebase") ? "Post rules" : PolicySnapshot.PAN_LOCAL_RULES, source, null, rules));
    }

    /**
     * NAT rulebase of one scope and phase, read from the same approved shared/device-group responses as the security
     * rules (policy-completeness plan G7). The official PAN-OS XML schema was not
     * available to this change; every element below is confirmed only against the vendor SDK's {@code NatRule} model
     * (secondary source) except the ones marked UNVERIFIED. Nothing is inferred: a missing leaf stays
     * empty and a section with no entries is not emitted.
     */
    private void natSection(Metadata meta, Element scope, String phase, Map<String, PanScopeItem> definitions,
            Map<String, PolicyObject> objects, List<Section> sections) {
        List<Element> entries = PolicyXml.selectRelative(scope, phase + "/nat/rules/entry");
        if (entries.isEmpty()) return;
        String source = scopeName(scope);
        String id = ref(meta.id(), source, phase, "nat");
        List<Rule> rules = new ArrayList<>();
        for (Element entry : entries) {
            Map<String, List<String>> extras = new LinkedHashMap<>();
            for (String key : List.of("from", "to", "tag", "to-interface", "nat-type", "target/negate", "group-tag", "active-active-device-binding")) {
                List<String> values = members(entry, key);
                if (!values.isEmpty()) extras.put(key, values);
            }
            // Source translation: exactly one child of <source-translation> names the type (dynamic-ip-and-port,
            // dynamic-ip or static-ip). An absent element means "no source translation", which the action reflects.
            String sourceType = firstChildName(entry, "source-translation");
            if (!sourceType.isEmpty()) {
                extras.put("source-translation-type", List.of(sourceType));
                String base = "source-translation/" + sourceType;
                putRefs(extras, "translated-source", meta, definitions, objects,
                        members(entry, base + "/translated-address"));
                // interface-address (dynamic-ip-and-port, and the dynamic-ip fallback): interface plus ip or floating-ip.
                putText(extras, "source-translation-interface", entry, base + "/interface-address/interface");
                putText(extras, "source-translation-interface-ip", entry, base + "/interface-address/ip");
                // UNVERIFIED: floating-ip directly under the dynamic-ip-and-port interface-address (the SDK models it only
                // for the dynamic-ip fallback).
                putText(extras, "source-translation-interface-floating-ip", entry, base + "/interface-address/floating-ip");
                putText(extras, "source-translation-bi-directional", entry, base + "/bi-directional");
                String fallbackType = firstChildName(entry, base + "/fallback");
                if (!fallbackType.isEmpty()) {
                    extras.put("source-translation-fallback-type", List.of(fallbackType));
                    String fallback = base + "/fallback/" + fallbackType;
                    putRefs(extras, "translated-source-fallback", meta, definitions, objects, fallbackType.equals("translated-address") ? members(entry, fallback) : List.of());
                    putText(extras, "source-translation-fallback-interface", entry, fallback + "/interface");
                    putText(extras, "source-translation-fallback-ip", entry, fallback + "/ip");
                    putText(extras, "source-translation-fallback-floating-ip", entry, fallback + "/floating-ip");
                }
            }
            boolean destination = !PolicyXml.selectRelative(entry, "destination-translation").isEmpty();
            boolean dynamicDestination = !PolicyXml.selectRelative(entry, "dynamic-destination-translation").isEmpty();
            if (destination) {
                putRefs(extras, "translated-destination", meta, definitions, objects, members(entry, "destination-translation/translated-address"));
                putText(extras, "translated-destination-port", entry, "destination-translation/translated-port");
                // UNVERIFIED: dns-rewrite/direction follows the PAN-OS schema from memory; the vendor SDK has no model for it.
                putText(extras, "destination-dns-rewrite", entry, "destination-translation/dns-rewrite/direction");
            }
            if (dynamicDestination) {
                putRefs(extras, "translated-destination-dynamic", meta, definitions, objects, members(entry, "dynamic-destination-translation/translated-address"));
                putText(extras, "translated-destination-dynamic-port", entry, "dynamic-destination-translation/translated-port");
                putText(extras, "destination-dynamic-distribution", entry, "dynamic-destination-translation/distribution");
            }
            targets(entry, extras);
            String disabled = PolicyXml.firstRelativeText(entry, "disabled").orElse("no").trim();
            String uuid = entry.getAttribute("uuid");
            String action = !sourceType.isEmpty() && (destination || dynamicDestination) ? "source-and-destination-nat"
                    : !sourceType.isEmpty() ? "source-nat" : destination || dynamicDestination ? "destination-nat" : "no-nat";
            rules.add(new Rule(ref(id, uuid.isEmpty() ? entry.getAttribute("name") : uuid), uuid, rules.size() + 1,
                    entry.getAttribute("name"), switch (disabled) { case "yes" -> false; case "no" -> true; default -> null; },
                    cell(meta, entry, "source", "address", definitions, objects),
                    cell(meta, entry, "destination", "address", definitions, objects),
                    // The original service is a single leaf (default "any"), not a member list.
                    cell(meta, entry, "service", "service", definitions, objects),
                    new Cell(List.of(), false), action, "", text(entry, "description"), extras));
        }
        sections.add(new Section(id, phase.equals("pre-rulebase") ? PolicySnapshot.PAN_PRE_NAT
                : phase.equals("post-rulebase") ? PolicySnapshot.PAN_POST_NAT : PolicySnapshot.PAN_LOCAL_NAT, source, null, rules));
    }

    /**
     * Overridden default security rules (intrazone-default and interzone-default). PAN-OS stores an entry only when
     * the administrator changed the built-in behaviour, so a missing section does not mean "no default rules": the
     * built-in defaults are not synthesized here. UNVERIFIED: whether Panorama also places them under pre-rulebase;
     * both phases are read and only present entries are emitted. The vendor SDK has no model for these rules.
     */
    private void defaultSection(Metadata meta, Element scope, String phase, List<Section> sections) {
        List<Element> entries = PolicyXml.selectRelative(scope, phase + "/default-security-rules/rules/entry");
        if (entries.isEmpty()) return;
        String source = scopeName(scope);
        String id = ref(meta.id(), source, phase, "default-security-rules");
        List<Rule> rules = new ArrayList<>();
        for (Element entry : entries) {
            Map<String, List<String>> extras = new LinkedHashMap<>();
            for (String key : List.of("tag", "log-setting", "profile-setting/group", "profile-setting/profiles/virus", "profile-setting/profiles/spyware", "profile-setting/profiles/vulnerability", "profile-setting/profiles/url-filtering", "profile-setting/profiles/file-blocking", "profile-setting/profiles/wildfire-analysis")) {
                List<String> values = members(entry, key);
                if (!values.isEmpty()) extras.put(key, values);
            }
            String name = entry.getAttribute("name");
            // The two built-in names have documented, fixed scope semantics; any other name carries no rule type.
            if (name.equals("intrazone-default")) extras.put("rule-type", List.of("intrazone"));
            else if (name.equals("interzone-default")) extras.put("rule-type", List.of("interzone"));
            String uuid = entry.getAttribute("uuid");
            rules.add(new Rule(ref(id, uuid.isEmpty() ? name : uuid), uuid, rules.size() + 1, name, true,
                    new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false),
                    text(entry, "action").isEmpty() ? "UNKNOWN" : text(entry, "action"),
                    logText(entry), text(entry, "description"), extras));
        }
        sections.add(new Section(id, phase.equals("pre-rulebase") ? PolicySnapshot.PAN_PRE_DEFAULT
                : phase.equals("post-rulebase") ? PolicySnapshot.PAN_POST_DEFAULT : PolicySnapshot.PAN_LOCAL_DEFAULT, source, null, rules));
    }
    /**
     * The Panorama target of a security or NAT rule, recorded so that no rule whose target is not fully represented
     * can ever look untargeted. Semantics (PATH_ANALYSIS_VENDOR_SEMANTICS.md 4d): with no firewall selected the rule
     * goes to every firewall of the device group; selected devices and tags restrict it; negate inverts the selection,
     * and negate with nothing selected reaches no firewall. The XML element names are not established by the vendor
     * documentation, so only the device-entry shape the repository already parsed is given a meaning:
     * <ul>
     * <li>{@code target-selectors}: the {@code devices/entry} names (firewall serials; evidence values, never used as
     * enrolled-device identifiers), unchanged.</li>
     * <li>{@code target-vsys}: one {@code <device entry name>/<vsys entry name>} per vsys entry under a device, so a
     * device restricted to some of its virtual systems is distinguishable from the whole device.</li>
     * <li>{@code target-tags}: the members of {@code tags}.</li>
     * <li>{@code target-unrecognized}: the relative path of every other element found under {@code target} (an empty
     * {@code tags} or {@code vsys}, an unknown child), so an unexpected shape is never read as "no target".</li>
     * </ul>
     * {@code negate} is stored by the caller as {@code target/negate}. Shadowing and lookup treat every one of these
     * keys as an unsupported rule constraint (fail-closed); they are presence evidence, not a placement.
     */
    private static void targets(Element entry, Map<String, List<String>> extras) {
        List<String> selectors = new ArrayList<>(), vsys = new ArrayList<>(), tags = new ArrayList<>(), unrecognized = new ArrayList<>();
        for (Element target : PolicyXml.selectRelative(entry, "target")) {
            for (Element child : children(target)) {
                switch (child.getTagName()) {
                    case "negate" -> { }
                    case "devices" -> {
                        for (Element device : children(child)) {
                            if (!device.getTagName().equals("entry")) { unrecognized.add("devices/" + device.getTagName()); continue; }
                            String name = device.getAttribute("name");
                            selectors.add(name);
                            for (Element part : children(device)) {
                                if (!part.getTagName().equals("vsys")) { unrecognized.add("devices/entry/" + part.getTagName()); continue; }
                                boolean any = false;
                                for (Element context : children(part)) {
                                    if (context.getTagName().equals("entry")) { vsys.add(name + "/" + context.getAttribute("name")); any = true; }
                                    else unrecognized.add("devices/entry/vsys/" + context.getTagName());
                                }
                                if (!any) unrecognized.add("devices/entry/vsys");
                            }
                        }
                    }
                    case "tags" -> {
                        var parts = children(child);
                        List<String> names = parts.stream().filter(e -> e.getTagName().equals("member")).map(Element::getTextContent).toList();
                        // A tags element without members (or with anything else in it) is a shape nobody parsed.
                        if (names.isEmpty() || names.size() != parts.size()) unrecognized.add("tags");
                        tags.addAll(names);
                    }
                    default -> unrecognized.add(child.getTagName());
                }
            }
        }
        if (!selectors.isEmpty()) extras.put("target-selectors", List.copyOf(selectors));
        if (!vsys.isEmpty()) extras.put("target-vsys", List.copyOf(vsys));
        if (!tags.isEmpty()) extras.put("target-tags", List.copyOf(tags));
        if (!unrecognized.isEmpty()) extras.put("target-unrecognized", List.copyOf(new LinkedHashSet<>(unrecognized)));
    }
    /** A security rule's log at start and end, in the form the stored policy keeps (and the rule change comparison reads). */
    public static String logText(Element entry) {
        return "start=" + unknown(text(entry, "log-start")) + ", end=" + unknown(text(entry, "log-end"));
    }
    /**
     * The extras of one security rule entry that say when it applies, where its log goes and on which devices, under the
     * stored keys and with the same reading; the schedule is its name here (the stored policy keeps a reference to it).
     */
    public static Map<String, List<String>> placementExtras(Element entry) {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        for (String key : List.of("schedule", "log-setting", "target/negate")) {
            List<String> values = members(entry, key);
            if (!values.isEmpty()) extras.put(key, values);
        }
        targets(entry, extras);
        return extras;
    }
    private static List<Element> children(Element parent) {
        List<Element> out = new ArrayList<>();
        for (var child = parent.getFirstChild(); child != null; child = child.getNextSibling())
            if (child instanceof Element element) out.add(element);
        return out;
    }
    private static String firstChildName(Element entry, String path) {
        for (Element parent : PolicyXml.selectRelative(entry, path))
            for (var child = parent.getFirstChild(); child != null; child = child.getNextSibling())
                if (child instanceof Element element) return element.getTagName();
        return "";
    }
    private static void putText(Map<String, List<String>> extras, String key, Element entry, String path) {
        String value = text(entry, path);
        if (!value.isEmpty()) extras.put(key, List.of(value));
    }
    private void putRefs(Map<String, List<String>> extras, String key, Metadata meta, Map<String, PanScopeItem> definitions,
            Map<String, PolicyObject> objects, List<String> names) {
        if (names.isEmpty()) return;
        extras.put(key, names.stream().map(name -> object(meta, "address", name, definitions, objects, 0)).toList());
    }
    private Cell cell(Metadata meta, Element entry, String field, String family,
            Map<String, PanScopeItem> definitions, Map<String, PolicyObject> objects) {
        return new Cell(members(entry, field).stream().map(name -> object(meta, family, name, definitions, objects, 0)).toList(),
                text(entry, "negate-" + field).equals("yes"));
    }
    private String object(Metadata meta, String family, String name, Map<String, PanScopeItem> definitions,
            Map<String, PolicyObject> objects, int depth) {
        return resolve(meta.id(), family, name, definitions, objects, depth);
    }
    /** The one resolution step shared by the mapper and the inventory reconstruction (contract R-S3). */
    private static String resolve(String snapshotId, String family, String name, Map<String, PanScopeItem> definitions,
            Map<String, PolicyObject> objects, int depth) {
        String id = ref(snapshotId, family, name);
        if (objects.containsKey(id)) return id;
        if (depth > 32) throw new IllegalArgumentException("Policy object nesting limit exceeded");
        PanScopeItem definition = definitions.get(family + ":" + name);
        // Rules reference EDLs and regions in their address selectors; they live in their own definition families so
        // they can never overwrite an address object of the same name.
        if (definition == null && family.equals("address"))
            for (String alternative : List.of("external-list", "region"))
                if ((definition = definitions.get(alternative + ":" + name)) != null) break;
        if (name.equals("any")) {
            objects.put(id, new PolicyObject(id, "ANY", "any", List.of(), List.of(), "RESOLVED"));
        } else if (definition == null) {
            boolean literal = family.equals("address") && (name.contains(".") || name.contains(":")) && name.matches("[0-9a-fA-F.:/\\-]+");
            boolean defaultService = family.equals("service") && name.equals("application-default");
            List<String> predefined = family.equals("service") ? PREDEFINED_SERVICES.get(name) : null;
            if (predefined != null) objects.put(id, new PolicyObject(id, name, "service", List.of(), predefined, "RESOLVED"));
            else objects.put(id, new PolicyObject(id, name, defaultService ? "service" : literal ? "address" : "unresolved",
                    List.of(), literal ? List.of(name) : List.of(), literal || defaultService ? "RESOLVED" : "UNRESOLVED"));
        } else if (definition.status().equals(AMBIGUOUS)) {
            // Two definitions of one family and name in one scope: which one applies is UNKNOWN (contract S12).
            objects.put(id, new PolicyObject(id, name, definition.type(), List.of(), List.of(), "UNKNOWN"));
        } else {
            String type = definition.type();
            objects.put(id, new PolicyObject(id, name, type, List.of(), List.of(), "UNRESOLVED")); // cycle guard
            List<String> refs = definition.members().stream()
                    .map(member -> resolve(snapshotId, family, member, definitions, objects, depth + 1)).toList();
            objects.put(id, new PolicyObject(id, name, type, refs, definition.values(), definition.status(), definition.schedule()));
        }
        return id;
    }

    /** Status of an item whose family and name two definitions of one scope share (contract S12). */
    static final String AMBIGUOUS = "UNKNOWN";
    private static final Set<String> DYNAMIC_TYPES = Set.of("application-filter", "external-list", "dynamic-user-group");

    /**
     * The object definitions of one scope, in the document order the mapper walks them (type by type, as
     * {@code types} lists them). With {@code markAmbiguous}, every definition of a family and name that the scope defines
     * more than once becomes an {@code UNKNOWN} item without members or values. Ids are scope-qualified when
     * {@code sourceId} is given; the snapshot mapper does not use them.
     */
    private static List<PanScopeItem> definitions(Element scope, List<String> types, boolean markAmbiguous,
            String sourceId, String scopeRef) {
        List<PanScopeItem> items = new ArrayList<>();
        Map<String, Integer> counts = new HashMap<>();
        for (String type : types) {
            for (Element entry : PolicyXml.selectRelative(scope, type + "/entry")) {
                String name = entry.getAttribute("name");
                String family = family(type);
                String status = !text(entry, "dynamic/filter").isEmpty() || DYNAMIC_TYPES.contains(type) ? "DYNAMIC" : "RESOLVED";
                items.add(new PanScopeItem(sourceId == null ? "" : ref(sourceId, scopeRef, type, name), name, type, family,
                        type.equals("address-group") ? members(entry, "static") : members(entry, "members"),
                        objectValues(entry, type), status, type.equals("schedule") ? PolicySchedule.panorama(entry) : null));
                counts.merge(family + ":" + name, 1, Integer::sum);
            }
        }
        if (!markAmbiguous) return items;
        List<PanScopeItem> out = new ArrayList<>(items.size());
        for (PanScopeItem item : items)
            out.add(counts.get(item.family() + ":" + item.name()) > 1
                    ? new PanScopeItem(item.id(), item.name(), item.type(), item.family(), List.of(), List.of(), AMBIGUOUS, null)
                    : item);
        return out;
    }

    /**
     * The inventory items of one scope element (a {@code shared} element or one device-group entry): every object
     * definition the approved read returned for it, scope-qualified ids, canonical order (contract 3.2). The values are
     * exactly the ones {@link #objectValues} produces: external-list credentials and certificate profiles are never read,
     * URLs keep scheme, host, port and path only, and no description text is taken.
     */
    public List<PanScopeItem> scopeItems(String sourceId, String scopeRef, Element scope) {
        return PanScopeInventory.canonical(definitions(scope, OBJECT_TYPES, true, sourceId, scopeRef));
    }

    /**
     * The {@code objects} map of a device-group snapshot rebuilt from its chain's inventory (contract R-S3):
     * {@code chain} is the items of Shared, then each ancestor top-down, then the group itself, and {@code pruned} is
     * the stored rule-closure map. Both precedence orders are resolved by the mapper's own step and every object they
     * disagree on is {@code UNKNOWN} (as {@link #mapUnverifiedPrecedence}); an id the stored closure holds keeps the
     * stored object, because that one also saw the rules' own references.
     */
    public static Map<String, PolicyObject> reconstruct(String snapshotId, List<List<PanScopeItem>> chain,
            Map<String, PolicyObject> pruned) {
        return reconstruct(snapshotId, chain, pruned, null);
    }
    /**
     * As above for one explicit precedence order ({@code true}: ancestors win), the order of {@link #map}; {@code null}
     * resolves both and marks the disagreements UNKNOWN, the order of {@link #mapUnverifiedPrecedence}.
     */
    public static Map<String, PolicyObject> reconstruct(String snapshotId, List<List<PanScopeItem>> chain,
            Map<String, PolicyObject> pruned, Boolean ancestorObjectsTakePrecedence) {
        Map<String, PolicyObject> full;
        if (ancestorObjectsTakePrecedence != null) {
            full = new LinkedHashMap<>(definitionObjects(snapshotId, chain, ancestorObjectsTakePrecedence));
        } else {
            Map<String, PolicyObject> descendant = definitionObjects(snapshotId, chain, false);
            Map<String, PolicyObject> ancestor = definitionObjects(snapshotId, chain, true);
            full = new LinkedHashMap<>(descendant);
            full.replaceAll((id, object) -> object.equals(ancestor.get(id)) ? object :
                    new PolicyObject(id, object.name(), object.type(), List.of(), List.of(), "UNKNOWN"));
        }
        full.putAll(pruned);
        return full;
    }
    private static Map<String, PolicyObject> definitionObjects(String snapshotId, List<List<PanScopeItem>> chain,
            boolean ancestorObjectsTakePrecedence) {
        Map<String, PanScopeItem> definitions = new LinkedHashMap<>();
        for (List<PanScopeItem> scope : chain) for (PanScopeItem item : scope) {
            String key = item.family() + ":" + item.name();
            if (ancestorObjectsTakePrecedence) definitions.putIfAbsent(key, item);
            else definitions.put(key, item);
        }
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        for (PanScopeItem item : definitions.values()) resolve(snapshotId, item.family(), item.name(), definitions, objects, 0);
        return objects;
    }

    /**
     * The snapshot with its {@code objects} reduced to the rule closure (contract R-S1): every object a rule cell or a
     * ref-valued extra names, the members of those objects transitively, and every predefined-application object (the
     * App-ID catalogue is not stored per scope, so reconstruction cannot derive them). Ids, values and statuses are
     * unchanged, so rule evaluation, the history trigger and every per-rule reader see what they saw before.
     */
    public static PolicySnapshot pruneToRuleClosure(PolicySnapshot full) {
        Map<String, PolicyObject> objects = full.objects();
        Set<String> keep = new LinkedHashSet<>();
        ArrayDeque<String> work = new ArrayDeque<>();
        for (Section section : full.sections()) for (Rule rule : section.rules()) {
            for (Cell cell : List.of(rule.source(), rule.destination(), rule.service(), rule.application())) work.addAll(cell.refs());
            // Ref-valued extras are object ids; name-valued extras (tag, profile group, ...) are never keys of the map.
            for (List<String> values : rule.extras().values()) for (String value : values) if (objects.containsKey(value)) work.add(value);
        }
        for (PolicyObject object : objects.values()) if (object.type().equals("application-defaults")) work.add(object.id());
        while (!work.isEmpty()) {
            String id = work.removeFirst();
            PolicyObject object = objects.get(id);
            if (object == null || !keep.add(id)) continue;
            work.addAll(object.members());
        }
        Map<String, PolicyObject> pruned = new LinkedHashMap<>();
        for (var entry : objects.entrySet()) if (keep.contains(entry.getKey())) pruned.put(entry.getKey(), entry.getValue());
        return new PolicySnapshot(full.metadata(), full.sections(), pruned, full.failures());
    }
    /**
     * PAN-OS built-in services, used only when the configuration defines no object of that name (a configured object
     * always wins). PAN-OS 11.1 "Policy Objects": "two pre-defined services—service-http and service-https— that use TCP
     * ports 80 and 8080 for HTTP and TCP port 443 for HTTPS." 5,256 rules referenced them unresolved (2026-11-04).
     */
    static final Map<String, List<String>> PREDEFINED_SERVICES = Map.of(
            "service-http", List.of("protocol/tcp/port: 80,8080"),
            "service-https", List.of("protocol/tcp/port: 443"));
    /** The TCP ports of a predefined service of that list, comma separated; empty for any other name. */
    public static Optional<String> predefinedServiceTcpPorts(String name) {
        return Optional.ofNullable(PREDEFINED_SERVICES.get(name))
                .map(values -> values.get(0).substring("protocol/tcp/port: ".length()));
    }
    private static String family(String type) {
        return switch (type) {
            case "address-group" -> "address"; case "service-group" -> "service";
            case "application-group", "application-filter" -> "application"; default -> type;
        };
    }
    /**
     * Display values per object type. Never read external-list auth/* (username, password) or certificate-profile;
     * an external-list URL is stored without credentials, query string or fragment.
     */
    private static List<String> objectValues(Element entry, String type) {
        List<String> values = new ArrayList<>();
        switch (type) {
            case "application" -> {
                scalars(values, entry, "category", "subcategory", "technology", "risk", "parent-app");
                lists(values, entry, "default/port");
            }
            case "application-filter" -> {
                lists(values, entry, "category", "subcategory", "technology", "risk", "tagging/tag");
                scalars(values, entry, "evasive", "excessive-bandwidth-use", "prone-to-misuse", "is-saas", "transfers-files",
                        "tunnels-other-apps", "used-by-malware", "has-known-vulnerabilities", "pervasive", "new-appid");
            }
            case "external-list" -> {
                String listType = firstChildName(entry, "type");
                if (!listType.isEmpty()) {
                    values.add("type: " + listType);
                    String url = safeUrl(text(entry, "type/" + listType + "/url"));
                    if (!url.isEmpty()) values.add("url: " + url);
                    String recurring = firstChildName(entry, "type/" + listType + "/recurring");
                    if (!recurring.isEmpty()) values.add("recurring: " + recurring);
                    scalars(values, entry, "type/" + listType + "/expand-domain");
                }
            }
            case "region" -> {
                lists(values, entry, "address");
                scalars(values, entry, "geo-location/latitude", "geo-location/longitude");
            }
            case "dynamic-user-group" -> scalars(values, entry, "filter");
            case "profile-group" -> lists(values, entry, "virus", "spyware", "vulnerability", "url-filtering",
                    "file-blocking", "data-filtering", "wildfire-analysis");
            default -> scalars(values, entry, "ip-netmask", "ip-range", "fqdn", "dynamic/filter", "protocol/tcp/port",
                    "protocol/tcp/source-port", "protocol/udp/port", "protocol/udp/source-port", "color");
        }
        return values;
    }
    private static void scalars(List<String> values, Element entry, String... paths) {
        for (String path : paths) {
            String value = text(entry, path);
            if (!value.isEmpty()) values.add(path + ": " + value);
        }
    }
    private static void lists(List<String> values, Element entry, String... paths) {
        for (String path : paths) for (String member : members(entry, path)) values.add(path + ": " + member);
    }
    /** Scheme, host, port and path only. A value that is not a URL is kept only when it is a plain list identifier. */
    static String safeUrl(String raw) {
        if (raw == null || raw.isBlank()) return "";
        String value = raw.trim();
        if (!value.contains("://")) return value.matches("[A-Za-z0-9._-]{1,128}") ? value : "";
        try {
            var uri = new java.net.URI(value);
            if (uri.getScheme() == null || uri.getHost() == null) return "";
            return uri.getScheme() + "://" + uri.getHost() + (uri.getPort() >= 0 ? ":" + uri.getPort() : "")
                    + (uri.getRawPath() == null ? "" : uri.getRawPath());
        } catch (java.net.URISyntaxException invalid) { return ""; }
    }
    private static String scopeName(Element scope) { return scope.getTagName().equals("shared") ? "Shared" : scope.getAttribute("name"); }
    private static String text(Element entry, String path) { return PolicyXml.firstRelativeText(entry, path).orElse(""); }
    private static String unknown(String value) { return value.isEmpty() ? "UNKNOWN" : value; }
    private static List<String> members(Element entry, String path) {
        List<Element> members = PolicyXml.selectRelative(entry, path + "/member");
        if (!members.isEmpty()) return members.stream().map(Element::getTextContent).toList();
        String scalar = text(entry, path);
        return scalar.isEmpty() ? List.of() : List.of(scalar);
    }
}
