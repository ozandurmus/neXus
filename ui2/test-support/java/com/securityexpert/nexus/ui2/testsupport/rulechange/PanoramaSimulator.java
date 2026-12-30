package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.w3c.dom.Element;

/**
 * A simulated Panorama for the rule change jobs: candidate and running rulebases of device groups, rule order, UUIDs,
 * configuration and commit locks, pending changes per account and commit jobs. It answers P1-P10 of section 7 of the
 * contract and the requests of the rule writing list: the device group tree, the object containers of Shared and of the
 * device groups, object creates and deletes, the partial revert and the partial validate.
 *
 * <p>The answer shapes follow the PAN-OS XML API's envelope; the bodies of the lock lists and of the change summary are not
 * confirmed by any recorded answer of a real Panorama and have to be compared at the first real read.</p>
 */
public final class PanoramaSimulator extends SimulatedManager {

    public static final String PRE = "pre";
    public static final String POST = "post";

    /** A rule as a snapshot. {@code fields} is the XML inside the entry. */
    public record Rule(String name, String uuid, String fields) {
        public String xml() {
            return "<entry name=\"" + SimXml.escape(name) + "\" uuid=\"" + uuid + "\">" + fields + "</entry>";
        }

        public boolean disabled() {
            return "yes".equals(text("disabled"));
        }

        /** The text of one field, {@code null} when the rule has no such field. */
        public String text(String field) {
            Element child = SimXml.child(SimXml.parse(xml()), field);
            return child == null ? null : child.getTextContent();
        }
    }

    private static final String RULE_NAME = "(?:'([^']*)'|\"([^\"]*)\")";
    private static final Pattern XPATH = Pattern.compile(
            "/config/devices/entry\\[@name='localhost\\.localdomain'\\]/device-group/entry\\[@name=" + RULE_NAME
                    + "\\]/(pre|post)-rulebase/security/rules(?:/entry\\[@name=" + RULE_NAME + "\\](/description)?)?");
    private static final Pattern JOB_CMD = Pattern.compile("<show><jobs><id>(\\d+)</id></jobs></show>");
    private static final String LOCK_ADD_HEAD = "<request><config-lock><add><comment>";
    private static final String LOCK_ADD_TAIL = "</comment></add></config-lock></request>";
    private static final String LOCK_REMOVE = "<request><config-lock><remove/></config-lock></request>";
    private static final Pattern COMMIT_CMD = Pattern.compile("<commit><partial><admin><member>([^<]*)</member></admin>"
            + "<device-group><member>([^<]*)</member></device-group></partial></commit>");
    private static final Map<String, RuleChangeRequestKind> OP_READS = Map.of(
            "<show><system><info/></system></show>", RuleChangeRequestKind.PAN_SYSTEM_INFO,
            "<check><pending-changes/></check>", RuleChangeRequestKind.PAN_PENDING_CHANGES,
            "<show><config><list><change-summary/></list></config></show>", RuleChangeRequestKind.PAN_CHANGE_SUMMARY,
            "<show><config-locks/></show>", RuleChangeRequestKind.PAN_CONFIG_LOCKS,
            "<show><commit-locks/></show>", RuleChangeRequestKind.PAN_COMMIT_LOCKS);
    private static final Set<String> RULE_PARTS = Set.of("from", "to", "source", "destination", "action");
    private static final Pattern OBJECT_XPATH = Pattern.compile(
            "(?:/config/shared|/config/devices/entry\\[@name='localhost\\.localdomain'\\]/device-group/entry\\[@name="
                    + RULE_NAME + "\\])/(address|address-group|service|service-group)(?:/entry\\[@name='([^']*)'\\])?");
    private static final Map<String, RuleChangeRequestKind> CONTAINERS = Map.of(
            "address", RuleChangeRequestKind.PAN_ADDRESSES, "address-group", RuleChangeRequestKind.PAN_ADDRESS_GROUPS,
            "service", RuleChangeRequestKind.PAN_SERVICES, "service-group", RuleChangeRequestKind.PAN_SERVICE_GROUPS);
    private static final String HIERARCHY = "<show><dg-hierarchy></dg-hierarchy></show>";
    private static final String REVERT_HEAD = "<revert><config><partial><admin><member>";
    private static final String REVERT_TAIL = "</member></device-group><no-template/><no-template-stack/>"
            + "<no-log-collector-group/><no-log-collector/><device-and-network>excluded</device-and-network></partial>"
            + "</config></revert>";
    private static final String VALIDATE =
            "<validate><partial><device-and-network>excluded</device-and-network></partial></validate>";
    /** The scope of the objects every device group sees; no device group has this name. */
    public static final String SHARED = "";

    private record Account(String password, boolean write) {
    }

    private record Lock(String account, String comment) {
    }

    private enum ChangeType {
        EDIT, ADD, DELETE, MOVE
    }

    /** One pending change: applied to the candidate when made, to the running rules when a commit carries it. */
    private record Change(int sequence, String account, String group, String rulebase, String rule, ChangeType type,
            Set<String> fields, Consumer<List<Entry>> apply) {
    }

    private static final class Entry {
        final String name;
        final String uuid;
        final LinkedHashMap<String, String> fields;

        Entry(String name, String uuid, Map<String, String> fields) {
            this.name = name;
            this.uuid = uuid;
            this.fields = new LinkedHashMap<>(fields);
        }

        Entry copy() {
            return new Entry(name, uuid, fields);
        }
    }

    private static final class Job {
        final String account;
        final List<Change> carried;
        final SimFault fault;
        /** A validation reads the candidate and carries nothing. */
        boolean validation;
        int remaining;
        boolean finished;
        String result = "PEND";
        String line = "";
        String warning = "";
        String error = "";
        /** The ticks this job still waits behind another administrator's commit. */
        int queued;

        Job(String account, List<Change> carried, SimFault fault, int remaining) {
            this.account = account;
            this.carried = carried;
            this.fault = fault;
            this.remaining = remaining;
        }
    }

    private final PanBehaviour behaviour;
    private final Map<RuleChangeRequestKind, String> scripted = new LinkedHashMap<>();
    private final Map<String, Account> accounts = new LinkedHashMap<>();
    private final Map<String, String> keys = new LinkedHashMap<>();
    private final Map<String, List<Entry>> candidate = new LinkedHashMap<>();
    private final Map<String, List<Entry>> running = new LinkedHashMap<>();
    private final Set<String> groups = new LinkedHashSet<>();
    private final Map<String, String> parents = new LinkedHashMap<>();
    private String validationWarning = "";
    private boolean validationFails;
    private String validationError = "";
    private final Map<String, Lock> configLocks = new LinkedHashMap<>();
    private final Map<String, Lock> commitLocks = new LinkedHashMap<>();
    private final Map<Integer, Job> jobs = new LinkedHashMap<>();
    private final Map<String, String> deletedUuids = new LinkedHashMap<>();
    private List<Change> pending = new ArrayList<>();
    private int sequence;
    private int queueNext;

    public PanoramaSimulator(PanBehaviour behaviour) {
        this.behaviour = behaviour;
    }

    // ---- set-up -------------------------------------------------------------------------------------------------

    public synchronized void account(String name, String password, boolean writeRight) {
        accounts.put(name, new Account(password, writeRight));
    }

    public synchronized void deviceGroup(String group) {
        deviceGroup(group, "");
    }

    /** @param parent the device group above; empty for a group at the top */
    public synchronized void deviceGroup(String group, String parent) {
        if (!parent.isEmpty() && !groups.contains(parent)) {
            throw new IllegalArgumentException("no such device group: " + parent);
        }
        parents.put(group, parent);
        groups.add(group);
        for (String rulebase : List.of(PRE, POST)) {
            candidate.put(group + "/" + rulebase, new ArrayList<>());
            running.put(group + "/" + rulebase, new ArrayList<>());
        }
    }

    /** A committed allow rule with synthetic content at the end of the rulebase; returns its UUID. */
    public synchronized String rule(String group, String rulebase, String name) {
        return rule(group, rulebase, name, "<to><member>zone-b</member></to><from><member>zone-a</member></from>"
                + "<source><member>192.0.2.10</member></source><destination><member>198.51.100.20</member></destination>"
                + "<application><member>ssl</member></application><service><member>application-default</member></service>"
                + "<action>allow</action>");
    }

    public synchronized String rule(String group, String rulebase, String name, String fields) {
        Entry entry = new Entry(name, UUID.randomUUID().toString(), parseFields(fields));
        list(running, group, rulebase).add(entry);
        list(candidate, group, rulebase).add(entry.copy());
        return entry.uuid;
    }

    /**
     * A committed object. {@code scope} is a device group or {@link #SHARED}; {@code container} is {@code address},
     * {@code address-group}, {@code service} or {@code service-group}; {@code fields} is the XML inside the entry.
     */
    public synchronized void object(String scope, String container, String name, String fields) {
        Entry entry = new Entry(name, "", parseFields(fields));
        objects(running, scope, container).add(entry);
        objects(candidate, scope, container).add(entry.copy());
    }

    /** The candidate's objects of one container, by name. */
    public synchronized Map<String, String> candidateObjects(String scope, String container) {
        Map<String, String> found = new LinkedHashMap<>();
        objects(candidate, scope, container).forEach(entry -> found.put(entry.name,
                String.join("", entry.fields.values())));
        return found;
    }

    /** From now on a validation ends with this warning line. */
    public synchronized void validationWarns(String line) {
        validationWarning = line;
    }

    /** From now on a validation ends OK and names this error line. */
    public synchronized void validationNamesError(String line) {
        validationError = line;
    }

    /** From now on a validation ends without OK. */
    public synchronized void validationFails() {
        validationFails = true;
    }

    /**
     * From now on a read of this kind is answered with success and exactly this inside {@code response}: the forms nobody
     * has recorded, such as a blank result, no result at all, or text under unknown headings.
     */
    public synchronized void answers(RuleChangeRequestKind kind, String insideResponse) {
        if (kind.changes()) {
            throw new IllegalArgumentException("only a read can be scripted");
        }
        scripted.put(kind, insideResponse);
    }

    private synchronized String scripted(RuleChangeRequestKind kind) {
        return scripted.get(kind);
    }

    // ---- state --------------------------------------------------------------------------------------------------

    public synchronized List<Rule> candidate(String group, String rulebase) {
        return snapshot(list(candidate, group, rulebase));
    }

    public synchronized List<Rule> running(String group, String rulebase) {
        return snapshot(list(running, group, rulebase));
    }

    public synchronized Optional<String> configLockHolder(String group) {
        return Optional.ofNullable(configLocks.get(group)).map(Lock::account);
    }

    public synchronized int pendingChanges(String account) {
        return (int) pending.stream().filter(change -> change.account().equals(account)).count();
    }

    /** Ends every job that can end now, as the manager does by itself when nobody asks. */
    public synchronized void finishJobs() {
        jobs.values().stream().filter(job -> !job.finished && !neverEnds(job)).forEach(this::finish);
    }

    // ---- another administrator ----------------------------------------------------------------------------------

    /** What another person does beside us. Each change returns false when a lock refused it. */
    public final class Administrator {
        private final String name;

        private Administrator(String name) {
            this.name = name;
        }

        public void lock(String group) {
            synchronized (PanoramaSimulator.this) {
                configLocks.put(group, new Lock(name, "work of " + name));
            }
        }

        public void commitLock(String group) {
            synchronized (PanoramaSimulator.this) {
                commitLocks.put(group, new Lock(name, "work of " + name));
            }
        }

        public void unlock(String group) {
            synchronized (PanoramaSimulator.this) {
                configLocks.remove(group);
                commitLocks.remove(group);
            }
        }

        public boolean set(String group, String rulebase, String rule, String fields) {
            synchronized (PanoramaSimulator.this) {
                return mayEdit(name, group) && edit(name, group, rulebase, rule, parseFields(fields));
            }
        }

        public boolean addObject(String group, String container, String object, String fields) {
            synchronized (PanoramaSimulator.this) {
                if (!mayEdit(name, group)) {
                    return false;
                }
                createObject(name, group, container, object, parseFields(fields));
                return true;
            }
        }

        public boolean add(String group, String rulebase, String rule, String fields) {
            synchronized (PanoramaSimulator.this) {
                if (!mayEdit(name, group)) {
                    return false;
                }
                create(name, group, rulebase, rule, UUID.randomUUID().toString(), parseFields(fields));
                return true;
            }
        }

        public boolean delete(String group, String rulebase, String rule) {
            synchronized (PanoramaSimulator.this) {
                return mayEdit(name, group) && remove(name, group, rulebase, rule);
            }
        }

        public boolean move(String group, String rulebase, String rule, String where, String other) {
            synchronized (PanoramaSimulator.this) {
                return mayEdit(name, group) && reorder(name, group, rulebase, rule, where, other);
            }
        }

        /** The name is taken over by another rule: same place and content, another UUID. */
        public boolean replaceWithAnotherUuid(String group, String rulebase, String rule) {
            synchronized (PanoramaSimulator.this) {
                List<Entry> rules = list(candidate, group, rulebase);
                Entry old = find(rules, rule);
                if (!mayEdit(name, group) || old == null) {
                    return false;
                }
                Entry other = new Entry(rule, UUID.randomUUID().toString(), old.fields);
                change(name, group, rulebase, rule, ChangeType.EDIT, Set.of(), target -> {
                    Entry there = find(target, rule);
                    if (there != null) {
                        target.set(target.indexOf(there), other.copy());
                    }
                });
                return true;
            }
        }

        /**
         * A commit of this administrator is running when ours arrives: our next commit job is queued, {@code PEND}, for
         * that many later requests and then runs.
         */
        public void commitRunningFor(int laterRequests) {
            synchronized (PanoramaSimulator.this) {
                queueNext = laterRequests;
            }
        }

        /** A full commit of this administrator's own pending changes. */
        public void commit() {
            synchronized (PanoramaSimulator.this) {
                carry(pending.stream().filter(change -> change.account().equals(name)).toList());
            }
        }
    }

    public Administrator administrator(String name) {
        return new Administrator(name);
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    @Override
    Map<String, Object> parameters(Http http) {
        Map<String, Object> form = new LinkedHashMap<>();
        for (String pair : http.body().split("&")) {
            int equals = pair.indexOf('=');
            if (equals < 1) {
                throw new Violation("body is not a form");
            }
            String key = URLDecoder.decode(pair.substring(0, equals), StandardCharsets.UTF_8);
            if (form.put(key, URLDecoder.decode(pair.substring(equals + 1), StandardCharsets.UTF_8)) != null) {
                throw new Violation("field given twice: " + key);
            }
        }
        return form;
    }

    @Override
    RuleChangeRequestKind classify(Http http, Map<String, Object> form) {
        if (!"POST".equals(http.method()) || !"/api/".equals(http.path())) {
            throw new Violation("not a POST to /api/");
        }
        if (!http.headers().getOrDefault("content-type", "").startsWith("application/x-www-form-urlencoded")) {
            throw new Violation("not form encoded");
        }
        String type = text(form, "type");
        if ("keygen".equals(type)) {
            only(form, "type", "user", "password");
            if (http.headers().containsKey("x-pan-key")) {
                throw new Violation("sign-in with a key");
            }
            return RuleChangeRequestKind.PAN_KEYGEN;
        }
        if (!http.headers().containsKey("x-pan-key")) {
            throw new Violation("no key in the header X-PAN-KEY");
        }
        return switch (type) {
            case "op" -> classifyOp(form);
            case "config" -> classifyConfig(form);
            case "commit" -> {
                if (!form.containsKey("action")) {
                    only(form, "type", "cmd");
                    if (!"<commit></commit>".equals(text(form, "cmd"))) {
                        throw new Violation("not the commit of everything to the manager");
                    }
                    yield RuleChangeRequestKind.PAN_COMMIT_ALL;
                }
                only(form, "type", "action", "cmd");
                if (!"partial".equals(text(form, "action")) || !COMMIT_CMD.matcher(text(form, "cmd")).matches()) {
                    throw new Violation("not the partial commit of one account and one device group");
                }
                yield RuleChangeRequestKind.PAN_COMMIT;
            }
            default -> throw new Violation("type " + type);
        };
    }

    private RuleChangeRequestKind classifyOp(Map<String, Object> form) {
        String cmd = text(form, "cmd");
        if (cmd.equals(LOCK_REMOVE) || cmd.startsWith(LOCK_ADD_HEAD) && cmd.endsWith(LOCK_ADD_TAIL)) {
            only(form, "type", "cmd", "vsys");
            SimXml.parse(cmd);
            return cmd.equals(LOCK_REMOVE) ? RuleChangeRequestKind.PAN_LOCK_REMOVE : RuleChangeRequestKind.PAN_LOCK_ADD;
        }
        only(form, "type", "cmd");
        if (JOB_CMD.matcher(cmd).matches()) {
            return RuleChangeRequestKind.PAN_JOB;
        }
        if (cmd.equals(HIERARCHY)) {
            return RuleChangeRequestKind.PAN_HIERARCHY;
        }
        if (cmd.equals(VALIDATE)) {
            return RuleChangeRequestKind.PAN_VALIDATE;
        }
        if (cmd.startsWith(REVERT_HEAD) && cmd.endsWith(REVERT_TAIL)) {
            SimXml.parse(cmd);
            return RuleChangeRequestKind.PAN_REVERT;
        }
        RuleChangeRequestKind kind = OP_READS.get(cmd);
        if (kind == null) {
            throw new Violation("command " + cmd);
        }
        return kind;
    }

    private RuleChangeRequestKind classifyObject(Matcher xpath, Map<String, Object> form) {
        boolean shared = text(form, "xpath").startsWith("/config/shared/");
        String container = xpath.group(3);
        String name = xpath.group(4);
        String action = text(form, "action");
        if ("get".equals(action) || "show".equals(action)) {
            only(form, "type", "action", "xpath");
            if (name != null) {
                throw new Violation(action + " of one object");
            }
            return CONTAINERS.get(container);
        }
        if (shared || name == null || !Set.of("address", "service").contains(container)) {
            throw new Violation(action + " on " + container + " of " + (shared ? "Shared" : "a device group"));
        }
        if ("delete".equals(action)) {
            only(form, "type", "action", "xpath");
            return RuleChangeRequestKind.PAN_DELETE_OBJECT;
        }
        if (!"set".equals(action)) {
            throw new Violation("action " + action);
        }
        only(form, "type", "action", "xpath", "element");
        Set<String> fields = parseFields(text(form, "element")).keySet();
        if ("service".equals(container) && fields.equals(Set.of("protocol"))) {
            return RuleChangeRequestKind.PAN_ADD_SERVICE;
        }
        if ("address".equals(container) && fields.equals(Set.of("ip-netmask"))) {
            return RuleChangeRequestKind.PAN_ADD_ADDRESS;
        }
        if ("address".equals(container) && fields.equals(Set.of("ip-range"))) {
            return RuleChangeRequestKind.PAN_ADD_RANGE;
        }
        throw new Violation("set of " + fields + " on " + container);
    }

    private RuleChangeRequestKind classifyConfig(Map<String, Object> form) {
        Matcher object = OBJECT_XPATH.matcher(text(form, "xpath"));
        if (object.matches()) {
            return classifyObject(object, form);
        }
        Matcher xpath = XPATH.matcher(text(form, "xpath"));
        if (!xpath.matches()) {
            throw new Violation("path " + text(form, "xpath"));
        }
        boolean oneRule = either(xpath, 4) != null;
        boolean description = xpath.group(6) != null;
        String action = text(form, "action");
        if (description && !"delete".equals(action)) {
            throw new Violation(action + " on a description");
        }
        if ("get".equals(action) || "show".equals(action)) {
            only(form, "type", "action", "xpath");
            return "get".equals(action) ? RuleChangeRequestKind.PAN_RULES_CANDIDATE : RuleChangeRequestKind.PAN_RULES_RUNNING;
        }
        if (!oneRule) {
            throw new Violation(action + " on the whole rulebase");
        }
        switch (action) {
            case "delete" -> {
                only(form, "type", "action", "xpath");
                return description ? RuleChangeRequestKind.PAN_REMOVE_DESCRIPTION : RuleChangeRequestKind.PAN_DELETE;
            }
            case "move" -> {
                only(form, "type", "action", "xpath", "where", "dst");
                if (!Set.of("before", "after").contains(text(form, "where"))) {
                    throw new Violation("move " + text(form, "where"));
                }
                return RuleChangeRequestKind.PAN_MOVE;
            }
            case "set" -> {
                only(form, "type", "action", "xpath", "element");
                Map<String, String> fields = parseFields(text(form, "element"));
                if (Set.of("description").equals(fields.keySet())) {
                    return RuleChangeRequestKind.PAN_SET_DESCRIPTION;
                }
                if (Set.of("disabled", "description").containsAll(fields.keySet())) {
                    if ("<disabled>yes</disabled>".equals(fields.get("disabled"))) {
                        return RuleChangeRequestKind.PAN_DISABLE;
                    }
                    if ("<disabled>no</disabled>".equals(fields.get("disabled"))) {
                        return RuleChangeRequestKind.PAN_ENABLE;
                    }
                    throw new Violation("set without disabled yes or no");
                }
                if (!fields.keySet().containsAll(RULE_PARTS) || fields.containsKey("entry")) {
                    throw new Violation("set of " + fields.keySet());
                }
                return RuleChangeRequestKind.PAN_CREATE;
            }
            default -> throw new Violation("action " + action);
        }
    }

    @Override
    String accountOf(Http http, Map<String, Object> form) {
        String key = http.headers().get("x-pan-key");
        if (key != null) {
            return keys.get(key);
        }
        return form.get("user") instanceof String user ? user : null;
    }

    @Override
    Answer handle(RuleChangeRequestKind kind, Http http, Map<String, Object> form, SimFault jobFault) {
        if (kind == RuleChangeRequestKind.PAN_KEYGEN) {
            Account account = accounts.get(text(form, "user"));
            if (account == null || !account.password().equals(text(form, "password"))) {
                return new Answer(403, "application/xml",
                        "<response status=\"error\" code=\"403\"><result><msg>Invalid Credential</msg></result></response>");
            }
            String key = UUID.randomUUID().toString().replace("-", "");
            keys.put(key, text(form, "user"));
            return success("<key>" + key + "</key>");
        }
        String account = keys.get(http.headers().get("x-pan-key"));
        if (account == null) {
            return new Answer(403, "application/xml",
                    "<response status=\"error\" code=\"403\"><result><msg>Invalid Credential</msg></result></response>");
        }
        if (kind.changes() && !accounts.get(account).write()) {
            return error("16", "Unauthorized request");
        }
        String scripted = scripted(kind);
        if (scripted != null) {
            return new Answer(200, "application/xml", "<response status=\"success\">" + scripted + "</response>");
        }
        return switch (kind) {
            case PAN_SYSTEM_INFO -> success("<system><hostname>MGR-TANGO-01</hostname><model>Panorama</model>"
                    + "<sw-version>11.1.0</sw-version></system>");
            case PAN_PENDING_CHANGES -> success(pending.isEmpty() ? "no" : "yes");
            case PAN_CHANGE_SUMMARY -> changeSummary();
            case PAN_CONFIG_LOCKS -> locks("config-locks", configLocks);
            case PAN_COMMIT_LOCKS -> locks("commit-locks", commitLocks);
            case PAN_JOB -> job(text(form, "cmd"));
            case PAN_LOCK_ADD, PAN_LOCK_REMOVE -> lock(kind, account, text(form, "vsys"), text(form, "cmd"));
            case PAN_COMMIT -> commit(account, text(form, "cmd"), jobFault);
            case PAN_COMMIT_ALL -> commitEverything(account, jobFault);
            case PAN_HIERARCHY -> hierarchy();
            case PAN_VALIDATE -> validate(account, jobFault);
            case PAN_REVERT -> revert(account, text(form, "cmd"));
            default -> OBJECT_XPATH.matcher(text(form, "xpath")).matches() ? objectConfig(kind, account, form)
                    : config(kind, account, form);
        };
    }

    private Answer config(RuleChangeRequestKind kind, String account, Map<String, Object> form) {
        Matcher xpath = XPATH.matcher(text(form, "xpath"));
        if (!xpath.matches()) {
            throw new Violation("path");
        }
        String group = either(xpath, 1);
        String rulebase = xpath.group(3);
        String rule = either(xpath, 4);
        if (!groups.contains(group)) {
            return kind == RuleChangeRequestKind.PAN_RULES_CANDIDATE ? missingCandidateNode()
                    : error("7", "No such node");
        }
        if (kind == RuleChangeRequestKind.PAN_RULES_CANDIDATE) {
            return read(list(candidate, group, rulebase), rule, group, rulebase, true);
        }
        if (kind == RuleChangeRequestKind.PAN_RULES_RUNNING) {
            return read(list(running, group, rulebase), rule, group, rulebase, false);
        }
        if (!mayEdit(account, group)) {
            return error("14", "Operation not possible: " + group + " is locked by " + configLocks.get(group).account());
        }
        boolean done = switch (kind) {
            case PAN_DISABLE, PAN_ENABLE, PAN_SET_DESCRIPTION, PAN_CREATE -> {
                Map<String, String> fields = parseFields(text(form, "element"));
                String description = fields.get("description");
                if (description != null && SimXml.parse(description).getTextContent().length() > behaviour.descriptionLimit()) {
                    yield false;
                }
                if (find(list(candidate, group, rulebase), rule) != null) {
                    yield edit(account, group, rulebase, rule, fields);
                }
                if (kind != RuleChangeRequestKind.PAN_CREATE) {
                    // A real set on a missing entry would create a rule of nothing but these fields.
                    yield false;
                }
                String stored = deletedUuids.get(group + "/" + rulebase + "/" + rule);
                create(account, group, rulebase, rule,
                        behaviour.recreatedUuid() == PanBehaviour.RecreatedUuid.THE_STORED_ONE && stored != null ? stored
                                : UUID.randomUUID().toString(),
                        fields);
                yield true;
            }
            case PAN_REMOVE_DESCRIPTION -> removeField(account, group, rulebase, rule, "description");
            case PAN_DELETE -> remove(account, group, rulebase, rule);
            case PAN_MOVE -> reorder(account, group, rulebase, rule, text(form, "where"), text(form, "dst"));
            default -> throw new Violation("not a configuration request");
        };
        return done ? new Answer(200, "application/xml",
                "<response status=\"success\" code=\"20\"><msg>command succeeded</msg></response>")
                : error("12", "Invalid command: the object is missing or a value is refused");
    }

    private Answer objectConfig(RuleChangeRequestKind kind, String account, Map<String, Object> form) {
        Matcher xpath = OBJECT_XPATH.matcher(text(form, "xpath"));
        if (!xpath.matches()) {
            throw new Violation("path");
        }
        boolean shared = text(form, "xpath").startsWith("/config/shared/");
        String scope = shared ? SHARED : either(xpath, 1);
        String container = xpath.group(3);
        String name = xpath.group(4);
        boolean candidateView = "get".equals(form.get("action"));
        if (!shared && !groups.contains(scope)) {
            return candidateView ? missingCandidateNode() : error("7", "No such node");
        }
        if (name == null) {
            List<Entry> entries = objects(candidateView ? candidate : running, scope, container);
            if (entries.isEmpty()) {
                return candidateView ? missingCandidateNode() : error("7", "No such node");
            }
            boolean marks = candidateView
                    && behaviour.candidateMarks() == PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES;
            StringBuilder all = new StringBuilder("<" + container + ">");
            entries.forEach(entry -> all.append(renderObject(entry, scope, container, marks)));
            return success("total-count=\"1\" count=\"1\"", all.append("</").append(container).append('>').toString());
        }
        if (!mayEdit(account, scope)) {
            return error("14", "Operation not possible: " + scope + " is locked by " + configLocks.get(scope).account());
        }
        List<Entry> entries = objects(candidate, scope, container);
        Entry there = find(entries, name);
        if (kind == RuleChangeRequestKind.PAN_DELETE_OBJECT) {
            if (there == null) {
                return error("7", "Object doesn't exist");
            }
            if (referenced(name)) {
                return error("10", name + " cannot be deleted because of references");
            }
            change(account, scope, container, name, ChangeType.DELETE, Set.of(),
                    rules -> rules.removeIf(other -> other.name.equals(name)));
        } else if (there == null) {
            createObject(account, scope, container, name, parseFields(text(form, "element")));
        } else {
            // A real set on an existing object changes it.
            edit(account, scope, container, name, parseFields(text(form, "element")));
        }
        return new Answer(200, "application/xml",
                "<response status=\"success\" code=\"20\"><msg>command succeeded</msg></response>");
    }

    private void createObject(String account, String group, String container, String name, Map<String, String> fields) {
        objects(candidate, group, container);
        objects(running, group, container);
        create(account, group, container, name, "", fields);
    }

    /** Whether a rule or a group of any candidate names the object. */
    private boolean referenced(String name) {
        String member = "<member>" + SimXml.escape(name) + "</member>";
        return candidate.values().stream().flatMap(List::stream)
                .anyMatch(entry -> entry.fields.values().stream().anyMatch(field -> field.contains(member)));
    }

    private String renderObject(Entry entry, String scope, String container, boolean marks) {
        String mark = "";
        for (Change change : pending) {
            if (marks && change.group().equals(scope) && change.rulebase().equals(container)
                    && change.rule().equals(entry.name)) {
                mark = " admin=\"" + SimXml.escape(change.account()) + "\" dirtyId=\"" + change.sequence()
                        + "\" time=\"2026/12/26 10:00:00\"";
            }
        }
        return "<entry name=\"" + SimXml.escape(entry.name) + "\"" + mark + ">" + String.join("", entry.fields.values())
                + "</entry>";
    }

    private Answer hierarchy() {
        StringBuilder out = new StringBuilder("<dg-hierarchy>");
        children("", out);
        return success(out.append("</dg-hierarchy>").toString());
    }

    private void children(String parent, StringBuilder out) {
        parents.forEach((group, above) -> {
            if (above.equals(parent)) {
                out.append("<dg name=\"").append(SimXml.escape(group)).append("\">");
                children(group, out);
                out.append("</dg>");
            }
        });
    }

    private Answer validate(String account, SimFault jobFault) {
        int id = jobs.size() + 1;
        Job job = new Job(account, List.of(), jobFault, jobLength());
        job.validation = true;
        jobs.put(id, job);
        return new Answer(200, "application/xml", "<response status=\"success\" code=\"19\"><result><msg><line>"
                + "Validate job enqueued with jobid " + id + "</line></msg><job>" + id + "</job></result></response>");
    }

    /** Every uncommitted change of the account in the device group goes; what others changed stays. */
    private Answer revert(String account, String cmd) {
        if (!cmd.startsWith(REVERT_HEAD + SimXml.escape(account) + "</member></admin>")) {
            throw new Violation("a revert for another account");
        }
        String group = SimXml.parse(cmd).getElementsByTagName("device-group").item(0).getTextContent();
        if (!mayEdit(account, group)) {
            return error("14", "Operation not possible: " + group + " is locked");
        }
        pending = new ArrayList<>(pending.stream()
                .filter(change -> !(change.group().equals(group) && change.account().equals(account))).toList());
        candidate.keySet().stream().filter(key -> key.startsWith(group + "/")).toList().forEach(key -> {
            List<Entry> rebuilt = new ArrayList<>(running.getOrDefault(key, List.of()).stream().map(Entry::copy).toList());
            pending.stream().filter(change -> key.equals(change.group() + "/" + change.rulebase()))
                    .forEach(change -> change.apply().accept(rebuilt));
            candidate.put(key, rebuilt);
        });
        return success("<msg><line>Config reverted</line></msg>");
    }

    private Answer read(List<Entry> rules, String rule, String group, String rulebase, boolean marked) {
        boolean marks = marked && behaviour.candidateMarks() == PanBehaviour.CandidateMarks.CHANGE_ATTRIBUTES;
        if (rule != null) {
            Entry entry = find(rules, rule);
            if (entry == null) {
                return marked ? missingCandidateNode() : error("7", "No such node");
            }
            return success("total-count=\"1\" count=\"1\"", render(entry, group, rulebase, marks));
        }
        // A section that holds no rule is a node that is not there. How the running view of a real Panorama answers a
        // section that is there and holds no rule is not known.
        if (rules.isEmpty()) {
            return marked ? missingCandidateNode() : error("7", "No such node");
        }
        StringBuilder all = new StringBuilder("<rules>");
        rules.forEach(entry -> all.append(render(entry, group, rulebase, marks)));
        return success("total-count=\"1\" count=\"1\"", all.append("</rules>").toString());
    }

    private static Answer missingCandidateNode() {
        return new Answer(200, "application/xml",
                "<response status=\"success\" code=\"7\"><result total-count=\"0\" count=\"0\"/></response>");
    }

    private String render(Entry entry, String group, String rulebase, boolean marks) {
        Set<String> changed = new LinkedHashSet<>();
        String mark = "";
        for (Change change : pending) {
            if (marks && change.group().equals(group) && change.rulebase().equals(rulebase) && change.rule().equals(entry.name)) {
                mark = " admin=\"" + SimXml.escape(change.account()) + "\" dirtyId=\"" + change.sequence()
                        + "\" time=\"2026/12/26 10:00:00\"";
                changed.addAll(change.fields());
            }
        }
        StringBuilder out = new StringBuilder("<entry name=\"").append(SimXml.escape(entry.name)).append("\" uuid=\"")
                .append(entry.uuid).append('"').append(mark).append('>');
        for (Map.Entry<String, String> field : entry.fields.entrySet()) {
            String xml = field.getValue();
            if (changed.contains(field.getKey())) {
                int name = field.getKey().length() + 1;
                xml = xml.substring(0, name) + mark + xml.substring(name);
            }
            out.append(xml);
        }
        return out.append("</entry>").toString();
    }

    private Answer changeSummary() {
        if (behaviour.changeSummary() == PanBehaviour.ChangeSummary.DEVICE_GROUPS_AS_TEXT) {
            return success(textSummary());
        }
        if (pending.isEmpty()) {
            return success("<summary/>");
        }
        StringBuilder out = new StringBuilder("<summary><device-group>");
        pending.stream().map(Change::group).distinct()
                .forEach(group -> out.append("<member>").append(SimXml.escape(group)).append("</member>"));
        out.append("</device-group>");
        if (behaviour.changeSummary() == PanBehaviour.ChangeSummary.DEVICE_GROUPS_AND_ADMINISTRATORS) {
            out.append("<admins>");
            pending.stream().map(Change::account).distinct()
                    .forEach(name -> out.append("<member>").append(SimXml.escape(name)).append("</member>"));
            out.append("</admins>");
        }
        return success(out.append("</summary>").toString());
    }

    /** The one recorded layout; with nothing pending a blank result, which is not recorded. */
    private String textSummary() {
        if (pending.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder("\n\nDevice groups:\n");
        pending.stream().map(Change::group).distinct().forEach(group -> out.append(SimXml.escape(group)).append('\n'));
        return out.append("\nShared configuration\n\nDevice and network configuration\n\nOther configuration\n")
                .toString();
    }

    private Answer locks(String list, Map<String, Lock> locks) {
        if (locks.isEmpty()) {
            return success("<" + list + "/>");
        }
        StringBuilder out = new StringBuilder("<" + list + ">");
        locks.forEach((group, lock) -> out.append("<entry name=\"").append(SimXml.escape(lock.account())).append("\"><vsys>")
                .append(SimXml.escape(group)).append("</vsys><comment>").append(SimXml.escape(lock.comment()))
                .append("</comment></entry>"));
        return success(out.append("</").append(list).append('>').toString());
    }

    private Answer lock(RuleChangeRequestKind kind, String account, String group, String cmd) {
        if (!groups.contains(group)) {
            return error("7", "No such device group");
        }
        Lock held = configLocks.get(group);
        if (kind == RuleChangeRequestKind.PAN_LOCK_ADD) {
            if (held != null) {
                return error("14", "Config is already locked by " + held.account());
            }
            configLocks.put(group, new Lock(account, SimXml.parse(cmd).getTextContent()));
            return success("<msg>Successfully acquired lock</msg>");
        }
        if (held == null || !held.account().equals(account)) {
            return error("14", "Config is not locked by " + account);
        }
        configLocks.remove(group);
        return success("<msg>Successfully released lock</msg>");
    }

    private Answer commit(String account, String cmd, SimFault jobFault) {
        Matcher command = COMMIT_CMD.matcher(cmd);
        if (!command.matches() || !command.group(1).equals(SimXml.escape(account))) {
            throw new Violation("a partial commit for another account");
        }
        String group = SimXml.parse(cmd).getElementsByTagName("device-group").item(0).getTextContent();
        Lock blocking = commitLocks.get(group);
        if (blocking != null && !blocking.account().equals(account)) {
            return error("13", "Another administrator holds the commit lock: " + blocking.account());
        }
        boolean others = behaviour.commitCarries() == PanBehaviour.CommitCarries.ALSO_OTHERS_MOVES_AND_DELETES;
        List<Change> carried = pending.stream()
                .filter(change -> change.group().equals(group))
                .filter(change -> change.account().equals(account)
                        || others && (change.type() == ChangeType.MOVE || change.type() == ChangeType.DELETE))
                .toList();
        return enqueue(account, carried, jobFault);
    }

    /** Everything that is not committed, whoever wrote it, in every device group; it goes to no firewall. */
    private Answer commitEverything(String account, SimFault jobFault) {
        for (Lock blocking : commitLocks.values()) {
            if (!blocking.account().equals(account)) {
                return error("13", "Another administrator holds the commit lock: " + blocking.account());
            }
        }
        return enqueue(account, List.copyOf(pending), jobFault);
    }

    private Answer enqueue(String account, List<Change> carried, SimFault jobFault) {
        if (carried.isEmpty()) {
            return new Answer(200, "application/xml",
                    "<response status=\"success\" code=\"19\"><msg>There are no changes to commit.</msg></response>");
        }
        int id = jobs.size() + 1;
        Job job = new Job(account, carried, jobFault, jobLength());
        job.queued = queueNext;
        queueNext = 0;
        jobs.put(id, job);
        return new Answer(200, "application/xml", "<response status=\"success\" code=\"19\"><result><msg><line>"
                + "Commit job enqueued with jobid " + id + "</line></msg><job>" + id + "</job></result></response>");
    }

    private Answer job(String cmd) {
        Matcher command = JOB_CMD.matcher(cmd);
        Job job = command.matches() ? jobs.get(Integer.parseInt(command.group(1))) : null;
        if (job == null) {
            return error("7", "job not found");
        }
        return success("<job><id>" + command.group(1) + "</id><user>" + SimXml.escape(job.account) + "</user><type>Commit</type>"
                + "<status>" + (job.finished ? "FIN" : job.queued > 0 ? "PEND" : "ACT") + "</status><result>"
                + job.result + "</result><progress>"
                + (job.finished ? 100 : 50) + "</progress><details>"
                + (job.line.isEmpty() ? "" : "<line>" + job.line + "</line>") + "</details><warnings>"
                + (job.warning.isEmpty() ? "" : "<line>" + job.warning + "</line>") + "</warnings>"
                + (job.error.isEmpty() ? "" : "<errors><line>" + job.error + "</line></errors>") + "</job>");
    }

    @Override
    void tick() {
        for (Job job : jobs.values()) {
            if (job.finished || neverEnds(job)) {
                continue;
            }
            if (job.queued > 0) {
                job.queued--;
            } else if (job.remaining == 0) {
                finish(job);
            } else {
                job.remaining--;
            }
        }
    }

    private static boolean neverEnds(Job job) {
        return job.fault != null && job.fault.type() == SimFault.Type.JOB_NEVER_ENDS;
    }

    private void finish(Job job) {
        job.finished = true;
        SimFault.Type type = job.fault == null ? null : job.fault.type();
        if (type == SimFault.Type.JOB_FAILS) {
            job.result = "FAIL";
            job.line = "Commit failed";
            return;
        }
        if (job.validation) {
            job.result = validationFails ? "FAIL" : "OK";
            job.line = validationFails ? "Validation failed" : "Configuration is valid";
            job.warning = validationWarning;
            job.error = validationError;
            return;
        }
        job.result = "OK";
        job.line = "Configuration committed successfully";
        if (type == SimFault.Type.JOB_PARTLY) {
            job.warning = "Some changes were not committed";
            carry(job.carried.subList(0, job.carried.size() / 2));
            return;
        }
        carry(job.carried);
    }

    private void carry(List<Change> carried) {
        for (Change change : carried) {
            change.apply().accept(change.rulebase().equals(PRE) || change.rulebase().equals(POST)
                    ? list(running, change.group(), change.rulebase())
                    : objects(running, change.group(), change.rulebase()));
        }
        List<Change> left = new ArrayList<>(pending);
        left.removeAll(carried);
        pending = left;
    }

    // ---- changes of the candidate -------------------------------------------------------------------------------

    private boolean mayEdit(String account, String group) {
        Lock lock = configLocks.get(group);
        return lock == null || lock.account().equals(account) || behaviour.lockStops() == PanBehaviour.LockStops.NOTHING;
    }

    private void change(String account, String group, String rulebase, String rule, ChangeType type, Set<String> fields,
            Consumer<List<Entry>> apply) {
        apply.accept(rulebase.equals(PRE) || rulebase.equals(POST) ? list(candidate, group, rulebase)
                : objects(candidate, group, rulebase));
        pending.add(new Change(++sequence, account, group, rulebase, rule, type, fields, apply));
    }

    /** {@code rulebase} is pre, post or the name of an object container. */
    private boolean edit(String account, String group, String rulebase, String rule, Map<String, String> fields) {
        if (find(candidate.getOrDefault(group + "/" + rulebase, List.of()), rule) == null) {
            return false;
        }
        change(account, group, rulebase, rule, ChangeType.EDIT, fields.keySet(), rules -> {
            Entry entry = find(rules, rule);
            if (entry != null) {
                entry.fields.putAll(fields);
            }
        });
        return true;
    }

    private boolean removeField(String account, String group, String rulebase, String rule, String field) {
        if (find(list(candidate, group, rulebase), rule) == null) {
            return false;
        }
        change(account, group, rulebase, rule, ChangeType.EDIT, Set.of(), rules -> {
            Entry entry = find(rules, rule);
            if (entry != null) {
                entry.fields.remove(field);
            }
        });
        return true;
    }

    private void create(String account, String group, String rulebase, String rule, String uuid, Map<String, String> fields) {
        Entry entry = new Entry(rule, uuid, fields);
        change(account, group, rulebase, rule, ChangeType.ADD, fields.keySet(), rules -> {
            if (find(rules, rule) == null) {
                rules.add(entry.copy());
            }
        });
    }

    private boolean remove(String account, String group, String rulebase, String rule) {
        Entry entry = find(list(candidate, group, rulebase), rule);
        if (entry == null) {
            return false;
        }
        deletedUuids.put(group + "/" + rulebase + "/" + rule, entry.uuid);
        change(account, group, rulebase, rule, ChangeType.DELETE, Set.of(),
                rules -> rules.removeIf(other -> other.name.equals(rule)));
        return true;
    }

    private boolean reorder(String account, String group, String rulebase, String rule, String where, String other) {
        List<Entry> rules = list(candidate, group, rulebase);
        if (find(rules, rule) == null || find(rules, other) == null || rule.equals(other)) {
            return false;
        }
        change(account, group, rulebase, rule, ChangeType.MOVE, Set.of(), target -> {
            Entry moved = find(target, rule);
            if (moved == null || find(target, other) == null) {
                return;
            }
            target.remove(moved);
            target.add(target.indexOf(find(target, other)) + ("after".equals(where) ? 1 : 0), moved);
        });
        return true;
    }

    // ---- small things -------------------------------------------------------------------------------------------

    @Override
    Answer refusal(SimFault fault) {
        return error(fault.code(), fault.message());
    }

    @Override
    Answer httpFailure(int status) {
        return new Answer(status, "text/html", "<html><body>simulated HTTP error " + status + "</body></html>");
    }

    @Override
    Answer violationAnswer() {
        return error("17", "Invalid command");
    }

    private static Answer success(String result) {
        return success("", result);
    }

    private static Answer success(String attributes, String result) {
        return new Answer(200, "application/xml", "<response status=\"success\"><result"
                + (attributes.isEmpty() ? "" : " " + attributes) + ">" + result + "</result></response>");
    }

    private static Answer error(String code, String message) {
        return new Answer(200, "application/xml", "<response status=\"error\" code=\"" + SimXml.escape(code)
                + "\"><msg><line>" + SimXml.escape(message) + "</line></msg></response>");
    }

    private static Map<String, String> parseFields(String element) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (Element child : SimXml.children(SimXml.parse("<fields>" + element + "</fields>"))) {
            if (fields.put(child.getTagName(), SimXml.write(child)) != null) {
                throw new Violation("field given twice: " + child.getTagName());
            }
        }
        if (fields.isEmpty()) {
            throw new Violation("empty element");
        }
        return fields;
    }

    private static String text(Map<String, Object> form, String key) {
        if (form.get(key) instanceof String value) {
            return value;
        }
        throw new Violation("field missing: " + key);
    }

    private static void only(Map<String, Object> form, String... names) {
        if (!form.keySet().equals(Set.of(names))) {
            throw new Violation("fields " + form.keySet() + " instead of " + List.of(names));
        }
    }

    private static String either(Matcher matcher, int first) {
        return matcher.group(first) != null ? matcher.group(first) : matcher.group(first + 1);
    }

    private static Entry find(List<Entry> rules, String name) {
        return rules.stream().filter(entry -> entry.name.equals(name)).findFirst().orElse(null);
    }

    private static List<Entry> objects(Map<String, List<Entry>> view, String scope, String container) {
        return view.computeIfAbsent(scope + "/" + container, key -> new ArrayList<>());
    }

    private static List<Entry> list(Map<String, List<Entry>> view, String group, String rulebase) {
        List<Entry> rules = view.get(group + "/" + rulebase);
        if (rules == null) {
            throw new IllegalArgumentException("no such device group or rulebase: " + group + " " + rulebase);
        }
        return rules;
    }

    private static List<Rule> snapshot(List<Entry> rules) {
        return rules.stream()
                .map(entry -> new Rule(entry.name, entry.uuid, String.join("", entry.fields.values())))
                .toList();
    }
}
