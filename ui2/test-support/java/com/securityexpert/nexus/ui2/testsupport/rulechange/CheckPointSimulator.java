package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * A simulated Check Point management server for the rule change jobs: domains with access layers, sections, rules in order
 * and packages; published state and one working copy per session; object locks; publish tasks. It answers C1-C7 of section 7
 * of the contract and W1-W10 of section 3 of {@code RULE_CHANGE_JOBS_CONTRACT_V2}. A session's changes, created objects
 * among them, are seen only by that session until they are published.
 *
 * <p>The answer shapes follow the management API's documented field names; none is taken from a recorded answer of a real
 * manager, so they have to be compared at the first real read.</p>
 */
public final class CheckPointSimulator extends SimulatedManager {

    /** A rule as a snapshot. {@code section} is the section's name or {@code null}; {@code inlineLayer} a layer UID or {@code null}. */
    public record Rule(String uid, String name, boolean enabled, String comments, List<String> source,
            List<String> destination, List<String> service, String action, String section, String inlineLayer) {
    }

    /** A session as the manager sees it. {@code loggedIn} is false after a logout that left it behind. */
    public record Session(String account, String domain, String name, boolean readOnly, boolean loggedIn, int changes) {
    }

    private static final Set<String> LOGIN = Set.of("user", "password", "domain", "read-only", "continue-last-session",
            "session-name", "session-description");
    /** What the manager takes with a read-write sign-in only. */
    private static final Set<String> WRITE_LOGIN_ONLY = Set.of("continue-last-session", "session-name",
            "session-description", "session-comments");
    private static final Set<String> STORED_FIELDS = Set.of("name", "source", "destination", "service", "action", "track",
            "enabled", "comments", "source-negate", "destination-negate", "service-negate", "install-on", "time", "vpn",
            "content", "content-direction", "content-negate", "inline-layer", "custom-fields", "action-settings", "user-check");

    private record Account(String password, boolean write) {
    }

    private static final class Entry {
        final String uid;
        final LinkedHashMap<String, Object> fields;
        final String section;

        Entry(String uid, Map<String, Object> fields, String section) {
            this.uid = uid;
            this.fields = new LinkedHashMap<>(fields);
            this.section = section;
        }

        Entry copy() {
            return new Entry(uid, fields, section);
        }
    }

    private record Layer(String uid, String name, String domain, List<Entry> published) {
    }

    private record PolicyPackage(String uid, String name, String domain, List<String> layers) {
    }

    /** {@code object} is the object a change created, else {@code null}; {@code rule} is then its UID. */
    private record Change(int sequence, SessionState session, String layer, String rule, Consumer<List<Entry>> apply,
            Map<String, Object> object) {
    }

    private static final class SessionState {
        final String account;
        final String domain;
        final String name;
        final boolean readOnly;
        /** The session's own identifier: the sign-in and {@code show-sessions} name the session by it. */
        final String uid = UUID.randomUUID().toString();
        final List<Change> changes = new ArrayList<>();
        final Set<String> locks = new java.util.LinkedHashSet<>();
        boolean loggedIn = true;

        SessionState(String account, String domain, String name, boolean readOnly) {
            this.account = account;
            this.domain = domain;
            this.name = name;
            this.readOnly = readOnly;
        }
    }

    private static final class Task {
        final SessionState session;
        final List<Change> carried;
        final SimFault fault;
        int remaining;
        String status = "in progress";

        Task(SessionState session, List<Change> carried, SimFault fault, int remaining) {
            this.session = session;
            this.carried = carried;
            this.fault = fault;
            this.remaining = remaining;
        }
    }

    private final CpBehaviour behaviour;
    private final Map<String, Account> accounts = new LinkedHashMap<>();
    private final Map<String, Layer> layers = new LinkedHashMap<>();
    private final Map<String, PolicyPackage> packages = new LinkedHashMap<>();
    private final Map<String, Map<String, Object>> objects = new LinkedHashMap<>();
    private final Map<String, SessionState> sessions = new LinkedHashMap<>();
    private final Map<String, Task> tasks = new LinkedHashMap<>();
    private final List<SessionState> all = new ArrayList<>();
    /** By name, the list the answer to its next creation carries. */
    private final Map<String, String> warned = new LinkedHashMap<>();
    /** By rule UID, the list its next delete answer carries beside {@code OK}. */
    private final Map<String, String> warnedChanges = new LinkedHashMap<>();
    private final Map<String, Object> refusalsAlsoSay = new LinkedHashMap<>();
    /** By account, the name {@code show-sessions} reports it under. */
    private final Map<String, String> reportedAs = new LinkedHashMap<>();
    /** By rule UID, the fields an answer about that rule leaves out. */
    private final Map<String, Set<String>> omitted = new LinkedHashMap<>();
    private boolean sessionsWithoutTotal;
    private boolean signInWithoutUid;
    private int sequence;

    public CheckPointSimulator(CpBehaviour behaviour) {
        this.behaviour = behaviour;
        object("Any", "CpmiAnyObject");
        object("Accept", "RulebaseAction");
        object("Drop", "RulebaseAction");
        object("Inner Layer", "Global");
        object("Log", "Track");
        object("None", "Track");
        object("Policy Targets", "Global");
    }

    // ---- set-up -------------------------------------------------------------------------------------------------

    public synchronized void account(String name, String password, boolean writeRight) {
        accounts.put(name, new Account(password, writeRight));
    }

    /** A network object; returns its UID. */
    public synchronized String object(String name, String type) {
        String uid = UUID.randomUUID().toString();
        objects.put(uid, map("uid", uid, "name", name, "type", type));
        return uid;
    }

    public synchronized String host(String name, String address) {
        String uid = object(name, "host");
        objects.get(uid).put("ipv4-address", address);
        return uid;
    }

    public synchronized String network(String name, String subnet, int maskLength) {
        String uid = object(name, "network");
        objects.get(uid).putAll(map("subnet4", subnet, "mask-length4", (long) maskLength));
        return uid;
    }

    /** {@code type} is {@code service-tcp} or {@code service-udp}. */
    public synchronized String service(String name, String type, String port) {
        String uid = object(name, type);
        objects.get(uid).putAll(map("port", port, "match-for-any", true));
        return uid;
    }

    /** {@code type} is {@code group} or {@code service-group}. */
    public synchronized String group(String name, String type, String... members) {
        String uid = object(name, type);
        objects.get(uid).put("members", List.of(members));
        return uid;
    }

    /** Changes one field of a published object, as another person's publish would; {@code members} takes a list of UIDs. */
    public synchronized void edit(String objectUid, String field, Object value) {
        objects.get(objectUid).put(field, value);
    }

    /** The published object of this name, or {@code null}. */
    public synchronized Map<String, Object> publishedObject(String name) {
        return objects.values().stream().filter(object -> name.equals(object.get("name"))).findFirst()
                .map(LinkedHashMap::new).orElse(null);
    }

    /** {@code show-sessions} names the account's sessions so, as a manager that writes an account its own way would. */
    public synchronized void reportAccountAs(String account, String reported) {
        reportedAs.put(account, reported);
    }

    /** Full answers about this rule leave the field out. */
    public synchronized void omitFromRule(String ruleUid, String field) {
        omitted.computeIfAbsent(ruleUid, uid -> new java.util.HashSet<>()).add(field);
    }

    public synchronized void answerSessionsWithoutTotal() {
        sessionsWithoutTotal = true;
    }

    /** The sign-in answer does not name the session. */
    public synchronized void signInWithoutSessionUid() {
        signInWithoutUid = true;
    }

    /** The next creation of an object or a rule of this name is accepted and answered with a warning. */
    public synchronized void warnCreationOf(String name) {
        warnCreationOf(name, "warnings");
    }

    /** As {@link #warnCreationOf(String)}, with the entry in this list and in no other. */
    public synchronized void warnCreationOf(String name, String list) {
        warned.put(name, list);
    }

    /**
     * The next disable, enable, comment or delete of this rule is carried out in the session and answered as accepted with one
     * entry in this list: {@code warnings}, {@code errors} or {@code blocking-errors}.
     */
    public synchronized void warnChangeOf(String ruleUid, String list) {
        warnedChanges.put(ruleUid, list);
    }

    /** Every ordered refusal ({@link SimFault#errorCode}) also carries this text in this list of its answer. */
    public synchronized void refusalsAlsoSay(String list, String text) {
        refusalsAlsoSay.put(list, List.of(map("message", text)));
    }

    /** An access layer of a domain; returns its UID. */
    public synchronized String layer(String domain, String name) {
        String uid = UUID.randomUUID().toString();
        layers.put(uid, new Layer(uid, name, domain, new ArrayList<>()));
        return uid;
    }

    /** A policy package of a domain; the same layer may stand in several. */
    public synchronized String policyPackage(String domain, String name, String... layerUids) {
        String uid = UUID.randomUUID().toString();
        packages.put(domain + "/" + name, new PolicyPackage(uid, name, domain, List.of(layerUids)));
        return uid;
    }

    /** A published accept rule with synthetic content at the end of the layer; {@code section} and {@code name} may be null. */
    public synchronized String rule(String layerUid, String section, String name) {
        String source = object("host-tango-" + objects.size(), "host");
        String destination = object("host-juliet-" + objects.size(), "host");
        Map<String, Object> fields = map("enabled", true, "comments", "", "source", List.of(source), "destination",
                List.of(destination), "service", List.of(uidOf("Any")), "action", uidOf("Accept"), "track",
                trackOf(uidOf("Log")), "install-on", List.of(uidOf("Policy Targets")), "time", List.of(uidOf("Any")));
        if (name != null) {
            fields.put("name", name);
        }
        String uid = UUID.randomUUID().toString();
        layerOf(layerUid).published().add(new Entry(uid, fields, section));
        return uid;
    }

    /** Makes a published rule the caller of an inline layer. */
    public synchronized void inlineLayer(String layerUid, String ruleUid, String inner) {
        Entry entry = find(layerOf(layerUid).published(), ruleUid);
        entry.fields.put("inline-layer", inner);
        entry.fields.put("action", uidOf("Inner Layer"));
    }

    public synchronized void comment(String layerUid, String ruleUid, String comments) {
        find(layerOf(layerUid).published(), ruleUid).fields.put("comments", comments);
    }

    public synchronized void enabled(String layerUid, String ruleUid, boolean enabled) {
        find(layerOf(layerUid).published(), ruleUid).fields.put("enabled", enabled);
    }

    /** The action of a published rule: {@code Accept} or {@code Drop}. */
    public synchronized void action(String layerUid, String ruleUid, String action) {
        find(layerOf(layerUid).published(), ruleUid).fields.put("action", uidOf(action));
    }

    /** One of the action settings of a published rule. */
    public synchronized void actionSetting(String layerUid, String ruleUid, String setting, Object value) {
        find(layerOf(layerUid).published(), ruleUid).fields.put("action-settings", map(setting, value));
    }

    /** Moves a published rule directly above another one. */
    public synchronized void moveAbove(String layerUid, String ruleUid, String neighbourUid) {
        List<Entry> rules = layerOf(layerUid).published();
        Entry moved = find(rules, ruleUid);
        rules.remove(moved);
        rules.add(rules.indexOf(find(rules, neighbourUid)), moved);
    }

    /** One setting of a published rule's track; {@code type} takes a track object's name. */
    public synchronized void track(String layerUid, String ruleUid, String setting, Object value) {
        Entry entry = find(layerOf(layerUid).published(), ruleUid);
        Map<String, Object> track = new LinkedHashMap<>();
        ((Map<?, ?>) entry.fields.get("track")).forEach((key, old) -> track.put(String.valueOf(key), old));
        track.put(setting, "type".equals(setting) ? uidOf(String.valueOf(value)) : value);
        entry.fields.put("track", track);
    }

    /** Sets {@code install-on} or {@code time} of a published rule to these objects. */
    public synchronized void references(String layerUid, String ruleUid, String field, String... objectUids) {
        find(layerOf(layerUid).published(), ruleUid).fields.put(field, List.of(objectUids));
    }

    /** Negates {@code source}, {@code destination}, {@code service} or {@code content} of a published rule. */
    public synchronized void negate(String layerUid, String ruleUid, String column) {
        find(layerOf(layerUid).published(), ruleUid).fields.put(column + "-negate", true);
    }

    private static Map<String, Object> trackOf(String type) {
        return map("type", type, "accounting", false, "alert", "none", "per-connection", true, "per-session", false,
                "enable-firewall-session", false);
    }

    // ---- state --------------------------------------------------------------------------------------------------

    /** The published rules: what an install would push. */
    public synchronized List<Rule> running(String layerUid) {
        return snapshot(layerOf(layerUid).published());
    }

    /** The published rules with every unpublished change of every session. */
    public synchronized List<Rule> candidate(String layerUid) {
        return snapshot(view(layerOf(layerUid), all));
    }

    public synchronized List<Session> sessions() {
        return all.stream().map(session -> new Session(session.account, session.domain, session.name, session.readOnly,
                session.loggedIn, session.changes.size())).toList();
    }

    public synchronized boolean locked(String ruleUid) {
        return all.stream().anyMatch(session -> holds(session, ruleUid));
    }

    public synchronized void finishTasks() {
        tasks.values().stream().filter(task -> "in progress".equals(task.status) && !neverEnds(task)).forEach(this::finish);
    }

    // ---- another administrator ----------------------------------------------------------------------------------

    /** Another person's session beside ours. Each change returns false when a lock refused it. */
    public final class Administrator {
        private final SessionState session;

        private Administrator(SessionState session) {
            this.session = session;
        }

        public boolean lock(String ruleUid) {
            synchronized (CheckPointSimulator.this) {
                if (lockedByOther(session, ruleUid)) {
                    return false;
                }
                session.locks.add(ruleUid);
                return true;
            }
        }

        public boolean set(String layerUid, String ruleUid, boolean enabled, String comments) {
            synchronized (CheckPointSimulator.this) {
                if (lockedByOther(session, ruleUid)) {
                    return false;
                }
                change(session, layerUid, ruleUid, edit(ruleUid, map("enabled", enabled, "comments", comments)));
                return true;
            }
        }

        public boolean delete(String layerUid, String ruleUid) {
            synchronized (CheckPointSimulator.this) {
                if (lockedByOther(session, ruleUid)) {
                    return false;
                }
                change(session, layerUid, ruleUid, rules -> rules.removeIf(entry -> entry.uid.equals(ruleUid)));
                return true;
            }
        }

        /** Publishes this session's changes at once and frees its locks. */
        public void publish() {
            synchronized (CheckPointSimulator.this) {
                carry(session, List.copyOf(session.changes));
                session.locks.clear();
            }
        }
    }

    public synchronized Administrator administrator(String account, String domain) {
        SessionState session = new SessionState(account, domain, "work of " + account, false);
        all.add(session);
        return new Administrator(session);
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    @Override
    Map<String, Object> parameters(Http http) {
        return SimJson.object(http.body());
    }

    @Override
    RuleChangeRequestKind classify(Http http, Map<String, Object> body) {
        if (!"POST".equals(http.method()) || !http.path().startsWith("/web_api/")) {
            throw new Violation("not a POST to /web_api/<command>");
        }
        if (!http.headers().getOrDefault("content-type", "").startsWith("application/json")) {
            throw new Violation("not JSON");
        }
        String command = http.path().substring("/web_api/".length());
        boolean sid = http.headers().containsKey("x-chkp-sid");
        if ("login".equals(command)) {
            if (sid) {
                throw new Violation("sign-in with a session");
            }
            only(body, loginFields(body));
            if (!Boolean.FALSE.equals(body.getOrDefault("continue-last-session", false))
                    || !(body.get("read-only") instanceof Boolean)) {
                throw new Violation("an earlier session is continued, or read-only is not said");
            }
            return RuleChangeRequestKind.CP_LOGIN;
        }
        if (!sid) {
            throw new Violation("no session in the header X-chkp-sid");
        }
        switch (command) {
            case "logout" -> {
                only(body, Set.of());
                return RuleChangeRequestKind.CP_LOGOUT;
            }
            case "show-access-rule" -> {
                only(body, Set.of("layer", "uid", "details-level"));
                level(body, "full");
                return RuleChangeRequestKind.CP_SHOW_RULE;
            }
            case "show-access-rulebase" -> {
                only(body, Set.of("uid", "limit", "offset", "details-level"));
                level(body, "standard");
                if (!Long.valueOf(500).equals(body.get("limit")) || !(body.get("offset") instanceof Long)) {
                    throw new Violation("limit is not 500 or offset is not a number");
                }
                return RuleChangeRequestKind.CP_SHOW_RULEBASE;
            }
            case "show-package" -> {
                only(body, Set.of("name"));
                return RuleChangeRequestKind.CP_SHOW_PACKAGE;
            }
            case "show-task" -> {
                only(body, Set.of("task-id", "details-level"));
                level(body, "full");
                return RuleChangeRequestKind.CP_SHOW_TASK;
            }
            case "show-objects" -> {
                if (body.containsKey("ip-only")) {
                    only(body, Set.of("type", "filter", "ip-only", "details-level", "limit"));
                    level(body, "full");
                    if (!Boolean.TRUE.equals(body.get("ip-only"))
                            || !("host".equals(body.get("type")) || "network".equals(body.get("type")))) {
                        throw new Violation("ip-only is not true, or the type is not host or network");
                    }
                } else {
                    only(body, Set.of("filter", "limit", "offset", "details-level"));
                    level(body, "standard");
                    if (!Long.valueOf(0).equals(body.get("offset"))) {
                        throw new Violation("offset is not 0");
                    }
                }
                limit(body);
                return RuleChangeRequestKind.CP_SHOW_OBJECTS;
            }
            case "show-object" -> {
                only(body, Set.of("uid", "details-level"));
                level(body, "full");
                return RuleChangeRequestKind.CP_SHOW_OBJECT;
            }
            case "show-sessions" -> {
                only(body, Set.of("limit", "details-level"));
                level(body, "full");
                limit(body);
                return RuleChangeRequestKind.CP_SHOW_SESSIONS;
            }
            case "add-host" -> {
                only(body, Set.of("name", "ip-address"));
                return RuleChangeRequestKind.CP_ADD_HOST;
            }
            case "add-network" -> {
                only(body, Set.of("name", "subnet", "mask-length"));
                return RuleChangeRequestKind.CP_ADD_NETWORK;
            }
            case "add-address-range" -> {
                only(body, Set.of("name", "ip-address-first", "ip-address-last"));
                return RuleChangeRequestKind.CP_ADD_RANGE;
            }
            case "add-service-tcp", "add-service-udp" -> {
                only(body, Set.of("name", "port", "match-for-any"));
                if (!Boolean.FALSE.equals(body.get("match-for-any"))) {
                    throw new Violation("match-for-any is not false");
                }
                return command.endsWith("tcp") ? RuleChangeRequestKind.CP_ADD_TCP : RuleChangeRequestKind.CP_ADD_UDP;
            }
            case "set-access-rule" -> {
                if (!body.containsKey("enabled")) {
                    only(body, Set.of("layer", "uid", "comments"));
                    if (!(body.get("comments") instanceof String)) {
                        throw new Violation("comments has another type");
                    }
                    return RuleChangeRequestKind.CP_SET_COMMENT;
                }
                only(body, Set.of("layer", "uid", "enabled", "comments"));
                if (!(body.get("enabled") instanceof Boolean enabled) || !(body.get("comments") instanceof String)) {
                    throw new Violation("enabled or comments has another type");
                }
                return enabled ? RuleChangeRequestKind.CP_ENABLE : RuleChangeRequestKind.CP_DISABLE;
            }
            case "delete-access-rule" -> {
                only(body, Set.of("layer", "uid"));
                return RuleChangeRequestKind.CP_DELETE;
            }
            case "add-access-rule" -> {
                for (String field : body.keySet()) {
                    if (!STORED_FIELDS.contains(field) && !"layer".equals(field) && !"position".equals(field)) {
                        throw new Violation("add-access-rule has no field " + field);
                    }
                }
                if (!body.containsKey("layer") || !(body.get("position") instanceof Map<?, ?> position) || position.size() != 1
                        || !(position.containsKey("above") || position.containsKey("below"))) {
                    throw new Violation("no layer, or the position is not above or below one rule");
                }
                return RuleChangeRequestKind.CP_ADD;
            }
            case "publish" -> {
                only(body, Set.of());
                return RuleChangeRequestKind.CP_PUBLISH;
            }
            case "discard" -> {
                only(body, Set.of());
                return RuleChangeRequestKind.CP_DISCARD;
            }
            default -> throw new Violation("command " + command);
        }
    }

    @Override
    String accountOf(Http http, Map<String, Object> body) {
        SessionState session = sessions.get(http.headers().get("x-chkp-sid"));
        if (session != null) {
            return session.account;
        }
        return body.get("user") instanceof String user ? user : null;
    }

    @Override
    Answer handle(RuleChangeRequestKind kind, Http http, Map<String, Object> body, SimFault jobFault) {
        if (kind == RuleChangeRequestKind.CP_LOGIN) {
            return login(body);
        }
        SessionState session = sessions.get(http.headers().get("x-chkp-sid"));
        if (session == null) {
            return error(401, "generic_err_wrong_session_id", "Wrong session id");
        }
        boolean writes = kind.changes();
        if (writes && (session.readOnly || !accounts.get(session.account).write())) {
            return error(403, "err_forbidden", "No permission to change the database");
        }
        return switch (kind) {
            case CP_LOGOUT -> logout(http.headers().get("x-chkp-sid"), session);
            case CP_SHOW_RULE -> showRule(session, body);
            case CP_SHOW_RULEBASE -> showRulebase(session, body);
            case CP_SHOW_PACKAGE -> showPackage(session, body);
            case CP_SHOW_TASK -> showTask(body);
            case CP_DISABLE, CP_ENABLE, CP_DELETE, CP_SET_COMMENT -> changeRule(kind, session, body);
            case CP_ADD -> addRule(session, body);
            case CP_SHOW_OBJECTS -> showObjects(session, body);
            case CP_SHOW_OBJECT -> showObject(session, body);
            case CP_SHOW_SESSIONS -> showSessions(session);
            case CP_ADD_HOST -> addObject(session, "host", body, map("ipv4-address", body.get("ip-address")));
            case CP_ADD_NETWORK -> addObject(session, "network", body,
                    map("subnet4", body.get("subnet"), "mask-length4", body.get("mask-length")));
            case CP_ADD_RANGE -> addObject(session, "address-range", body,
                    map("ipv4-address-first", body.get("ip-address-first"), "ipv4-address-last", body.get("ip-address-last")));
            case CP_ADD_TCP, CP_ADD_UDP -> addObject(session,
                    kind == RuleChangeRequestKind.CP_ADD_TCP ? "service-tcp" : "service-udp", body,
                    map("port", body.get("port"), "match-for-any", body.get("match-for-any")));
            case CP_PUBLISH -> publish(session, jobFault);
            case CP_DISCARD -> discard(session);
            default -> throw new Violation("not a Check Point request");
        };
    }

    private Answer login(Map<String, Object> body) {
        if (Boolean.TRUE.equals(body.get("read-only")) && WRITE_LOGIN_ONLY.stream().anyMatch(body::containsKey)) {
            return error(400, "generic_err_invalid_parameter", "Invalid parameter for a read-only login");
        }
        Account account = accounts.get(String.valueOf(body.get("user")));
        String domain = String.valueOf(body.get("domain"));
        if (account == null || !account.password().equals(body.get("password"))
                || layers.values().stream().noneMatch(layer -> layer.domain().equals(domain))) {
            return error(400, "err_login_failed", "Authentication to server failed.");
        }
        SessionState session = new SessionState(String.valueOf(body.get("user")), domain,
                body.get("session-name") instanceof String name ? name : "", (Boolean) body.get("read-only"));
        String sid = UUID.randomUUID().toString().replace("-", "");
        sessions.put(sid, session);
        all.add(session);
        Map<String, Object> answer = map("sid", sid, "uid", session.uid, "session-timeout", 600, "api-server-version",
                "1.9", "read-only", session.readOnly);
        if (signInWithoutUid) {
            answer.remove("uid");
        }
        return ok(answer);
    }

    private Answer logout(String sid, SessionState session) {
        sessions.remove(sid);
        session.loggedIn = false;
        if (behaviour.logoutWithChanges() == CpBehaviour.LogoutWithChanges.CHANGES_ARE_DISCARDED) {
            session.changes.clear();
            session.locks.clear();
        }
        if (session.changes.isEmpty() && session.locks.isEmpty()) {
            all.remove(session);
        }
        return ok(map("message", "OK"));
    }

    private Layer layerNamed(SessionState session, Object key) {
        return layers.values().stream()
                .filter(layer -> layer.domain().equals(session.domain))
                .filter(layer -> layer.uid().equals(key) || layer.name().equals(key))
                .findFirst().orElse(null);
    }

    private Answer showRule(SessionState session, Map<String, Object> body) {
        Layer layer = layerNamed(session, body.get("layer"));
        Entry entry = layer == null ? null : seen(layer, session, String.valueOf(body.get("uid")));
        if (entry == null) {
            return notFound(body.get("uid"));
        }
        return ok(full(session, layer, entry));
    }

    private Map<String, Object> full(SessionState session, Layer layer, Entry entry) {
        Map<String, Object> rule = map("uid", entry.uid, "type", "access-rule", "domain", map("name", session.domain),
                "layer", layer.uid());
        entry.fields.forEach((name, value) -> {
            switch (name) {
                case "source", "destination", "service", "install-on", "time" -> rule.put(name,
                        ((List<?>) value).stream().map(uid -> shown(session, String.valueOf(uid))).toList());
                case "action" -> rule.put(name, shown(session, String.valueOf(value)));
                case "track" -> {
                    Map<String, Object> track = new LinkedHashMap<>();
                    ((Map<?, ?>) value).forEach((key, one) -> track.put(String.valueOf(key),
                            "type".equals(key) ? shown(session, String.valueOf(one)) : one));
                    rule.put(name, track);
                }
                default -> rule.put(name, value);
            }
        });
        String lock = lockedByOther(session, entry.uid) ? "locked by other session"
                : holds(session, entry.uid) ? "locked by current session" : "unlocked";
        rule.put("meta-info", map("lock", lock, "validation-state", "ok"));
        // As the real manager answers (2026-12-27): what this session may do, and two fields that are empty on most rules.
        String allowed = String.valueOf(!session.readOnly);
        rule.put("available-actions", map("edit", allowed, "delete", allowed, "clone", "not_supported"));
        rule.putIfAbsent("tags", List.of());
        rule.putIfAbsent("service-resource", "");
        for (String field : List.of("vpn", "content")) {
            rule.putIfAbsent(field, List.of(objects.get(uidOf("Any"))));
        }
        for (String field : List.of("source-negate", "destination-negate", "service-negate", "content-negate")) {
            rule.putIfAbsent(field, false);
        }
        rule.putIfAbsent("content-direction", "any");
        rule.putIfAbsent("custom-fields", map("field-1", "", "field-2", "", "field-3", ""));
        rule.putIfAbsent("action-settings", map("enable-identity-captive-portal", false));
        omitted.getOrDefault(entry.uid, Set.of()).forEach(rule::remove);
        return rule;
    }

    private Answer showRulebase(SessionState session, Map<String, Object> body) {
        Layer layer = layerNamed(session, body.get("uid"));
        if (layer == null) {
            return notFound(body.get("uid"));
        }
        List<Entry> rules = view(layer, List.of(session));
        int offset = (int) Math.min((Long) body.get("offset"), rules.size());
        int end = Math.min(offset + 500, rules.size());
        List<Object> page = new ArrayList<>();
        List<Object> inSection = null;
        Map<String, Object> section = null;
        String current = null;
        Map<String, Object> used = new LinkedHashMap<>();
        for (int i = offset; i < end; i++) {
            Entry entry = rules.get(i);
            Map<String, Object> rule = map("uid", entry.uid, "type", "access-rule", "rule-number", i + 1);
            entry.fields.forEach((name, value) -> {
                rule.put(name, value);
                if (value instanceof List<?> uids) {
                    uids.forEach(uid -> used.put(String.valueOf(uid), shown(session, String.valueOf(uid))));
                } else if (value instanceof Map<?, ?> track && "track".equals(name)) {
                    String type = String.valueOf(track.get("type"));
                    used.put(type, objects.get(type));
                } else if (objects.containsKey(String.valueOf(value))) {
                    used.put(String.valueOf(value), objects.get(String.valueOf(value)));
                }
            });
            if (entry.section == null) {
                page.add(rule);
                current = null;
                continue;
            }
            if (!entry.section.equals(current)) {
                current = entry.section;
                inSection = new ArrayList<>();
                section = map("uid", UUID.nameUUIDFromBytes((layer.uid() + current).getBytes(java.nio.charset.StandardCharsets.UTF_8))
                        .toString(), "type", "access-section", "name", current, "from", i + 1, "to", i + 1, "rulebase", inSection);
                page.add(section);
            }
            inSection.add(rule);
            section.put("to", i + 1);
        }
        return ok(map("uid", layer.uid(), "name", layer.name(), "rulebase", page, "objects-dictionary",
                new ArrayList<>(used.values()), "from", rules.isEmpty() ? 0 : offset + 1, "to", end, "total", rules.size()));
    }

    private Answer showPackage(SessionState session, Map<String, Object> body) {
        PolicyPackage found = packages.get(session.domain + "/" + body.get("name"));
        if (found == null) {
            return notFound(body.get("name"));
        }
        return ok(map("uid", found.uid(), "name", found.name(), "type", "package", "access", true, "access-layers",
                found.layers().stream().map(uid -> map("uid", uid, "name", layerOf(uid).name(), "type", "access-layer")).toList()));
    }

    private Answer showTask(Map<String, Object> body) {
        Task task = tasks.get(String.valueOf(body.get("task-id")));
        if (task == null) {
            return notFound(body.get("task-id"));
        }
        return ok(map("tasks", List.of(map("task-id", body.get("task-id"), "task-name", "Publish operation", "status",
                task.status, "progress-percentage", "in progress".equals(task.status) ? 50 : 100, "suppressed", false,
                "task-details", List.of()))));
    }

    private Answer changeRule(RuleChangeRequestKind kind, SessionState session, Map<String, Object> body) {
        Layer layer = layerNamed(session, body.get("layer"));
        String uid = String.valueOf(body.get("uid"));
        if (layer == null || seen(layer, session, uid) == null) {
            return notFound(uid);
        }
        if (lockedByOther(session, uid)) {
            return error(409, "generic_err_object_locked", "An object is locked by another session.");
        }
        if (kind == RuleChangeRequestKind.CP_DELETE) {
            change(session, layer.uid(), uid, rules -> rules.removeIf(entry -> entry.uid.equals(uid)));
            return ok(warnedChange(uid, map("message", "OK")));
        }
        String comments = limited(String.valueOf(body.get("comments")));
        if (comments == null) {
            return tooLong();
        }
        Map<String, Object> fields = map("comments", comments);
        if (kind != RuleChangeRequestKind.CP_SET_COMMENT) {
            fields.put("enabled", body.get("enabled"));
        }
        change(session, layer.uid(), uid, edit(uid, fields));
        Map<String, Object> answer = full(session, layer, seen(layer, session, uid));
        return ok(warnedChange(uid, answer));
    }

    private Map<String, Object> warnedChange(String uid, Map<String, Object> answer) {
        String list = warnedChanges.remove(uid);
        if (list != null) {
            answer.put(list, List.of(map("message", "simulated change warning")));
        }
        return answer;
    }

    /**
     * The first field that repeats what the manager puts in by itself, or {@code null}. The real manager refused a request
     * that repeated them all (2026-12-27) without saying which one, so here each of them is refused.
     */
    private String repeated(Map<String, Object> body) {
        for (Map.Entry<String, Object> given : body.entrySet()) {
            Object value = given.getValue();
            boolean refused = switch (given.getKey()) {
                case "vpn", "content", "time" -> List.of(uidOf("Any")).equals(value) || uidOf("Any").equals(value);
                case "install-on" -> List.of(uidOf("Policy Targets")).equals(value);
                case "source-negate", "destination-negate", "service-negate", "content-negate" ->
                    Boolean.FALSE.equals(value);
                case "content-direction" -> "any".equals(value);
                case "custom-fields" -> value instanceof Map<?, ?> fields && fields.values().stream().allMatch(""::equals);
                case "action-settings" -> value instanceof Map<?, ?> settings
                        && settings.values().stream().allMatch(Boolean.FALSE::equals);
                case "track" -> value instanceof Map<?, ?> track && "none".equals(track.get("alert"));
                default -> false;
            };
            if (refused) {
                return given.getKey();
            }
        }
        return null;
    }

    private Answer addRule(SessionState session, Map<String, Object> body) {
        String repeated = repeated(body);
        if (repeated != null) {
            return error(400, "generic_err_invalid_parameter", "Invalid parameter for [" + repeated + "]");
        }
        Layer layer = layerNamed(session, body.get("layer"));
        if (layer == null) {
            return notFound(body.get("layer"));
        }
        Map<?, ?> position = (Map<?, ?>) body.get("position");
        boolean below = position.containsKey("below");
        String neighbour = String.valueOf(position.get(below ? "below" : "above"));
        Entry beside = seen(layer, session, neighbour);
        if (beside == null) {
            return notFound(neighbour);
        }
        Map<String, Object> fields = map("enabled", true, "comments", "", "source", List.of(uidOf("Any")), "destination",
                List.of(uidOf("Any")), "service", List.of(uidOf("Any")), "action", uidOf("Drop"), "track",
                trackOf(uidOf("None")), "install-on", List.of(uidOf("Policy Targets")), "time", List.of(uidOf("Any")));
        for (Map.Entry<String, Object> given : body.entrySet()) {
            String name = given.getKey();
            Object value = given.getValue();
            switch (name) {
                case "layer", "position" -> {
                }
                case "source", "destination", "service", "install-on", "time" -> {
                    List<?> wanted = value instanceof List<?> list ? list : List.of(value);
                    List<String> uids = wanted.stream().map(one -> resolve(session, String.valueOf(one))).toList();
                    if (uids.contains(null)) {
                        return notFound(value);
                    }
                    fields.put(name, uids);
                }
                case "action", "track" -> {
                    Object one = value instanceof Map<?, ?> nested ? nested.get("type") : value;
                    String uid = resolve(session, String.valueOf(one));
                    if (uid == null) {
                        return notFound(one);
                    }
                    if ("action".equals(name)) {
                        fields.put(name, uid);
                        continue;
                    }
                    Map<String, Object> track = trackOf(uid);
                    if (value instanceof Map<?, ?> nested) {
                        nested.forEach((key, setting) -> {
                            if (!"type".equals(key)) {
                                track.put(String.valueOf(key), setting);
                            }
                        });
                    }
                    fields.put(name, track);
                }
                case "comments" -> {
                    String comments = limited(String.valueOf(value));
                    if (comments == null) {
                        return tooLong();
                    }
                    fields.put(name, comments);
                }
                default -> fields.put(name, value);
            }
        }
        Entry entry = new Entry(UUID.randomUUID().toString(), fields, beside.section);
        change(session, layer.uid(), entry.uid, rules -> {
            Entry at = find(rules, neighbour);
            rules.add(at == null ? rules.size() : rules.indexOf(at) + (below ? 1 : 0), entry.copy());
        });
        return ok(warning(body.get("name"), full(session, layer, entry), false));
    }

    // ---- objects and sessions -----------------------------------------------------------------------------------

    /** Every object the session sees: the published ones and the ones it created and has not published. */
    private Map<String, Map<String, Object>> visible(SessionState session) {
        Map<String, Map<String, Object>> seen = new LinkedHashMap<>(objects);
        session.changes.stream().filter(change -> change.object() != null)
                .forEach(change -> seen.put(change.rule(), change.object()));
        return seen;
    }

    /** The one object of {@link #visible} with this UID or {@code null}, without building that map for each reference. */
    private Map<String, Object> visible(SessionState session, String uid) {
        for (int i = session.changes.size() - 1; i >= 0; i--) {
            Change change = session.changes.get(i);
            if (change.object() != null && change.rule().equals(uid)) {
                return change.object();
            }
        }
        return objects.get(uid);
    }

    /** As an answer shows an object: the members of a group as objects. */
    private Map<String, Object> shown(SessionState session, String uid) {
        Map<String, Object> object = visible(session, uid);
        if (object == null || !(object.get("members") instanceof List<?> members)) {
            return object;
        }
        Map<String, Object> group = new LinkedHashMap<>(object);
        group.put("members", members.stream().map(member -> visible(session, String.valueOf(member))).toList());
        return group;
    }

    /** A search by address when {@code ip-only} is set, else by a word the name holds. */
    private Answer showObjects(SessionState session, Map<String, Object> body) {
        String filter = String.valueOf(body.get("filter"));
        boolean byAddress = body.containsKey("ip-only");
        List<Object> found = visible(session).values().stream()
                .filter(object -> byAddress
                        ? object.get("type").equals(body.get("type")) && (filter.equals(object.get("ipv4-address"))
                                || filter.equals(object.get("subnet4")))
                        : String.valueOf(object.get("name")).toLowerCase(java.util.Locale.ROOT)
                                .contains(filter.toLowerCase(java.util.Locale.ROOT)))
                .map(object -> (Object) object).toList();
        return ok(map("objects", found, "from", found.isEmpty() ? 0 : 1, "to", found.size(), "total", found.size()));
    }

    private Answer showObject(SessionState session, Map<String, Object> body) {
        Map<String, Object> object = shown(session, String.valueOf(body.get("uid")));
        return object == null ? notFound(body.get("uid")) : ok(map("object", object));
    }

    private Answer showSessions(SessionState asking) {
        List<Object> seen = all.stream().filter(session -> session.domain.equals(asking.domain))
                .map(session -> (Object) map("type", "session", "uid", session.uid, "user-name",
                        reportedAs.getOrDefault(session.account, session.account), "changes", session.changes.size()))
                .toList();
        Map<String, Object> answer = map("objects", seen, "from", 1, "to", seen.size(), "total", seen.size());
        if (sessionsWithoutTotal) {
            answer.remove("total");
        }
        return ok(answer);
    }

    /** A name in use is refused; an address another host or network has is answered with a warning. */
    private Answer addObject(SessionState session, String type, Map<String, Object> body, Map<String, Object> value) {
        String name = String.valueOf(body.get("name"));
        Map<String, Map<String, Object>> seen = visible(session);
        if (seen.values().stream().anyMatch(object -> name.equals(object.get("name")))) {
            return error(400, "err_validation_failed", "More than one object is named [" + name + "]");
        }
        Object address = value.getOrDefault("ipv4-address", value.get("subnet4"));
        boolean used = address != null && seen.values().stream().anyMatch(object -> type.equals(object.get("type"))
                && address.equals(object.getOrDefault("ipv4-address", object.get("subnet4"))));
        String uid = UUID.randomUUID().toString();
        Map<String, Object> object = map("uid", uid, "name", name, "type", type);
        object.putAll(value);
        session.changes.add(new Change(++sequence, session, "", uid, rules -> {
        }, object));
        return ok(warning(name, new LinkedHashMap<>(object), used));
    }

    private Map<String, Object> warning(Object name, Map<String, Object> answer, boolean always) {
        String list = warned.remove(String.valueOf(name));
        if (list != null || always) {
            answer.put(list == null ? "warnings" : list, List.of(map("message", "simulated warning")));
        }
        return answer;
    }

    private Answer publish(SessionState session, SimFault jobFault) {
        String id = UUID.randomUUID().toString();
        tasks.put(id, new Task(session, List.copyOf(session.changes), jobFault, jobLength()));
        return ok(map("task-id", id));
    }

    private Answer discard(SessionState session) {
        int discarded = session.changes.size();
        session.changes.clear();
        session.locks.clear();
        return ok(map("message", "OK", "number-of-discarded-changes", discarded));
    }

    @Override
    void tick() {
        for (Task task : tasks.values()) {
            if (!"in progress".equals(task.status) || neverEnds(task)) {
                continue;
            }
            if (task.remaining == 0) {
                finish(task);
            } else {
                task.remaining--;
            }
        }
    }

    private static boolean neverEnds(Task task) {
        return task.fault != null && task.fault.type() == SimFault.Type.JOB_NEVER_ENDS;
    }

    private void finish(Task task) {
        SimFault.Type type = task.fault == null ? null : task.fault.type();
        if (type == SimFault.Type.JOB_FAILS) {
            task.status = "failed";
            return;
        }
        if (type == SimFault.Type.JOB_PARTLY) {
            task.status = "partially succeeded";
            carry(task.session, task.carried.subList(0, task.carried.size() / 2));
            return;
        }
        task.status = "succeeded";
        carry(task.session, task.carried);
    }

    private void carry(SessionState session, List<Change> carried) {
        carried.forEach(change -> {
            if (change.object() != null) {
                objects.put(change.rule(), change.object());
            } else {
                change.apply().accept(layerOf(change.layer()).published());
            }
        });
        session.changes.removeAll(carried);
        if (!session.loggedIn && session.changes.isEmpty()) {
            all.remove(session);
        }
    }

    // ---- small things -------------------------------------------------------------------------------------------

    private void change(SessionState session, String layer, String rule, Consumer<List<Entry>> apply) {
        session.changes.add(new Change(++sequence, session, layer, rule, apply, null));
    }

    private static Consumer<List<Entry>> edit(String uid, Map<String, Object> fields) {
        return rules -> {
            Entry entry = find(rules, uid);
            if (entry != null) {
                entry.fields.putAll(fields);
            }
        };
    }

    private List<Entry> view(Layer layer, List<SessionState> seen) {
        List<Entry> rules = new ArrayList<>(layer.published().stream().map(Entry::copy).toList());
        seen.stream().flatMap(session -> session.changes.stream())
                .filter(change -> change.layer().equals(layer.uid()))
                .sorted(java.util.Comparator.comparingInt(Change::sequence))
                .forEach(change -> change.apply().accept(rules));
        return rules;
    }

    /**
     * The rule as the session sees it in this layer, or {@code null}: what {@link #view} would hold for this UID. Every change
     * alters only the rule it names, so the other rules of the layer are not copied or changed to find it.
     */
    private Entry seen(Layer layer, SessionState session, String uid) {
        List<Entry> one = new ArrayList<>(1);
        Entry published = find(layer.published(), uid);
        if (published != null) {
            one.add(published.copy());
        }
        session.changes.stream()
                .filter(change -> change.layer().equals(layer.uid()) && change.rule().equals(uid))
                .sorted(java.util.Comparator.comparingInt(Change::sequence))
                .forEach(change -> change.apply().accept(one));
        return find(one, uid);
    }

    private static boolean holds(SessionState session, String rule) {
        return session.locks.contains(rule) || session.changes.stream().anyMatch(change -> change.rule().equals(rule));
    }

    private boolean lockedByOther(SessionState session, String rule) {
        return all.stream().anyMatch(other -> other != session && holds(other, rule));
    }

    private String limited(String comments) {
        if (behaviour.comment() == CpBehaviour.Comment.ANY_LENGTH || comments.length() <= behaviour.commentLength()) {
            return comments;
        }
        return behaviour.comment() == CpBehaviour.Comment.LONGER_CUT ? comments.substring(0, behaviour.commentLength()) : null;
    }

    private Answer tooLong() {
        return error(400, "generic_err_invalid_parameter", "Invalid parameter for [comments]: the text is too long");
    }

    private Layer layerOf(String uid) {
        Layer layer = layers.get(uid);
        if (layer == null) {
            throw new IllegalArgumentException("no such layer");
        }
        return layer;
    }

    private static Entry find(List<Entry> rules, String uid) {
        return rules.stream().filter(entry -> entry.uid.equals(uid)).findFirst().orElse(null);
    }

    private String uidOf(String name) {
        return resolve(name);
    }

    private String resolve(SessionState session, String uidOrName) {
        if (visible(session, uidOrName) != null) {
            return uidOrName;
        }
        return visible(session).values().stream().filter(object -> object.get("name").equals(uidOrName))
                .map(object -> String.valueOf(object.get("uid"))).findFirst().orElseGet(() -> resolve(uidOrName));
    }

    private String resolve(String uidOrName) {
        if (objects.containsKey(uidOrName) || layers.containsKey(uidOrName)) {
            return uidOrName;
        }
        return objects.values().stream().filter(object -> object.get("name").equals(uidOrName))
                .map(object -> String.valueOf(object.get("uid"))).findFirst().orElse(null);
    }

    private static List<Rule> snapshot(List<Entry> rules) {
        return rules.stream().map(entry -> new Rule(entry.uid, (String) entry.fields.get("name"),
                Boolean.TRUE.equals(entry.fields.get("enabled")), (String) entry.fields.get("comments"),
                strings(entry.fields.get("source")), strings(entry.fields.get("destination")),
                strings(entry.fields.get("service")), (String) entry.fields.get("action"), entry.section,
                (String) entry.fields.get("inline-layer"))).toList();
    }

    private static List<String> strings(Object value) {
        return ((List<?>) value).stream().map(String::valueOf).toList();
    }

    @Override
    Answer refusal(SimFault fault) {
        Map<String, Object> body = map("code", fault.code(), "message", fault.message());
        synchronized (this) {
            body.putAll(refusalsAlsoSay);
        }
        return new Answer(400, "application/json", SimJson.write(body));
    }

    @Override
    Answer httpFailure(int status) {
        return status == 429 ? error(429, "err_too_many_requests", "Too many requests. Try again later.")
                : new Answer(status, "text/html", "<html><body>simulated HTTP error " + status + "</body></html>");
    }

    @Override
    Answer violationAnswer() {
        return error(404, "generic_err_command_not_found", "Requested API command or parameter not found");
    }

    private static Answer notFound(Object what) {
        return error(404, "generic_err_object_not_found", "Requested object [" + what + "] not found");
    }

    private static Answer ok(Map<String, Object> body) {
        return new Answer(200, "application/json", SimJson.write(body));
    }

    private static Answer error(int status, String code, String message) {
        return new Answer(status, "application/json", SimJson.write(map("code", code, "message", message)));
    }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put(String.valueOf(pairs[i]), pairs[i + 1]);
        }
        return map;
    }

    /**
     * A read-write sign-in has exactly the fields of C1; a read-only one has none of the session fields. One that carries
     * them anyway is let through, so that it is answered as the manager answers it (see {@link #login}).
     */
    private static Set<String> loginFields(Map<String, Object> body) {
        if (!Boolean.TRUE.equals(body.get("read-only"))) {
            return LOGIN;
        }
        Set<String> fields = new java.util.HashSet<>(LOGIN);
        fields.removeIf(field -> WRITE_LOGIN_ONLY.contains(field) && !body.containsKey(field));
        WRITE_LOGIN_ONLY.stream().filter(body::containsKey).forEach(fields::add);
        return fields;
    }

    private static void only(Map<String, Object> body, Set<String> names) {
        if (!body.keySet().equals(names)) {
            throw new Violation("fields " + body.keySet() + " instead of " + names);
        }
    }

    private static void limit(Map<String, Object> body) {
        if (!Long.valueOf(500).equals(body.get("limit"))) {
            throw new Violation("limit is not 500");
        }
    }

    private static void level(Map<String, Object> body, String level) {
        if (!level.equals(body.get("details-level"))) {
            throw new Violation("details-level is not " + level);
        }
    }
}
