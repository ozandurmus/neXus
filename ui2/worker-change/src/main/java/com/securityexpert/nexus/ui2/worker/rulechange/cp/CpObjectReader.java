package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;

/** W2: the objects a proof needs as they stand on the manager, each read once per pass of a run. */
final class CpObjectReader {

    /** Where a rehearsal keeps what it showed: a test, a code word and its value. */
    interface Facts {
        void add(String test, String fact, String value);
    }

    private final RunFrame frame;
    private final CpRuleChangeClient client;
    private final CpSession session;
    private final boolean followUp;
    private final Facts facts;
    private final Map<String, CpObject> read = new HashMap<>();
    private String unreadable = "";

    CpObjectReader(RunFrame frame, CpRuleChangeClient client, CpSession session, boolean followUp, Facts facts) {
        this.frame = frame;
        this.client = client;
        this.session = session;
        this.followUp = followUp;
        this.facts = facts;
    }

    /** The name of the first object whose content could not be read; empty: none. */
    String unreadable() {
        return unreadable;
    }

    CpObject object(String uid) {
        CpObject known = read.get(uid);
        if (known != null) {
            return known;
        }
        Supplier<Reply<CpObject>> call = () -> CpWriteRun.reply(client.showObject(session, uid));
        CpObject object = CpWriteRun.need(followUp ? frame.followUp("read an object", "", call)
                : frame.read("read an object", "", call));
        read.put(uid, object);
        return object;
    }

    ResolvedObject resolve(String uid) {
        return resolve(uid, new HashSet<>());
    }

    /**
     * A service the plan chose with its protocol handler, in a new rule: its port, when nothing but the handler says
     * more. When something does, the proof cannot tell, unless the narrowed rule holds every service.
     */
    ResolvedObject withHandler(String uid) {
        CpObject object = object(uid);
        Optional<String> more = CpParsers.notPlainBesideHandler(object.json());
        String port = CpWriteRun.text(object.json(), "port");
        ResolvedObject out = more.isPresent() || port == null ? ResolvedObject.UNKNOWN
                : CpWriteRun.planned(new RuleChangeDigest.WriteObject(object.type(), object.name(), port, uid));
        more.ifPresent(field -> frame.note("a chosen service holds a field beside its port and handler: " + field));
        if (out instanceof ResolvedObject.Unknown) {
            if (unreadable.isEmpty()) {
                unreadable = object.name();
            }
        } else {
            facts.add("T2", "READ_" + object.type().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "_"), "YES");
        }
        return out;
    }

    /** An object of a rule as the rule answer shows it: the manager's Any needs no read. */
    ResolvedObject resolve(JsonNode element) {
        return CpWriteRun.ANY_TYPE.equals(element.path("type").asText()) ? ResolvedObject.ANY
                : resolve(CpParsers.reference(element), new HashSet<>());
    }

    /** As the plan's proof reads an object: what is not an address or a plain port is unknown. */
    private ResolvedObject resolve(String uid, Set<String> open) {
        CpObject object = object(uid);
        ResolvedObject out = ResolvedObject.UNKNOWN;
        JsonNode json = object.json();
        if (CpWriteRun.ANY_TYPE.equals(object.type())) {
            out = ResolvedObject.ANY;
        } else if ("group".equals(object.type()) || "service-group".equals(object.type())) {
            List<String> members = CpWriteRun.uids(json.path("members"));
            if (!members.isEmpty() && open.size() < 16 && open.add(uid)) {
                out = new ResolvedObject.Group(members.stream().map(member -> resolve(member, open)).toList());
                open.remove(uid);
            }
        } else {
            String value = CpWriteRun.value(object);
            if (value != null) {
                out = CpWriteRun.planned(new RuleChangeDigest.WriteObject(object.type(), object.name(), value, null));
            }
        }
        if (object.type().startsWith("service-")) {
            CpParsers.notPlain(json).ifPresent(field -> frame.note(
                    "a service holds a field that is not understood as a plain port: " + field));
        }
        if (out instanceof ResolvedObject.Unknown && unreadable.isEmpty()) {
            unreadable = object.name();
        }
        facts.add("T2", "READ_" + object.type().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "_"),
                out instanceof ResolvedObject.Unknown ? "NO" : "YES");
        return out;
    }
}
