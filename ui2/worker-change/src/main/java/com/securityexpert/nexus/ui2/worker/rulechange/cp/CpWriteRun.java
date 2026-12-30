package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Stream;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.FormatRenderer;
import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.JobStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStop;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The Check Point job that writes new rules from a narrowing ({@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 4 and 6):
 * one order, one domain, one session, at most one publish. A rehearsal is the same order up to the proof before the
 * publish, then a discard and a read-only look. All or nothing: whatever stops it after a change was sent and before its
 * publish discards the job's own session. A changing request is sent once; a lost answer is settled only by a read, and
 * a change a read settles is discarded, never published: the lost answer may have held a warning.
 *
 * <p>Names of objects and rules go only into the typed target of a live line, a fact of a rehearsal is a code word or a
 * number, and no answer of the manager is kept; of a refused change only its bounded text goes into the live lines.</p>
 */
final class CpWriteRun implements VendorDriver.VendorRun {

    /** Contract section 4 step 11. */
    private static final Duration TASK_POLL = Duration.ofSeconds(2);
    private static final String NOT_FOUND = "generic_err_object_not_found";
    private static final String ANY_TYPE = "CpmiAnyObject";
    private static final int BATCH = 1;
    private static final List<String> COLUMNS = List.of("source", "destination", "service");

    private final CpConnector connector;
    private final WriteRecords records;
    private final RunFrame frame;
    private final ApprovedJobs.ApprovedJob job;
    private final ApprovedJobs.WriteOrder write;
    private final RuleChangeDigest.Write order;
    private final String jobId;
    private final Set<String> signedOut = new HashSet<>();
    /** By the name of a new object of the order: the UID it has on the manager, created by this job or reused. */
    private final Map<String, String> objectUids = new LinkedHashMap<>();
    private final Set<String> createdObjects = new HashSet<>();
    /** The UIDs of the rules this job added, in the order of the list. */
    private final List<String> createdRules = new ArrayList<>();
    /** A change was sent in our session: whatever stops the run now discards it. */
    private boolean sessionHolds;
    /** The publish was sent and may have happened, or the discard was already tried. */
    private boolean noDiscard;
    /**
     * The reason the job stops with when the answer to a change was lost, else {@code null}: a warning may have been in
     * it, so a read that shows the change is not a success and nothing of this session is published.
     */
    private String answerLost;
    /** The planned new objects the rehearsal found on the manager: it never showed how they are created. */
    private Set<String> foundByRehearsal = Set.of();
    private String doneReason = "";
    private JobStatus afterRestart;

    CpWriteRun(CpConnector connector, WriteRecords records, RunFrame frame) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.records = Objects.requireNonNull(records, "records");
        this.frame = Objects.requireNonNull(frame, "frame");
        this.job = frame.job();
        this.write = job.write().orElseThrow();
        this.order = write.order();
        this.jobId = job.jobId();
    }

    /** A signed-in session of the domain, the client that holds it and the account it signed in with. */
    private record Signed(CpRuleChangeClient client, CpSession session, String account) {
    }

    /** The narrowed rule and the order of its layer before the first change. */
    private record Before(CpRule anchor, ObjectNode json, List<String> ruleUids, int number) {
        String layer() {
            return anchor.layerUid();
        }

        /** The UIDs of one column of the narrowed rule, in the manager's order. */
        List<String> cell(String column) {
            return uids(json.path(column));
        }
    }

    // ---- section 4 ----------------------------------------------------------------------------------------------

    @Override
    public void run(ApprovedBatch batch) {
        objectUids.clear();
        createdObjects.clear();
        createdRules.clear();
        sessionHolds = false;
        noDiscard = false;
        answerLost = null;
        foundByRehearsal = Set.of();
        admitted();
        Signed signed = signIn(batch, false, false);
        Before before = null;
        try {
            status(BatchStatus.WRITING);
            earlierSessions(signed);
            before = look(signed);
            if (alreadyThere(signed, before)) {
                signOut(signed);
                return;
            }
            Reader reader = new Reader(signed, false);
            chosenServices(reader);
            Verdict proof = contained(reader, before);
            proof.require();
            findObjects(signed);
            store(before);
            writeAll(signed, before);
            status(BatchStatus.PROVING_CANDIDATE);
            prove(signed, before, false);
            if (write.rehearsal()) {
                rehearse(batch, signed, before);
                return;
            }
            status(BatchStatus.COMMITTING);
            publish(batch, signed);
            signOut(signed);
            status(BatchStatus.PROVING_RUNNING);
            provePublished(batch, before);
        } catch (RunStop stop) {
            if (noDiscard) {
                throw stop;
            }
            if (!sessionHolds) {
                signOut(signed);
                throw stop;
            }
            if (!discard(batch, signed, before, null)) {
                throw RunStop.unclear(stop.reason());
            }
            throw stop;
        }
    }

    @Override
    public String doneReason() {
        return doneReason;
    }

    /** What refuses a real run before anything is sent: its rehearsal. The job number and the day number only warn. */
    private void admitted() {
        if (write.rehearsal()) {
            return;
        }
        RehearsalProof.Rehearsal seen = records.rehearsal(jobId)
                .orElseThrow(() -> RunStop.stopped("REHEARSAL_REQUIRED"));
        List<String> open = RehearsalProof.open(order, seen);
        if (!open.isEmpty()) {
            open.forEach(frame::note);
            throw RunStop.stopped("REHEARSAL_FACT_OPEN");
        }
        foundByRehearsal = seen.reusedObjects();
        int step = records.jobLimit(job.managerDeviceId());
        if (order.rules().size() > step) {
            frame.warning("the number of " + step + " new rules one job writes on this manager is passed: this order "
                    + "writes " + order.rules().size() + ". This is a warning, the run goes on");
        }
        Instant day = Instant.now().atZone(JobWindowPolicy.ZONE_ID).toLocalDate()
                .atStartOfDay(JobWindowPolicy.ZONE_ID).toInstant();
        int limit = records.dailyLimit(job.managerDeviceId());
        int written = records.newRulesSince(job.managerDeviceId(), day);
        if (written + order.rules().size() > limit) {
            frame.warning("the day number of " + limit + " new rules is passed: " + written
                    + " are already written today and this order adds " + order.rules().size()
                    + ". This is a warning, the run goes on");
        }
    }

    /** Step 2, W10: an account that still holds unpublished changes is left as it is for a person. */
    private void earlierSessions(Signed signed) {
        Reply<List<CpRuleChangeClient.SessionSeen>> reply = frame.read("look for an earlier session of this account", "",
                () -> reply(signed.client().showSessions(signed.session())));
        if (write.rehearsal() && reply instanceof Reply.Unclear<List<CpRuleChangeClient.SessionSeen>> lost
                && "ANSWER_NOT_UNDERSTOOD".equals(lost.reason())) {
            fact("T8", "SESSIONS_UNDERSTOOD", "NO");
            frame.note("the list of sessions was not understood; the rehearsal goes on without it");
            return;
        }
        List<CpRuleChangeClient.SessionSeen> seen = need(reply);
        // The manager may write the account its own way: our own session says which way.
        Optional<String> reported = seen.stream()
                .filter(session -> session.uid() != null && session.uid().equals(signed.session().uid()))
                .map(CpRuleChangeClient.SessionSeen::userName).findFirst();
        List<CpRuleChangeClient.SessionSeen> own = seen.stream()
                .filter(session -> session.userName().equalsIgnoreCase(signed.account())
                        || reported.filter(session.userName()::equals).isPresent())
                .toList();
        if (own.isEmpty()) {
            // The session asking is one of the list, so finding none means ours cannot be told apart.
            if (!write.rehearsal()) {
                throw RunStop.stopped("OWN_SESSION_NOT_TOLD_APART");
            }
            fact("T8", "SESSIONS_UNDERSTOOD", "NO");
            frame.note("our own session could not be told apart; the rehearsal goes on without the list");
            return;
        }
        fact("T8", "SESSIONS_UNDERSTOOD", "YES");
        fact("T8", "OWN_SESSIONS", Integer.toString(own.size()));
        int changes = own.stream().mapToInt(CpRuleChangeClient.SessionSeen::changes).sum();
        if (changes > 0) {
            frame.note("An earlier session of this account holds " + changes
                    + " changes. Publish or discard it on the manager.");
            throw RunStop.stopped("EARLIER_SESSION_HOLDS_CHANGES");
        }
    }

    /** Steps 3 and 4. */
    private Before look(Signed signed) {
        Reply<CpRule> read = frame.read("read the narrowed rule", write.anchorName(),
                () -> reply(signed.client().showAnchorRule(signed.session(), write.layer(), order.anchorUid())));
        if (notThere(read)) {
            throw RunStop.stopped("OLD_RULE_NOT_FOUND");
        }
        CpRule anchor = need(read);
        Reply<CpPackage> policy = frame.read("read the policy package", write.policyPackage(),
                () -> reply(signed.client().showPackage(signed.session(), write.policyPackage())));
        if (policy instanceof Reply.Refused<CpPackage> refused && NOT_FOUND.equals(refused.code())) {
            throw RunStop.stopped("PACKAGE_NOT_ON_MANAGER");
        }
        if (!need(policy).holdsLayer(anchor.layerUid())) {
            throw RunStop.stopped("LAYER_NOT_IN_PACKAGE");
        }
        if (anchor.lock() != CpLockState.UNLOCKED) {
            frame.tell("check the lock of the narrowed rule", write.anchorName(), "Locked by another session");
            throw RunStop.stopped("LOCKED_BY_ANOTHER_SESSION");
        }
        unchanged(anchor);
        ObjectNode json = json(anchor);
        narrowable(anchor, json);
        CpRulebase rulebase = rulebase(signed, anchor.layerUid(), false);
        List<String> uids = rulebase.rules().stream().map(CpRulebasePage.Row::uid).toList();
        if (!uids.contains(anchor.uid())) {
            throw RunStop.stopped("OLD_RULE_NOT_IN_THE_RULEBASE");
        }
        return new Before(anchor, json, uids, rulebase.rules().get(uids.indexOf(anchor.uid())).number());
    }

    /**
     * Step 4: the content digest of the approval. A rule that carries exactly the comment this order would write is
     * compared with the comment it had before; such a job goes on only when all its rules are there already.
     */
    private void unchanged(CpRule anchor) {
        Optional<RuleComparison.Content> content = CpComparison.of(anchor);
        if (content.isPresent() && RuleComparison.digest(content.get()).equals(order.anchorDigest())) {
            return;
        }
        if (content.isPresent() && labelled(anchor)) {
            String comment = order.anchorComment();
            String label = order.labelText();
            List<String> earlier = comment.equals(label) ? List.of("")
                    : comment.endsWith(" " + label)
                            ? List.of(comment.substring(0, comment.length() - label.length() - 1)) : List.of();
            RuleComparison.Content now = content.get();
            for (String old : earlier) {
                RuleComparison.Content was = new RuleComparison.Content(now.uid(), now.name(), now.enabled(),
                        now.action(), now.source(), now.destination(), now.service(), now.application(), now.from(),
                        now.to(), old, now.log(), now.appliesTo(), now.time());
                if (RuleComparison.digest(was).equals(order.anchorDigest())) {
                    return;
                }
            }
        }
        throw changed();
    }

    private RunStop changed() {
        frame.tell("compare the narrowed rule with the approval", write.anchorName(),
                "The old rule changed since the approval.");
        return RunStop.stopped("OLD_RULE_CHANGED");
    }

    private boolean labelled(CpRule anchor) {
        return order.anchorComment() != null && anchor.comments().equals(order.anchorComment());
    }

    /** Contract section 2: what a rule must be to be narrowed; also what the digest does not cover. */
    private void narrowable(CpRule anchor, ObjectNode json) {
        String refusal = null;
        if (!anchor.enabled()) {
            refusal = "OLD_RULE_DISABLED";
        } else if (!"Accept".equals(json.path("action").path("name").asText(null))) {
            refusal = "OLD_RULE_NOT_ACCEPT";
        } else if (anchor.inlineLayer().isPresent()) {
            refusal = "OLD_RULE_OPENS_INLINE_LAYER";
        } else if (!showsConditions(json)) {
            refusal = "OLD_RULE_CONDITION_NOT_SHOWN";
        } else if (negatedForGood(json)) {
            refusal = "OLD_RULE_NEGATED";
        } else if (!onlyAny(json.path("vpn")) || !onlyAny(json.path("content")) || !onlyAny(json.path("time"))) {
            refusal = "OLD_RULE_HAS_A_CONDITION";
        } else if (!anchor.stored().unknownFields().isEmpty() || !anchor.stored().missingFields().isEmpty()
                || anchor.stored().addFields().isEmpty()) {
            refusal = "OLD_RULE_HOLDS_AN_UNKNOWN_FIELD";
        }
        if (refusal != null) {
            frame.tell("check that the rule can be narrowed", write.anchorName(), refusal);
            throw RunStop.stopped(refusal);
        }
    }

    /**
     * A NOT that stops the job: of the service or the content, or of a source or destination that a new rule would keep.
     * A negated source or destination that every new rule replaces is compared by the proof (Product Owner 2026-12-30).
     */
    private boolean negatedForGood(ObjectNode json) {
        return negate(json, "service") || negate(json, "content") || Stream.of("source", "destination")
                .anyMatch(column -> negate(json, column) && order.rules().stream()
                        .anyMatch(rule -> tokens(rule, column).stream().anyMatch(token -> token.startsWith("same:"))));
    }

    /**
     * Step 5: the rules directly above the narrowed one that carry the request number. True when every rule of the order
     * stands there already; then nothing is written, also not a label that is missing.
     */
    private boolean alreadyThere(Signed signed, Before before) {
        List<CpRule> block = new ArrayList<>();
        for (int i = before.ruleUids().indexOf(before.anchor().uid()) - 1; i >= 0; i--) {
            CpRule rule = readRule(signed, before.layer(), before.ruleUids().get(i), false);
            if (!FormatRenderer.holds(rule.comments(), order.requestNumber())) {
                break;
            }
            block.add(0, rule);
        }
        Set<String> shown = new HashSet<>(order.alreadyThere());
        if (!block.stream().map(CpRule::uid).toList().containsAll(shown)) {
            throw planChanged();
        }
        List<CpRule> others = block.stream().filter(rule -> !shown.contains(rule.uid())).toList();
        Map<String, String> found = new HashMap<>();
        if (!others.isEmpty()) {
            if (others.size() != order.rules().size()) {
                throw planChanged();
            }
            Reader reader = new Reader(signed, false);
            for (RuleChangeDigest.NewRule planned : order.rules()) {
                CpRule match = others.stream().filter(rule -> planned.name().equals(rule.name()))
                        .filter(rule -> same(reader, planned, rule, before)).findFirst().orElseThrow(this::planChanged);
                found.put(planned.name(), match.uid());
            }
        } else if (!order.rules().isEmpty()) {
            // A label of this order without its rules: somebody else's change, not an earlier run of it.
            if (labelled(before.anchor())) {
                throw changed();
            }
            return false;
        }
        for (ApprovedJobs.WriteItem item : write.items()) {
            WriteRecords.ItemState now = records.item(jobId, item.seq());
            if ("RULE".equals(item.kind())) {
                if (now.state() == RuleStatus.PLANNED) {
                    mark(item.seq(), RuleStatus.SKIPPED, "ALREADY_THERE", found.get(item.name()));
                }
                mark(item.seq(), RuleStatus.PROVEN, "ALREADY_THERE", found.get(item.name()));
            } else if (now.state() == RuleStatus.PLANNED) {
                mark(item.seq(), RuleStatus.SKIPPED, "NOT_WRITTEN", null);
                if ("LABEL".equals(item.kind())) {
                    frame.tell("the label of the narrowed rule", write.anchorName(), "missing and not written");
                }
            }
        }
        doneReason = ApprovedJobs.ALREADY_THERE;
        frame.note("all rules of this order are there already; nothing is written");
        return true;
    }

    private RunStop planChanged() {
        frame.note("the rules above the narrowed rule are not what the approval showed");
        return RunStop.stopped("PLAN_CHANGED");
    }

    /** Same cells, action, track, install-on and enabled, and nothing that restricts or widens it. */
    private boolean same(Reader reader, RuleChangeDigest.NewRule planned, CpRule rule, Before before) {
        ObjectNode json = json(rule);
        if (!rule.enabled() || rule.inlineLayer().isPresent() || !showsConditions(json) || negated(json)
                || !onlyAny(json.path("vpn"))
                || !onlyAny(json.path("content")) || !onlyAny(json.path("time"))
                || !CpParsers.differing(before.json(), json, CpRuleChangeClient.TAKEN_FROM_OLD).isEmpty()) {
            return false;
        }
        return COLUMNS.stream().allMatch(column -> {
            List<String> tokens = tokens(planned, column);
            List<String> live = new ArrayList<>(uids(json.path(column)));
            if (tokens.stream().allMatch(token -> token.startsWith("same:"))) {
                return new HashSet<>(live).equals(new HashSet<>(before.cell(column)));
            }
            for (String token : tokens) {
                if (token.startsWith("uid:")) {
                    String uid = token.substring(4);
                    if (!live.remove(uid) || chosenService(uid).filter(wanted -> !asPlanned(reader.object(uid), wanted))
                            .isPresent()) {
                        return false;
                    }
                }
            }
            for (String token : tokens) {
                if (token.startsWith("new:")) {
                    RuleChangeDigest.WriteObject wanted = newObject(token.substring(4));
                    Optional<String> match = live.stream()
                            .filter(uid -> holds(reader.object(uid), wanted)).findFirst();
                    if (match.isEmpty()) {
                        return false;
                    }
                    live.remove(match.get());
                }
            }
            return live.isEmpty();
        });
    }

    // ---- the existing services the plan chose with a protocol handler --------------------------------------------

    /** The approved choice this UID stands for; empty for a plain service, whose order entry holds its UID only. */
    private Optional<RuleChangeDigest.WriteObject> chosenService(String uid) {
        return order.objects().stream().filter(object -> object.type() != null && uid.equals(object.reusedUid()))
                .findFirst();
    }

    /** Still this type, this port and no source port; its handler may be another one. */
    private static boolean asPlanned(CpObject now, RuleChangeDigest.WriteObject wanted) {
        return now.type().equals(wanted.type()) && wanted.value().equals(text(now.json(), "port"))
                && !CpParsers.hasSourcePort(now.json());
    }

    /**
     * An old rule with service Any holds whatever stands in the new one, so the proof alone would not see that a chosen
     * service is another port by now. The proof reads the same objects, each once.
     */
    private void chosenServices(Reader reader) {
        for (RuleChangeDigest.WriteObject object : order.objects()) {
            if (object.type() != null && object.reusedUid() != null
                    && !asPlanned(reader.object(object.reusedUid()), object)) {
                frame.tell("compare the chosen service with the plan", object.name(),
                        "its type, port or source port is not what the plan showed");
                throw RunStop.stopped("PLAN_CHANGED");
            }
        }
    }

    /** Whether a service cell of the narrowed rule names this service, itself or in a group. */
    private static boolean inCell(Reader reader, JsonNode cell, String uid) {
        if (uids(cell).contains(uid)) {
            return true;
        }
        List<String> pending = new ArrayList<>(elements(cell).stream()
                .filter(element -> !ANY_TYPE.equals(element.path("type").asText()))
                .map(CpParsers::reference).filter(Objects::nonNull).toList());
        Set<String> seen = new HashSet<>();
        while (!pending.isEmpty()) {
            String next = pending.remove(pending.size() - 1);
            if (next.equals(uid)) {
                return true;
            }
            if (seen.add(next) && "service-group".equals(reader.object(next).type())) {
                pending.addAll(uids(reader.object(next).json().path("members")));
            }
        }
        return false;
    }

    // ---- step 6: the containment proof --------------------------------------------------------------------------

    /** The answer of the proof; {@code subject} is the name of an object that could not be read, or empty. */
    private record Verdict(Containment.Verdict found, String subject, RunFrame frame) {
        void require() {
            if (found.state() == Containment.State.INSIDE) {
                return;
            }
            String part = found.part().name();
            if (found.state() == Containment.State.WIDER) {
                frame.note("would be wider than the old rule: " + part.toLowerCase(Locale.ROOT));
                throw RunStop.stopped("WOULD_BE_WIDER_" + part);
            }
            frame.tell("prove the new rules against the narrowed rule", subject,
                    "Cannot be proven: " + part.toLowerCase(Locale.ROOT));
            throw RunStop.stopped("CANNOT_BE_PROVEN_" + part);
        }
    }

    /**
     * No planned rule wider than the narrowed one, both sides read from the manager now. A chosen service with a protocol
     * handler that the narrowed rule holds itself is inside without a look at what it is.
     */
    private Verdict contained(Reader reader, Before before) {
        Set<String> held = new HashSet<>();
        for (RuleChangeDigest.WriteObject object : order.objects()) {
            if (object.type() != null && object.reusedUid() != null && !negate(before.json(), "service")
                    && inCell(reader, before.json().path("service"), object.reusedUid())) {
                held.add("uid:" + object.reusedUid());
            }
        }
        List<Containment.Cell> old = new ArrayList<>();
        for (String column : COLUMNS) {
            boolean narrowed = order.rules().stream().anyMatch(rule -> !tokens(rule, column).stream()
                    .allMatch(token -> token.startsWith("same:") || held.contains(token)));
            old.add(narrowed ? new Containment.Cell(false, negate(before.json(), column),
                    elements(before.json().path(column)).stream().map(reader::resolve).toList())
                    : Containment.Cell.of(List.of(ResolvedObject.UNKNOWN)));
        }
        List<String> installOn = before.cell("install-on").stream().sorted().toList();
        Containment.Conditions conditions = new Containment.Conditions(List.of(), List.of(), List.of(), installOn,
                "Accept", List.of("as-the-narrowed-rule"));
        Containment proof = Containment.within(new Containment.Rule(old.get(0), old.get(1), old.get(2), conditions));
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            List<Containment.Cell> cells = new ArrayList<>();
            for (String column : COLUMNS) {
                List<String> tokens = tokens(rule, column).stream().filter(token -> !held.contains(token)).toList();
                if (tokens.stream().allMatch(token -> token.startsWith("same:"))) {
                    cells.add(Containment.Cell.unchanged());
                    continue;
                }
                cells.add(Containment.Cell.of(tokens.stream().map(token -> {
                    if (token.startsWith("uid:")) {
                        String existing = token.substring(4);
                        return chosenService(existing).isPresent() ? reader.withHandler(existing)
                                : reader.resolve(existing);
                    }
                    String uid = objectUids.get(token.substring(4));
                    return uid != null ? reader.resolve(uid) : planned(newObject(token.substring(4)));
                }).toList()));
            }
            Containment.Verdict verdict = proof
                    .prove(new Containment.Rule(cells.get(0), cells.get(1), cells.get(2), conditions));
            if (verdict.state() != Containment.State.INSIDE) {
                return new Verdict(verdict, reader.unreadable, frame);
            }
        }
        return new Verdict(new Containment.Verdict(Containment.State.INSIDE, null, ""), "", frame);
    }

    private static ResolvedObject planned(RuleChangeDigest.WriteObject object) {
        String value = object.value();
        return switch (object.type()) {
            case "host" -> ResolvedObject.host(value);
            case "network" -> ResolvedObject.network(value);
            case "address-range" -> ResolvedObject.range(value.substring(0, value.indexOf('-')),
                    value.substring(value.indexOf('-') + 1));
            case "service-tcp" -> ResolvedObject.tcp(value);
            case "service-udp" -> ResolvedObject.udp(value);
            default -> ResolvedObject.UNKNOWN;
        };
    }

    /** W2, each object once per pass of the run. */
    private final class Reader {

        private final Signed signed;
        private final boolean followUp;
        private final Map<String, CpObject> read = new HashMap<>();
        /** The name of the first object whose content could not be read. */
        private String unreadable = "";

        private Reader(Signed signed, boolean followUp) {
            this.signed = signed;
            this.followUp = followUp;
        }

        private CpObject object(String uid) {
            CpObject known = read.get(uid);
            if (known != null) {
                return known;
            }
            Supplier<Reply<CpObject>> call = () -> reply(signed.client().showObject(signed.session(), uid));
            CpObject object = need(followUp ? frame.followUp("read an object", "", call)
                    : frame.read("read an object", "", call));
            read.put(uid, object);
            return object;
        }

        private ResolvedObject resolve(String uid) {
            return resolve(uid, new HashSet<>());
        }

        /**
         * A service the plan chose with its protocol handler, in a new rule: its port, when nothing but the handler says
         * more. When something does, the proof cannot tell, unless the narrowed rule holds every service.
         */
        private ResolvedObject withHandler(String uid) {
            CpObject object = object(uid);
            Optional<String> more = CpParsers.notPlainBesideHandler(object.json());
            String port = text(object.json(), "port");
            ResolvedObject out = more.isPresent() || port == null ? ResolvedObject.UNKNOWN
                    : planned(new RuleChangeDigest.WriteObject(object.type(), object.name(), port, uid));
            more.ifPresent(field -> frame.note("a chosen service holds a field beside its port and handler: " + field));
            if (out instanceof ResolvedObject.Unknown) {
                if (unreadable.isEmpty()) {
                    unreadable = object.name();
                }
            } else {
                fact("T2", "READ_" + object.type().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "_"), "YES");
            }
            return out;
        }

        /** An object of a rule as the rule answer shows it: the manager's Any needs no read. */
        private ResolvedObject resolve(JsonNode element) {
            return ANY_TYPE.equals(element.path("type").asText()) ? ResolvedObject.ANY
                    : resolve(CpParsers.reference(element), new HashSet<>());
        }

        /** As the plan's proof reads an object: what is not an address or a plain port is unknown. */
        private ResolvedObject resolve(String uid, Set<String> open) {
            CpObject object = object(uid);
            ResolvedObject out = ResolvedObject.UNKNOWN;
            JsonNode json = object.json();
            if (ANY_TYPE.equals(object.type())) {
                out = ResolvedObject.ANY;
            } else if ("group".equals(object.type()) || "service-group".equals(object.type())) {
                List<String> members = uids(json.path("members"));
                if (!members.isEmpty() && open.size() < 16 && open.add(uid)) {
                    out = new ResolvedObject.Group(members.stream().map(member -> resolve(member, open)).toList());
                    open.remove(uid);
                }
            } else {
                String value = value(object);
                if (value != null) {
                    out = planned(new RuleChangeDigest.WriteObject(object.type(), object.name(), value, null));
                }
            }
            if (object.type().startsWith("service-")) {
                CpParsers.notPlain(json).ifPresent(field -> frame.note(
                        "a service holds a field that is not understood as a plain port: " + field));
            }
            if (out instanceof ResolvedObject.Unknown && unreadable.isEmpty()) {
                unreadable = object.name();
            }
            fact("T2", "READ_" + object.type().toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "_"),
                    out instanceof ResolvedObject.Unknown ? "NO" : "YES");
            return out;
        }
    }

    // ---- step 7: the new objects --------------------------------------------------------------------------------

    /** W1: an existing object with the planned value is used; a name that stands for something else stops the job. */
    private void findObjects(Signed signed) {
        Reader reader = new Reader(signed, false);
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            int seq = seq("OBJECT", object.name());
            if ("host".equals(object.type()) || "network".equals(object.type())) {
                String address = "host".equals(object.type()) ? object.value()
                        : object.value().substring(0, object.value().indexOf('/'));
                CpRuleChangeClient.Found at = need(frame.read("look for an object with this address", object.name(),
                        () -> reply(signed.client().showObjectsAt(signed.session(), object.type(), address))));
                if (at.total() > at.objects().size()) {
                    throw RunStop.stopped("TOO_MANY_OBJECTS_WITH_THE_ADDRESS");
                }
                Optional<CpObject> existing = at.objects().stream().filter(found -> holds(found, object))
                        .min(Comparator.comparing((CpObject found) -> !found.name().equals(object.name()))
                                .thenComparing(CpObject::name));
                if (existing.isPresent()) {
                    reuse(seq, object.name(), existing.get(), "REUSED_BY_ADDRESS");
                    fact("T3", "REUSED_BY_ADDRESS", "YES");
                    continue;
                }
            }
            CpRuleChangeClient.Found named = need(frame.read("look for the name", object.name(),
                    () -> reply(signed.client().showObjectsNamed(signed.session(), object.name()))));
            if (named.total() > named.objects().size()) {
                throw RunStop.stopped("TOO_MANY_OBJECTS_WITH_THE_NAME");
            }
            fact("T1", "NAME_SEARCH_ANSWERED", "YES");
            List<CpObject> exact = named.objects().stream().filter(found -> found.name().equals(object.name())).toList();
            if (exact.isEmpty()) {
                continue;
            }
            fact("T1", "EXACT_NAME_FOUND", "YES");
            CpObject full = reader.object(exact.get(0).uid());
            if (exact.size() == 1 && holds(full, object)) {
                reuse(seq, object.name(), full, "REUSED_BY_NAME");
                continue;
            }
            mark(seq, RuleStatus.REFUSED, "NAME_TAKEN", null);
            frame.tell("look for the name", object.name(), "The name is in use.");
            throw RunStop.stopped("NAME_TAKEN");
        }
        for (String found : foundByRehearsal) {
            if (!objectUids.containsKey(found)) {
                frame.tell("look for the object the rehearsal found", found, "not there any more");
                throw RunStop.stopped("OBJECT_NOT_REHEARSED");
            }
        }
    }

    private void reuse(int seq, String name, CpObject existing, String note) {
        objectUids.put(name, existing.uid());
        records.reused(jobId, seq, note, existing.uid(), existing.name());
        frame.tell("an existing object is used", existing.name(), "not created again");
    }

    // ---- step 8: copy first -------------------------------------------------------------------------------------

    /** The narrowed rule in full, the order of its layer and every request body that will be sent. */
    private void store(Before before) {
        String name = write.anchorName() == null ? "" : write.anchorName();
        List<RuleCopies.RuleCopy> copies = new ArrayList<>();
        copies.add(new RuleCopies.RuleCopy(order.anchorUid(), name, before.layer(), before.number(),
                before.anchor().stored().json(), before.anchor().comments(), null, null));
        for (ApprovedJobs.WriteItem item : write.items()) {
            Optional<ObjectNode> body = switch (item.kind()) {
                case "LABEL" -> Optional.ofNullable(order.anchorComment()).map(comment -> CpRuleChangeClient
                        .commentBody(before.layer(), order.anchorUid(), comment));
                case "OBJECT" -> objectUids.containsKey(item.name()) ? Optional.empty() : Optional.of(CpRuleChangeClient
                        .objectBody(newObject(item.name()).type(), item.name(), newObject(item.name()).value()));
                default -> order.rules().stream().filter(rule -> rule.name().equals(item.name())).findFirst()
                        .map(rule -> CpRuleChangeClient.ruleBody(newRule(rule, before)));
            };
            body.ifPresent(request -> copies.add(new RuleCopies.RuleCopy("item-" + item.seq(), item.name(),
                    before.layer(), item.seq(), request.toString(), null, null, null)));
        }
        try {
            frame.copies().store(jobId, BATCH, new RuleCopies.Stored(copies, List.of(new RuleCopies.Baseline(
                    before.layer(), before.ruleUids().stream().map(uid -> new RuleCopies.Seen(uid, "", "")).toList(),
                    List.of()))));
        } catch (RuntimeException unstored) {
            throw RunStop.stopped("RULE_COPY_NOT_STORED");
        }
        frame.note("copy of the narrowed rule and of " + (copies.size() - 1) + " requests stored");
    }

    /** A new object that does not exist yet stands as {@code new:name}. */
    private CpRuleChangeClient.NewAccessRule newRule(RuleChangeDigest.NewRule rule, Before before) {
        ObjectNode fromOld = before.anchor().stored().addFields().orElseThrow();
        Function<String, List<String>> cell = column -> tokens(rule, column).stream()
                .allMatch(token -> token.startsWith("same:")) ? before.cell(column)
                        : tokens(rule, column).stream()
                                .map(token -> token.startsWith("uid:") ? token.substring(4)
                                        : objectUids.getOrDefault(token.substring(4), token))
                                .distinct().toList();
        return new CpRuleChangeClient.NewAccessRule(before.layer(), order.anchorUid(), rule.name(), cell.apply("source"),
                cell.apply("destination"), cell.apply("service"), fromOld, rule.comment());
    }

    // ---- step 9: the writes -------------------------------------------------------------------------------------

    /** The label first, then the objects, then the rules in the order of the list. */
    private void writeAll(Signed signed, Before before) {
        CpRuleChangeClient client = signed.client();
        CpSession session = signed.session();
        if (order.anchorComment() != null) {
            int seq = seq("LABEL", null);
            CpRuleChangeClient.AddedRule labelled = change(seq, Step.RULE_COMMENT,
                    "write the label into the comment of the narrowed rule", write.anchorName(),
                    () -> reply(client.setComment(session, before.layer(), order.anchorUid(), order.anchorComment())),
                    done -> "", () -> {
                        CpRule now = readRule(signed, before.layer(), order.anchorUid(), false);
                        return labelled(now) ? Optional.of(new CpRuleChangeClient.AddedRule(now, false))
                                : Optional.empty();
                    });
            notWarned(labelled.warned());
            if (!labelled.rule().comments().equals(order.anchorComment())) {
                fact("T6", "COMMENT_KEPT", "NO");
                throw RunStop.stopped("COMMENT_NOT_KEPT");
            }
        }
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            if (objectUids.containsKey(object.name())) {
                continue;
            }
            CpRuleChangeClient.Created created = change(seq("OBJECT", object.name()), Step.OBJECT_CREATE,
                    "create the object", object.name(),
                    () -> reply(client.createObject(session, object.type(), object.name(), object.value())),
                    CpRuleChangeClient.Created::uid, () -> createdAnyway(signed, object));
            objectUids.put(object.name(), created.uid());
            createdObjects.add(object.name());
            notWarned(created.warned());
        }
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            CpRuleChangeClient.NewAccessRule request = newRule(rule, before);
            CpRuleChangeClient.AddedRule added = change(seq("RULE", rule.name()), Step.RULE_CREATE,
                    "add the new rule above the narrowed rule", rule.name(),
                    () -> reply(client.addRuleAbove(session, request)), done -> done.rule().uid(),
                    () -> addedAnyway(signed, before, rule.name()));
            createdRules.add(added.rule().uid());
            notWarned(added.warned());
        }
    }

    /**
     * One changing request with its ledger row and item. A refusal stops the job; a lost answer is settled by
     * {@code settle}, a read that answers only when it shows what was wanted.
     */
    private <T> T change(int seq, Step step, String operation, String target, Supplier<Reply<T>> call,
            Function<T, String> uid, Supplier<Optional<T>> settle) {
        Reply<T> reply = frame.change(key(seq, step), operation, target, call, uid,
                () -> mark(seq, RuleStatus.INTENT, "", null));
        switch (reply) {
            case Reply.Accepted<T> accepted -> {
                sessionHolds = true;
                mark(seq, RuleStatus.WRITTEN, "", madeUid(uid, accepted.value()));
                return accepted.value();
            }
            case Reply.Refused<T> refused -> {
                sessionHolds = true;
                mark(seq, RuleStatus.REFUSED, "REFUSED_" + refused.code(), null);
                fact("T3", "CREATE_REFUSED", cut(refused.code()));
                throw RunStop.stopped("REFUSED_" + refused.code());
            }
            case Reply.NotSent<T> notSent -> {
                if (records.item(jobId, seq).state() == RuleStatus.INTENT) {
                    mark(seq, RuleStatus.PLANNED, "NOT_SENT", null);
                }
                throw RunStop.stopped(notSent.reason());
            }
            case Reply.Unclear<T> lost -> {
                sessionHolds = true;
                mark(seq, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER", null);
                Optional<T> settled = settle.get();
                if (settled.isEmpty()) {
                    throw RunStop.unclear("WRITE_UNCLEAR");
                }
                frame.settled();
                answerLost = step == Step.RULE_COMMENT ? "LABEL_ANSWER_LOST" : "CREATION_ANSWER_LOST";
                frame.tell("the read proves the change", target, "written");
                mark(seq, RuleStatus.WRITTEN, "", madeUid(uid, settled.get()));
                return settled.get();
            }
        }
    }

    private static <T> String madeUid(Function<T, String> uid, T value) {
        String made = uid.apply(value);
        return made.isEmpty() ? null : made;
    }

    private void notWarned(boolean warned) {
        if (warned) {
            fact("T3", "CREATE_WARNED", "YES");
            frame.note("the manager answered with a warning; a warning is never passed over");
            throw RunStop.stopped("MANAGER_WARNED");
        }
        if (answerLost != null) {
            frame.note("the answer to " + ("LABEL_ANSWER_LOST".equals(answerLost) ? "writing the label" : "a creation")
                    + " was lost, so a warning cannot be ruled out; nothing is published");
            throw RunStop.stopped(answerLost);
        }
    }

    private Optional<CpRuleChangeClient.Created> createdAnyway(Signed signed, RuleChangeDigest.WriteObject object) {
        CpRuleChangeClient.Found named = need(frame.read("look for the object to settle the answer", object.name(),
                () -> reply(signed.client().showObjectsNamed(signed.session(), object.name()))));
        List<CpObject> exact = named.objects().stream().filter(found -> found.name().equals(object.name())).toList();
        if (exact.size() != 1 || !holds(new Reader(signed, false).object(exact.get(0).uid()), object)) {
            return Optional.empty();
        }
        return Optional.of(new CpRuleChangeClient.Created(exact.get(0).uid(), false));
    }

    /** The rule just sent stands directly above the narrowed rule, or nothing is taken as added. */
    private Optional<CpRuleChangeClient.AddedRule> addedAnyway(Signed signed, Before before, String name) {
        List<String> uids = rulebase(signed, before.layer(), false).rules().stream().map(CpRulebasePage.Row::uid)
                .toList();
        int anchor = uids.indexOf(order.anchorUid());
        if (anchor < 1 || before.ruleUids().contains(uids.get(anchor - 1)) || createdRules.contains(uids.get(anchor - 1))) {
            return Optional.empty();
        }
        CpRule rule = readRule(signed, before.layer(), uids.get(anchor - 1), false);
        return name.equals(rule.name()) ? Optional.of(new CpRuleChangeClient.AddedRule(rule, false)) : Optional.empty();
    }

    // ---- steps 10 and 12: the proof -----------------------------------------------------------------------------

    /**
     * Everything read back: the new rules equal to the plan and directly above the narrowed rule in the order of the
     * list, every other rule where it was, the narrowed rule changed in its comment only, the new objects with their
     * planned values, and no new rule wider than the narrowed one.
     */
    private void prove(Signed signed, Before before, boolean published) {
        Reader reader = new Reader(signed, published);
        List<String> failed = new ArrayList<>();
        Map<String, Boolean> facts = new LinkedHashMap<>();
        CpRule anchor = readRule(signed, before.layer(), order.anchorUid(), published);
        String comment = order.anchorComment() != null ? order.anchorComment() : before.anchor().comments();
        if (!anchor.contentDigest().equals(before.anchor().contentDigest()) || !anchor.enabled()
                || !anchor.comments().equals(comment) || anchor.lock() == CpLockState.LOCKED_BY_OTHER_SESSION) {
            failed.add("OLD_RULE_DIFFERS");
        }
        List<String> expected = new ArrayList<>(before.ruleUids());
        expected.addAll(expected.indexOf(order.anchorUid()), createdRules);
        boolean placed = rulebase(signed, before.layer(), published).rules().stream().map(CpRulebasePage.Row::uid)
                .toList().equals(expected);
        facts.put("T6 PLACED_ABOVE", placed);
        if (!placed) {
            failed.add("RULE_ORDER_DIFFERS");
        }
        if (order.objects().stream().anyMatch(object -> object.type() != null && object.reusedUid() != null
                && !asPlanned(reader.object(object.reusedUid()), object))) {
            failed.add("OBJECT_DIFFERS");
        }
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            CpObject now = reader.object(objectUids.get(object.name()));
            boolean value = holds(now, object);
            if (createdObjects.contains(object.name())) {
                String type = object.type().toUpperCase(Locale.ROOT).replace('-', '_');
                if (object.type().startsWith("service-")) {
                    boolean matchFalse = !now.json().path("match-for-any").asBoolean(true);
                    facts.merge("T5 " + type + "_MATCH_FOR_ANY_FALSE", matchFalse, Boolean::logicalAnd);
                    facts.merge("T5 " + type + "_PLAIN_PORT", value, Boolean::logicalAnd);
                    value &= matchFalse;
                } else {
                    facts.merge("T4 " + type + "_READ_BACK_SAME", value, Boolean::logicalAnd);
                }
            }
            if (!value) {
                failed.add("OBJECT_DIFFERS");
            }
        }
        for (int i = 0; i < createdRules.size(); i++) {
            RuleChangeDigest.NewRule planned = order.rules().get(i);
            CpRule rule = readRule(signed, before.layer(), createdRules.get(i), published);
            ObjectNode json = json(rule);
            boolean name = planned.name().equals(rule.name());
            boolean comments = planned.comment().equals(rule.comments());
            boolean time = onlyAny(json.path("time"));
            boolean vpn = onlyAny(json.path("vpn"));
            boolean content = onlyAny(json.path("content"));
            facts.merge("T6 NAME_KEPT", name, Boolean::logicalAnd);
            facts.merge("T6 COMMENT_KEPT", comments, Boolean::logicalAnd);
            facts.merge("T6 UNSENT_TIME_IS_ANY", time, Boolean::logicalAnd);
            facts.merge("T6 UNSENT_VPN_IS_ANY", vpn, Boolean::logicalAnd);
            facts.merge("T6 UNSENT_CONTENT_IS_ANY", content, Boolean::logicalAnd);
            CpRuleChangeClient.NewAccessRule sent = newRule(planned, before);
            boolean cells = sameSet(sent.source(), uids(json.path("source")))
                    && sameSet(sent.destination(), uids(json.path("destination")))
                    && sameSet(sent.service(), uids(json.path("service")));
            if (!name || !comments || !time || !vpn || !content || !cells || !rule.enabled()
                    || rule.inlineLayer().isPresent() || !showsConditions(json) || negated(json)
                    || !CpParsers.differing(before.json(), json, CpRuleChangeClient.TAKEN_FROM_OLD).isEmpty()) {
                failed.add("NEW_RULE_DIFFERS");
            }
        }
        facts.forEach((key, value) -> fact(key.substring(0, key.indexOf(' ')), key.substring(key.indexOf(' ') + 1),
                value ? "YES" : "NO"));
        if (!failed.isEmpty()) {
            frame.note("the proof failed: " + String.join(", ", failed.stream().distinct().toList()));
            throw RunStop.stopped("PROOF_" + failed.get(0));
        }
        contained(reader, before).require();
        frame.note(createdRules.size() + " new rules read back as planned, above the narrowed rule");
    }

    // ---- steps 11 and 12 ----------------------------------------------------------------------------------------

    private void publish(ApprovedBatch batch, Signed signed) {
        Reply<String> reply = frame.change(frame.key(BATCH, "", Step.COMMIT, false), "publish the changes of our session",
                batch.targetName(), () -> reply(signed.client().publish(signed.session())), Function.identity());
        String task = switch (reply) {
            case Reply.Accepted<String> accepted -> accepted.value();
            case Reply.Refused<String> refused -> throw RunStop.stopped("PUBLISH_REFUSED_" + refused.code());
            case Reply.NotSent<String> notSent -> throw RunStop.stopped(notSent.reason());
            case Reply.Unclear<String> lost -> {
                noDiscard = true;
                throw notProven("PUBLISH_UNCLEAR");
            }
        };
        CpTask.State end = follow(signed, task);
        if (end == CpTask.State.FAILED) {
            throw RunStop.stopped("PUBLISH_FAILED");
        }
        noDiscard = true;
        if (end != CpTask.State.SUCCEEDED) {
            throw notProven(end == CpTask.State.PARTIALLY_SUCCEEDED ? "PUBLISH_PARTIAL" : "PUBLISH_END_NOT_SEEN");
        }
    }

    /** Never published again and never discarded. */
    private RunStop notProven(String reason) {
        written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
        frame.note("Publish not proven.");
        return RunStop.unclear(reason);
    }

    private CpTask.State follow(Signed signed, String task) {
        return follow(frame, signed.client(), signed.session(), task, job.settings().commitWait());
    }

    /** A publish that was sent is followed to its end, whatever the switches say meanwhile. */
    static CpTask.State follow(RunFrame frame, CpRuleChangeClient client, CpSession session, String task,
            Duration wait) {
        Duration poll = frame.pace().poll().compareTo(TASK_POLL) < 0 ? frame.pace().poll() : TASK_POLL;
        long until = System.nanoTime() + wait.toNanos();
        try (RunFrame.Beat beat = frame.beat("publish task running")) {
            while (true) {
                Reply<CpTask> reply = frame.followUp("read the publish task", "",
                        () -> reply(client.showTask(session, task)));
                if (reply instanceof Reply.Accepted<CpTask> now && now.value().ended()) {
                    return now.value().state();
                }
                if (reply instanceof Reply.NotSent<CpTask> || System.nanoTime() >= until) {
                    return CpTask.State.UNKNOWN;
                }
                Thread.sleep(poll.toMillis());
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return CpTask.State.UNKNOWN;
        }
    }

    private void provePublished(ApprovedBatch batch, Before before) {
        try {
            Signed read = signIn(batch, true, true);
            prove(read, before, true);
            written(RuleStatus.PROVEN, "");
            signOut(read);
        } catch (RunStop unproven) {
            written(RuleStatus.UNCLEAR, "PUBLISHED_STATE_NOT_PROVEN");
            throw RunStop.unclear("PUBLISHED_STATE_NOT_PROVEN");
        }
        doneReason = ApprovedJobs.PUBLISHED;
        frame.note("published and proven in a new session; not installed");
    }

    // ---- the rehearsal and the discard --------------------------------------------------------------------------

    private void rehearse(ApprovedBatch batch, Signed signed, Before before) {
        // Opened before the discard: only now can it be seen whether another session finds the narrowed rule locked.
        Signed other = null;
        try {
            other = signIn(batch, true, false);
            fact("T7", "LOCK_SEEN_BY_OTHERS", readRule(other, before.layer(), order.anchorUid(), false).lock().name());
        } catch (RunStop unread) {
            fact("T7", "LOCK_SEEN_BY_OTHERS", "NOT_SEEN");
        }
        noDiscard = true;
        if (!discard(batch, signed, before, other)) {
            if (other != null) {
                signOut(other);
            }
            throw RunStop.unclear("DISCARD_NOT_PROVEN");
        }
        doneReason = ApprovedJobs.REHEARSAL_DONE;
        frame.note("rehearsal: nothing was published");
    }

    /**
     * Discards our own session only, signs out and looks in a read-only one that nothing was left. False when either is
     * not certain. {@code read} is a read-only session that is already open, or {@code null}.
     */
    private boolean discard(ApprovedBatch batch, Signed signed, Before before, Signed read) {
        try {
            Reply<Integer> reply = frame.cleanup(frame.key(BATCH, "", Step.LOCK_REMOVE, false),
                    "discard the changes of our own session", batch.targetName(),
                    () -> reply(signed.client().discard(signed.session())), String::valueOf);
            if (!(reply instanceof Reply.Accepted<Integer> counted)) {
                frame.note("the discard was not confirmed");
                return false;
            }
            fact("T9", "DISCARDED_CHANGES", Integer.toString(counted.value()));
            signOut(signed);
            Signed look = read != null ? read : signIn(batch, true, true);
            boolean clean = nothingLeft(look, before);
            for (ApprovedJobs.WriteItem item : write.items()) {
                RuleStatus was = records.item(jobId, item.seq()).state();
                if (was == RuleStatus.WRITTEN || was == RuleStatus.INTENT || was == RuleStatus.UNCLEAR && clean) {
                    mark(item.seq(), clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR,
                            clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED", null);
                }
            }
            signOut(look);
            frame.note(clean ? "a new session shows that nothing was left" : "something may be left");
            return clean;
        } catch (RunStop stop) {
            frame.note("the discard could not be done or proven: " + stop.reason());
            return false;
        }
    }

    private boolean nothingLeft(Signed read, Before before) {
        CpRule anchor = readRule(read, before.layer(), order.anchorUid(), true);
        boolean released = anchor.lock() == CpLockState.UNLOCKED;
        boolean oldRule = anchor.contentDigest().equals(before.anchor().contentDigest()) && anchor.enabled()
                && anchor.comments().equals(before.anchor().comments());
        boolean rulesGone = rulebase(read, before.layer(), true).rules().stream().map(CpRulebasePage.Row::uid).toList()
                .equals(before.ruleUids());
        boolean objectsGone = true;
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            if (createdObjects.contains(object.name())) {
                String uid = objectUids.get(object.name());
                Reply<CpObject> found = frame.followUp("read an object", object.name(),
                        () -> reply(read.client().showObject(read.session(), uid)));
                objectsGone &= found instanceof Reply.Refused<CpObject> refused && NOT_FOUND.equals(refused.code());
            } else if (records.item(jobId, seq("OBJECT", object.name())).state() == RuleStatus.UNCLEAR) {
                CpRuleChangeClient.Found named = need(frame.followUp("look for the name", object.name(),
                        () -> reply(read.client().showObjectsNamed(read.session(), object.name()))));
                objectsGone &= named.objects().stream().noneMatch(found -> found.name().equals(object.name()));
            }
        }
        fact("T9", "LOCK_RELEASED", released ? "YES" : "NO");
        fact("T9", "RULES_GONE", rulesGone ? "YES" : "NO");
        fact("T9", "OBJECTS_GONE", objectsGone ? "YES" : "NO");
        return released && oldRule && rulesGone && objectsGone;
    }

    // ---- restart, comparison and decisions ----------------------------------------------------------------------

    @Override
    public void commitAgain(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public void takeBack(ApprovedBatch batch) {
        throw RunStop.unclear("BATCH_SESSION_IS_GONE");
    }

    @Override
    public void releaseLock(ApprovedBatch batch) {
        // The publish or the discard of a session released what it held.
    }

    /** After the process died: reads only. The dead session cannot be taken up again. */
    @Override
    public boolean inspect(ApprovedBatch batch) {
        List<ChangeLedger.Row> rows = frame.rows(BATCH).stream()
                .filter(row -> !row.outcome().equals(Optional.of(ChangeLedger.Outcome.NOT_SENT))).toList();
        Optional<ChangeLedger.Row> publish = rows.stream().filter(row -> row.key().step() == Step.COMMIT
                && !row.outcome().equals(Optional.of(ChangeLedger.Outcome.REFUSED))).reduce((first, last) -> last);
        boolean discarded = rows.stream().anyMatch(row -> row.key().step() == Step.LOCK_REMOVE && accepted(row));
        boolean changed = rows.stream().anyMatch(row -> row.key().step() != Step.COMMIT
                && row.key().step() != Step.LOCK_REMOVE);
        if (publish.isPresent()) {
            afterRestart = publishedAfterRestart(batch, publish.get()) ? JobStatus.DONE : JobStatus.UNCLEAR;
        } else if (discarded) {
            afterRestart = discardedAfterRestart(batch) ? JobStatus.STOPPED : JobStatus.UNCLEAR;
        } else if (changed) {
            for (ApprovedJobs.WriteItem item : write.items()) {
                RuleStatus was = records.item(jobId, item.seq()).state();
                if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN) {
                    mark(item.seq(), RuleStatus.UNCLEAR, "SESSION_LEFT", null);
                }
            }
            frame.note("a session of this account may hold changes and locks; discard it on the manager");
            afterRestart = JobStatus.UNCLEAR;
        } else {
            afterRestart = JobStatus.STOPPED;
        }
        if (afterRestart == JobStatus.DONE) {
            doneReason = ApprovedJobs.PUBLISHED;
        }
        status(afterRestart == JobStatus.DONE ? BatchStatus.DONE
                : afterRestart == JobStatus.STOPPED ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
        return afterRestart != JobStatus.UNCLEAR;
    }

    /** A job without a request sent nothing; it stops. */
    @Override
    public Optional<JobStatus> endAfterRestart(boolean proven) {
        if (!proven) {
            return Optional.of(JobStatus.UNCLEAR);
        }
        return Optional.of(afterRestart == null ? JobStatus.STOPPED : afterRestart);
    }

    /** What the job held before its writes, from the stored copy; with the UIDs the ledger and the items hold. */
    private Optional<Before> remembered() {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty() || stored.get().baselines().isEmpty()) {
            return Optional.empty();
        }
        Optional<RuleCopies.RuleCopy> copy = stored.get().copies().stream()
                .filter(c -> c.ruleUid().equals(order.anchorUid())).findFirst();
        Optional<CpRule> anchor = copy.flatMap(c -> parsed(c.content()));
        if (anchor.isEmpty()) {
            return Optional.empty();
        }
        objectUids.clear();
        createdObjects.clear();
        createdRules.clear();
        Map<String, String> ledger = new HashMap<>();
        frame.rows(BATCH).stream().filter(CpWriteRun::accepted)
                .forEach(row -> ledger.put(row.key().ruleUid(), row.detail()));
        for (ApprovedJobs.WriteItem item : write.items()) {
            // The ledger holds the UID of an accepted creation, the item also that of one a read proved.
            WriteRecords.ItemState now = records.item(jobId, item.seq());
            String made = ledger.get("item-" + item.seq());
            String uid = made != null ? made : now.managerUid();
            if (uid == null) {
                continue;
            }
            if ("OBJECT".equals(item.kind())) {
                objectUids.put(item.name(), uid);
                if (made != null || now.state() != RuleStatus.SKIPPED) {
                    createdObjects.add(item.name());
                }
            } else if ("RULE".equals(item.kind())
                    && order.rules().stream().anyMatch(rule -> rule.name().equals(item.name()))) {
                createdRules.add(uid);
            }
        }
        return Optional.of(new Before(anchor.get(), json(anchor.get()),
                stored.get().baselines().get(0).candidate().stream().map(RuleCopies.Seen::uid).toList(),
                copy.get().order()));
    }

    private boolean publishedAfterRestart(ApprovedBatch batch, ChangeLedger.Row publish) {
        boolean proven = false;
        try {
            Optional<Before> before = remembered();
            Signed read = signIn(batch, true, true);
            CpTask.State end = accepted(publish) ? follow(read, publish.detail()) : CpTask.State.UNKNOWN;
            if (end == CpTask.State.SUCCEEDED && before.isPresent() && createdRules.size() == order.rules().size()
                    && objectUids.size() == newObjects().size()) {
                prove(read, before.get(), true);
                proven = true;
            }
            signOut(read);
        } catch (RunStop unread) {
            frame.note("the published state could not be proven: " + unread.reason());
        }
        written(proven ? RuleStatus.PROVEN : RuleStatus.UNCLEAR, proven ? "RESTART" : "PUBLISH_NOT_PROVEN");
        return proven;
    }

    private boolean discardedAfterRestart(ApprovedBatch batch) {
        boolean clean = false;
        try {
            Optional<Before> before = remembered();
            if (before.isPresent()) {
                Signed read = signIn(batch, true, true);
                clean = nothingLeft(read, before.get());
                signOut(read);
            }
        } catch (RunStop unread) {
            frame.note("the discard could not be proven: " + unread.reason());
        }
        written(clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR, clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
        return clean;
    }

    /** For an unclear job: what of the order is published now. Reads only; no state changes. */
    @Override
    public void compare(ApprovedBatch batch) {
        Optional<Before> before = remembered();
        if (before.isEmpty()) {
            return;
        }
        Signed read = signIn(batch, true, false);
        CpRule anchor = readRule(read, before.get().layer(), order.anchorUid(), false);
        List<String> uids = rulebase(read, before.get().layer(), false).rules().stream().map(CpRulebasePage.Row::uid)
                .toList();
        List<CpRule> added = uids.stream().filter(uid -> !before.get().ruleUids().contains(uid))
                .map(uid -> readRule(read, before.get().layer(), uid, false))
                .filter(rule -> FormatRenderer.holds(rule.comments(), order.requestNumber())).toList();
        for (ApprovedJobs.WriteItem item : write.items()) {
            VendorDriver.Compared result = VendorDriver.Compared.NOT_READ;
            if ("LABEL".equals(item.kind())) {
                result = labelled(anchor) ? VendorDriver.Compared.WANTED_STATE
                        : anchor.comments().equals(before.get().anchor().comments())
                                ? VendorDriver.Compared.EARLIER_STATE : VendorDriver.Compared.NEITHER;
            } else if ("RULE".equals(item.kind())) {
                result = added.stream().anyMatch(rule -> item.name().equals(rule.name()))
                        ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.EARLIER_STATE;
            } else {
                CpRuleChangeClient.Found named = need(frame.read("look for the name", item.name(),
                        () -> reply(read.client().showObjectsNamed(read.session(), item.name()))));
                result = named.objects().stream().anyMatch(found -> found.name().equals(item.name()))
                        ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.EARLIER_STATE;
            }
            WriteRecords.ItemState now = records.item(jobId, item.seq());
            records.setItem(jobId, item.seq(), now.state(), "COMPARE_" + result.name(), null);
            frame.tell("compare with what the job wanted and what it was", item.name(), result.name());
        }
        signOut(read);
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    private Signed signIn(ApprovedBatch batch, boolean readOnly, boolean followUp) {
        CpConnector.Connection connection = connector.connect(job, batch.targetName());
        CpRuleChangeClient client = connection.client();
        client.journal(frame::journal);
        if (followUp) {
            client.followPublishSentEarlier();
        }
        try {
            Supplier<Reply<CpSession>> login = () -> reply(client.login(connection.account(), connection.password(),
                    "Overwatch rule change job " + jobId, write.rehearsal() ? "rehearsal" : "write", readOnly));
            String operation = "sign in to the domain" + (readOnly ? ", read only" : "");
            Reply<CpSession> answer = followUp ? frame.followUp(operation, batch.targetName(), login)
                    : frame.read(operation, batch.targetName(), login);
            return new Signed(client, need(answer), connection.account());
        } finally {
            Arrays.fill(connection.password(), '\0');
        }
    }

    private void signOut(Signed signed) {
        if (!signedOut.add(signed.session().sid())) {
            return;
        }
        Reply<CpRuleChangeClient.Done> answer = frame.followUp("sign out", "",
                () -> reply(signed.client().logout(signed.session())));
        if (!(answer instanceof Reply.Accepted<CpRuleChangeClient.Done>)) {
            frame.note("the sign-out was not answered; the session ends by itself");
        }
    }

    private CpRule readRule(Signed signed, String layerUid, String ruleUid, boolean followUp) {
        Supplier<Reply<CpRule>> call = () -> reply(signed.client().showAccessRule(signed.session(), layerUid, ruleUid));
        String name = ruleUid.equals(order.anchorUid()) ? write.anchorName() : "";
        return need(followUp ? frame.followUp("read the rule", name, call) : frame.read("read the rule", name, call));
    }

    private CpRulebase rulebase(Signed signed, String layerUid, boolean followUp) {
        return rulebase(frame, signed.client(), signed.session(), layerUid, followUp);
    }

    /** Every page of the layer. */
    static CpRulebase rulebase(RunFrame frame, CpRuleChangeClient client, CpSession session, String layerUid,
            boolean followUp) {
        List<CpRulebasePage> pages = new ArrayList<>();
        int offset = 0;
        while (true) {
            int from = offset;
            Supplier<Reply<CpRulebasePage>> call = () -> reply(client.showAccessRulebase(session, layerUid, from));
            CpRulebasePage page = need(followUp ? frame.followUp("read the rulebase of a layer", layerUid, call)
                    : frame.read("read the rulebase of a layer", layerUid, call));
            pages.add(page);
            if (page.last() || page.to() <= offset) {
                break;
            }
            offset = page.to();
        }
        return CpRulebase.of(pages).orElseThrow(() -> RunStop.stopped("RULEBASE_CHANGED_WHILE_READ"));
    }

    // ---- records ------------------------------------------------------------------------------------------------

    private void status(BatchStatus status) {
        frame.states().setBatch(jobId, BATCH, status);
    }

    private ChangeLedger.Key key(int seq, Step step) {
        return frame.key(BATCH, "item-" + seq, step, false);
    }

    private void mark(int seq, RuleStatus status, String note, String managerUid) {
        records.setItem(jobId, seq, status, note, managerUid);
    }

    /** Every item this job wrote, or meant to, gets the state. */
    private void written(RuleStatus status, String note) {
        for (ApprovedJobs.WriteItem item : write.items()) {
            RuleStatus was = records.item(jobId, item.seq()).state();
            if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN
                    || was == RuleStatus.UNCLEAR && status != RuleStatus.UNCLEAR) {
                mark(item.seq(), status, note, null);
            }
        }
    }

    /** A code word or a number, only of a rehearsal. */
    private void fact(String test, String fact, String value) {
        if (write.rehearsal()) {
            records.fact(jobId, test, fact.length() > 60 ? fact.substring(0, 60) : fact, value);
        }
    }

    private int seq(String kind, String name) {
        return write.items().stream()
                .filter(item -> item.kind().equals(kind) && (name == null || item.name().equals(name))).findFirst()
                .map(ApprovedJobs.WriteItem::seq).orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    private RuleChangeDigest.WriteObject newObject(String name) {
        return newObjects().stream().filter(object -> object.name().equals(name))
                .findFirst().orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    /** The objects this job creates; every other one of the order has the UID of an existing object. */
    private List<RuleChangeDigest.WriteObject> newObjects() {
        return order.objects().stream().filter(object -> object.type() != null && object.reusedUid() == null).toList();
    }

    // ---- small things -------------------------------------------------------------------------------------------

    private static List<String> tokens(RuleChangeDigest.NewRule rule, String column) {
        return switch (column) {
            case "source" -> rule.source();
            case "destination" -> rule.destination();
            default -> rule.service();
        };
    }

    /** The value of a new object's kind as the plan writes it; {@code null} when the object holds more or less. */
    private static String value(CpObject object) {
        JsonNode json = object.json();
        return switch (object.type()) {
            case "host" -> filled(json, "ipv6-address") ? null : text(json, "ipv4-address");
            case "network" -> filled(json, "subnet6") || text(json, "subnet4") == null
                    || !json.path("mask-length4").isIntegralNumber() ? null
                            : text(json, "subnet4") + "/" + json.path("mask-length4").asInt();
            case "address-range" -> filled(json, "ipv6-address-first") || text(json, "ipv4-address-first") == null
                    || text(json, "ipv4-address-last") == null ? null
                            : text(json, "ipv4-address-first") + "-" + text(json, "ipv4-address-last");
            // A source port narrows the service and a protocol handler may open more than its port.
            case "service-tcp", "service-udp" -> CpParsers.notPlain(json).isPresent() ? null : text(json, "port");
            default -> null;
        };
    }

    private static boolean holds(CpObject object, RuleChangeDigest.WriteObject wanted) {
        return object.type().equals(wanted.type()) && wanted.value().equals(value(object));
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.path(field);
        return value.isTextual() && !value.asText().isEmpty() ? value.asText() : null;
    }

    private static boolean filled(JsonNode node, String field) {
        return text(node, field) != null;
    }

    private static boolean negated(JsonNode rule) {
        return Stream.of("source", "destination", "service", "content").anyMatch(column -> negate(rule, column));
    }

    private static boolean negate(JsonNode rule, String column) {
        return rule.path(column + "-negate").asBoolean(false);
    }

    /** Every negate flag and every condition column is in the answer: a missing one is not "unrestricted". */
    static boolean showsConditions(JsonNode rule) {
        return Stream.of("source-negate", "destination-negate", "service-negate", "content-negate")
                .allMatch(flag -> rule.path(flag).isBoolean())
                && Stream.of("vpn", "content", "time").allMatch(column -> !elements(rule.path(column)).isEmpty());
    }

    /** Unrestricted: the manager's own Any alone. */
    private static boolean onlyAny(JsonNode value) {
        List<JsonNode> elements = elements(value);
        return elements.size() == 1 && ANY_TYPE.equals(elements.get(0).path("type").asText());
    }

    private static List<JsonNode> elements(JsonNode value) {
        List<JsonNode> elements = new ArrayList<>();
        if (value.isArray()) {
            value.forEach(elements::add);
        } else if (!value.isMissingNode() && !value.isNull()) {
            elements.add(value);
        }
        return elements;
    }

    private static List<String> uids(JsonNode cell) {
        return elements(cell).stream().map(element -> Objects.requireNonNullElse(CpParsers.reference(element), ""))
                .toList();
    }

    private static boolean sameSet(List<String> one, List<String> other) {
        return new HashSet<>(one).equals(new HashSet<>(other));
    }

    static ObjectNode json(CpRule rule) {
        try {
            return (ObjectNode) CpParsers.JSON.readTree(rule.stored().json());
        } catch (JsonProcessingException unreadable) {
            throw RunStop.stopped("RULE_UNREADABLE");
        }
    }

    static Optional<CpRule> parsed(String content) {
        try {
            return CpParsers.rule(CpParsers.JSON.readTree(content));
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
    }

    static String cut(String code) {
        String plain = code.replaceAll("[^A-Za-z0-9_ .,:=-]", "_");
        return plain.length() > 80 ? plain.substring(0, 80) : plain;
    }

    static boolean accepted(ChangeLedger.Row row) {
        return row.outcome().equals(Optional.of(ChangeLedger.Outcome.ACCEPTED));
    }

    static boolean notThere(Reply<CpRule> read) {
        return read instanceof Reply.Refused<CpRule> refused && NOT_FOUND.equals(refused.code());
    }

    static <T> T need(Reply<T> reply) {
        return switch (reply) {
            case Reply.Accepted<T> accepted -> accepted.value();
            case Reply.Refused<T> refused -> throw RunStop.stopped("REQUEST_REFUSED_" + refused.code());
            case Reply.Unclear<T> unclear -> throw RunStop.stopped("NO_CLEAR_ANSWER_TO_A_READ");
            case Reply.NotSent<T> notSent -> throw RunStop.stopped(notSent.reason());
        };
    }

    static <T> Reply<T> reply(CpResult<T> result) {
        return CpRunDriver.reply(result);
    }
}
