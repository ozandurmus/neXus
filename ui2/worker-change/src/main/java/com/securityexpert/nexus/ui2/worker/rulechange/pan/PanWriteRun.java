package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.Run.covers;
import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.need;
import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.reply;
import static com.securityexpert.nexus.ui2.worker.rulechange.pan.PanRunDriver.shaped;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.logging.Logger;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.PanRuleWriting;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeTransitions;
import com.securityexpert.nexus.ui2.policy.PanRehearsalFacts;
import com.securityexpert.nexus.ui2.policy.RehearsalProof;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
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
 * The Panorama job that writes new rules from a narrowing (docs/design/RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md
 * sections 3 to 5): one order, one device group. A rehearsal locks the group, creates the objects and rules and writes the
 * label, reads everything back and compares it, asks the manager to validate, takes everything back, proves that and
 * releases the lock; it never commits. A validation that ends OK with warning lines waits, inside the run and with the lock
 * standing, for a person to go on or to stop ({@code PO_DECISION_RECORD_2026_12_30_PAN_VALIDATION_WARNING_ASKS}). The real run is the same up to the
 * take back, asks again on a warning, and then commits once and proves the running configuration; it never pushes
 * ({@code PO_DECISION_RECORD_2027_01_01_PAN_REAL_RUN_ON}). Its take back after the commit is {@link PanTakeBackRun}.
 *
 * <p>Uncommitted work on the manager stops nothing and is never reverted
 * ({@code PO_DECISION_RECORD_2026_12_29_PAN_PENDING_WORK_DOES_NOT_STOP}): taking back removes only what the job wrote, and
 * the proof is made against the candidate configuration read before the first write. A number of new rules, a day or a
 * job, is a warning, not a refusal.</p>
 *
 * <p>All or nothing: whatever stops the run after a change and before its commit takes back what the job wrote. Before
 * every delete the entry is read and has to be what the job wrote; anything else is left and named. What cannot be taken
 * back or proven ends {@code UNCLEAR} with the lock standing. A changing request is sent once; a lost answer is settled by
 * one read. The lock is taken and left as the other Panorama jobs take and leave it.</p>
 *
 * <p>For every line that the request list marks as still to be proven, the job's log says once, in words, what was sent and
 * whether the answer had the expected shape, with the answer's element names and no value. Names of objects and rules go
 * only into the typed target of a live line.</p>
 */
final class PanWriteRun implements VendorDriver.VendorRun {

    private static final Logger LOG = Logger.getLogger(PanWriteRun.class.getName());
    private static final int BATCH = 1;
    private static final List<String> COLUMNS = List.of("source", "destination", "service");

    private final PanRunDriver.Run shared;
    private final RunFrame frame;
    private final WriteRecords records;
    private final boolean realRunSwitchedOn;
    private final ApprovedJobs.ApprovedJob job;
    private final ApprovedJobs.WriteOrder write;
    private final RuleChangeDigest.Write order;
    private final String jobId;

    private final Set<String> said = new LinkedHashSet<>();
    private final Set<String> facts = new LinkedHashSet<>();
    /** A request that changes the candidate left: whatever stops the run now takes it back. */
    private boolean changed;
    /** The take back was done or tried, or the commit may have happened: nothing is taken back any more. */
    private boolean noTakeBack;
    private String doneReason = "";
    private JobStatus afterRestart;

    PanWriteRun(PanRunDriver.Run shared, RunFrame frame, WriteRecords records, boolean realRunSwitchedOn) {
        this.shared = Objects.requireNonNull(shared, "shared");
        this.frame = Objects.requireNonNull(frame, "frame");
        this.records = Objects.requireNonNull(records, "records");
        this.realRunSwitchedOn = realRunSwitchedOn;
        this.job = frame.job();
        this.write = job.write().orElseThrow();
        this.order = write.order();
        this.jobId = job.jobId();
    }

    /** What the run read before its first change: {@code rules} and {@code objects} are the candidate's. */
    private record Before(String group, PanRulebase rulebase, Map<PanRulebase.Position, List<PanRule>> rules,
            Map<PanObjectKind, List<PanObject>> objects, Map<PanRulebase.Position, List<PanRule>> running,
            Map<PanObjectKind, List<PanObject>> runningObjects, PanRule anchor) {
        List<PanRule> here() {
            return rules.get(rulebase.position());
        }

        Set<String> uuids() {
            Set<String> uuids = new LinkedHashSet<>();
            rules.values().forEach(list -> list.forEach(rule -> uuids.add(rule.uuid())));
            return uuids;
        }
    }

    /** Most lines of one kind of a validation job that are written out. */
    private static final int VALIDATION_LINES = 50;

    // ---- section 5.2 --------------------------------------------------------------------------------------------

    /**
     * A job that writes new rules has no decision for a waiting person, so a stop that leaves a lock standing ends it
     * unclear, where it is compared and settled and where its lock can be released.
     */
    @Override
    public void run(ApprovedBatch batch) {
        try {
            steps(batch);
        } catch (RunStop stop) {
            throw !stop.unclear() && shared.lockSet() ? RunStop.unclear(stop.reason()) : stop;
        }
    }

    private void steps(ApprovedBatch batch) {
        said.clear();
        facts.clear();
        changed = false;
        noTakeBack = false;
        doneReason = "";
        if (!write.rehearsal() && !realRunSwitchedOn) {
            frame.note(PanRuleWriting.REAL_RUN_OFF_WORDS);
            throw RunStop.stopped(PanRuleWriting.REAL_RUN_OFF_CODE);
        }
        String group = batch.targetName();
        if (!group.equals(order.target())) {
            throw RunStop.stopped("ORDER_HAS_ANOTHER_TARGET");
        }
        admitted();
        shared.signIn();
        seen(RuleChangeRequestLine.P1, "the sign-in of the change account (type=keygen)", true);
        fact(PanRehearsalFacts.SIGN_IN, true);
        checkPending(group);
        status(BatchStatus.WRITING);
        shared.newBatch();
        Before before;
        try {
            shared.lock(batch);
            seen(RuleChangeRequestLine.P4, "config-lock add for the device group with the job's text as comment", true);
            fact(PanRehearsalFacts.LOCK_LISTED, true);
            before = look(group);
            if (before == null) {
                release(batch);
                return;
            }
            store(before);
        } catch (RunStop stop) {
            throw shared.lockSet() ? abandon(batch, stop) : stop;
        } catch (RuntimeException unexpected) {
            frame.leaseCheck();
            if (!shared.lockSet()) {
                throw unexpected;
            }
            // No text of the cause: it may quote what a manager answered.
            LOG.warning("rule_change_run_failed: " + unexpected.getClass().getSimpleName());
            throw abandon(batch, RunStop.unclear("RUN_FAILED"));
        }
        try {
            writeAll(before);
            status(BatchStatus.PROVING_CANDIDATE);
            prove(before);
            boolean warned = validate(group, before.anchor().name());
            if (write.rehearsal()) {
                rehearsed(batch, before, warned);
                return;
            }
            if (warned) {
                // The job waited for a person: the candidate has to be proven again before anything is committed.
                prove(before);
            }
            commit(batch, before);
        } catch (RunStop stop) {
            throw takenBack(batch, before, stop);
        } catch (RuntimeException unexpected) {
            frame.leaseCheck();
            LOG.warning("rule_change_run_failed: " + unexpected.getClass().getSimpleName());
            throw takenBack(batch, before, RunStop.unclear("RUN_FAILED"));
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
        List<String> open = PanRehearsalFacts.open(order, seen.facts());
        if (!open.isEmpty()) {
            open.forEach(frame::note);
            throw RunStop.stopped("REHEARSAL_FACT_OPEN");
        }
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

    // ---- step 1 -------------------------------------------------------------------------------------------------

    /**
     * Pending changes are read and said and stop nothing; an unclear answer is said as unknown. No commit or
     * configuration lock may cover the group, as section 5.2 step 1 of the request list says.
     */
    private void checkPending(String group) {
        Reply<Boolean> pending = frame.read("ask for pending changes", "", () -> reply(client().pendingChanges(session())));
        if (pending instanceof Reply.NotSent<Boolean> notSent) {
            throw RunStop.stopped(notSent.reason());
        }
        seen(RuleChangeRequestLine.P2, "check pending-changes", pending instanceof Reply.Accepted<Boolean>);
        if (!(pending instanceof Reply.Accepted<Boolean> answer)) {
            frame.note("the manager says pending changes: unknown");
        } else if (answer.value()) {
            frame.warning("the manager holds changes that are not committed, which may be other administrators' work. "
                    + "They do not stop this job and are never reverted; taking back removes only what this job wrote");
        } else {
            frame.note("the manager says pending changes: no");
        }
        List<PanLock> commitLocks = shared.locks(group, true);
        seen(RuleChangeRequestLine.P2, "show commit-locks", true);
        if (commitLocks.stream().anyMatch(lock -> covers(lock, group))) {
            throw RunStop.stopped("COMMIT_LOCKED");
        }
        List<PanLock> configLocks = shared.locks(group, false);
        seen(RuleChangeRequestLine.P2, "show config-locks", true);
        if (configLocks.stream().anyMatch(lock -> covers(lock, group))) {
            throw RunStop.stopped("CONFIG_LOCKED");
        }
        fact(PanRehearsalFacts.PENDING_AND_LOCKS, pending instanceof Reply.Accepted<Boolean> ? "YES" : "UNKNOWN");
    }

    // ---- step 3 -------------------------------------------------------------------------------------------------

    /**
     * Q1-Q5 and P3 on the live manager: the plan still true, every name still free or still holding its value, and no new
     * rule wider than the narrowed one. Null when the order holds no rule to write.
     */
    private Before look(String group) {
        Map<String, String> parents = read(RuleChangeRequestLine.Q1, "show dg-hierarchy",
                "read the device group hierarchy", "", () -> client().deviceGroupHierarchy(session()));
        List<String> line = new ArrayList<>();
        for (String at = group; at != null && !at.isEmpty(); at = parents.get(at)) {
            if (!parents.containsKey(at) || line.size() > 16) {
                throw RunStop.stopped("GROUP_NOT_IN_TREE");
            }
            line.add(0, at);
        }
        List<String> below = below(parents, group);
        if (!RuleChangeDigest.scopes(line, below).equals(order.scopes())) {
            frame.note("the device group hierarchy is not what the plan read");
            throw RunStop.stopped("HIERARCHY_CHANGED");
        }
        fact(PanRehearsalFacts.HIERARCHY, true);
        PanLiveObjects live = new PanLiveObjects();
        List<Optional<String>> inLine = new ArrayList<>(List.of(Optional.empty()));
        line.forEach(name -> inLine.add(Optional.of(name)));
        for (Optional<String> scope : inLine) {
            readScope(live, scope, true);
        }
        for (String child : below) {
            readScope(live, Optional.of(child), false);
        }
        fact(PanRehearsalFacts.OBJECTS_READ, true);

        Map<PanRulebase.Position, List<PanRule>> candidate = rulebases(group, PanRuleChangeClient.View.CANDIDATE);
        Map<PanRulebase.Position, List<PanRule>> running = rulebases(group, PanRuleChangeClient.View.RUNNING);
        fact(PanRehearsalFacts.RULEBASES, true);
        Map<PanObjectKind, List<PanObject>> objects = groupObjects(group, PanRuleChangeClient.View.CANDIDATE, false);
        Map<PanObjectKind, List<PanObject>> runningObjects =
                groupObjects(group, PanRuleChangeClient.View.RUNNING, false);
        sayUncommitted(candidate, running, same(objects, runningObjects));

        PanRulebase rulebase = new PanRulebase(group, position(write.layer()));
        Optional<PanRule> anchor = PanRuleState.find(candidate.get(rulebase.position()), write.anchorName());
        if (anchor.isEmpty()) {
            throw RunStop.stopped("OLD_RULE_NOT_FOUND");
        }
        if (!anchor.get().uuid().equals(order.anchorUid())
                || !anchor.get().comparisonDigest().equals(Optional.of(order.anchorDigest()))) {
            frame.tell("compare the narrowed rule with the approval", write.anchorName(),
                    "The old rule changed since the approval.");
            throw RunStop.stopped("OLD_RULE_CHANGED");
        }
        alreadyThere(candidate.get(rulebase.position()), anchor.get());
        if (order.rules().isEmpty()) {
            doneReason = ApprovedJobs.ALREADY_THERE;
            frame.note("all rules of this order are there already; nothing is written");
            return null;
        }
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            for (var view : List.of(candidate, running)) {
                if (view.values().stream().anyMatch(list -> PanRuleState.find(list, rule.name()).isPresent())) {
                    frame.tell("look for the name of a new rule", rule.name(), "The name is in use.");
                    throw RunStop.stopped("NAME_TAKEN");
                }
            }
        }
        checkNames(live);
        contained(live, anchor.get());
        return new Before(group, rulebase, candidate, objects, running, runningObjects, anchor.get());
    }

    /** What of the group is not committed, in counts only. It stops nothing. */
    private void sayUncommitted(Map<PanRulebase.Position, List<PanRule>> candidate,
            Map<PanRulebase.Position, List<PanRule>> running, boolean sameObjects) {
        PanRuleState.Differences open = new PanRuleState.Differences(0, 0, 0, 0);
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            open = open.plus(PanRuleState.differences(PanRuleState.seen(running.get(position)),
                    PanRuleState.seen(candidate.get(position))));
        }
        if (open.total() > 0) {
            frame.note("not committed in this device group before the job: " + open.changed() + " rules changed, "
                    + open.added() + " added, " + open.removed() + " removed, " + open.moved() + " moved");
        }
        if (!sameObjects) {
            frame.note("the device group holds objects that are not committed");
        }
    }

    private static List<String> below(Map<String, String> parents, String group) {
        List<String> below = new ArrayList<>();
        parents.keySet().forEach(name -> {
            String at = parents.get(name);
            for (int depth = 0; at != null && !at.isEmpty() && depth < 17; depth++, at = parents.get(at)) {
                if (at.equals(group)) {
                    below.add(name);
                    return;
                }
            }
        });
        return below;
    }

    private void readScope(PanLiveObjects live, Optional<String> scope, boolean inLine) {
        for (PanRuleChangeClient.View view : PanRuleChangeClient.View.values()) {
            for (PanObjectKind kind : PanObjectKind.values()) {
                live.put(scope, inLine, view, kind, objects(scope, kind, view, false));
            }
        }
    }

    private List<PanObject> objects(Optional<String> scope, PanObjectKind kind, PanRuleChangeClient.View view,
            boolean followUp) {
        String sent = (view == PanRuleChangeClient.View.CANDIDATE ? "get" : "show") + " of the " + kind.node()
                + " container of a scope";
        String operation = "read the " + (view == PanRuleChangeClient.View.CANDIDATE ? "candidate " : "running ")
                + kind.node() + " objects";
        RuleChangeRequestLine line = RuleChangeRequestLine.valueOf(kind.line().name());
        Supplier<PanResult<List<PanObject>>> request = () -> client().readObjects(session(), kind, scope, view);
        return followUp ? followUp(line, sent, operation, scope.orElse(""), request)
                : read(line, sent, operation, scope.orElse(""), request);
    }

    /** The group's own containers of the objects the job may create, and their groups. */
    private Map<PanObjectKind, List<PanObject>> groupObjects(String group, PanRuleChangeClient.View view,
            boolean followUp) {
        Map<PanObjectKind, List<PanObject>> objects = new LinkedHashMap<>();
        for (PanObjectKind kind : PanObjectKind.values()) {
            objects.put(kind, objects(Optional.of(group), kind, view, followUp));
        }
        return objects;
    }

    private Map<PanRulebase.Position, List<PanRule>> rulebases(String group, PanRuleChangeClient.View view) {
        return rulebases(group, view, false);
    }

    private Map<PanRulebase.Position, List<PanRule>> rulebases(String group, PanRuleChangeClient.View view,
            boolean followUp) {
        Map<PanRulebase.Position, List<PanRule>> all = new LinkedHashMap<>();
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            PanRulebase rulebase = new PanRulebase(group, position);
            String sent = (view == PanRuleChangeClient.View.CANDIDATE ? "get" : "show")
                    + " of a security rulebase of the device group";
            String operation = "read the " + (view == PanRuleChangeClient.View.CANDIDATE ? "candidate " : "running ")
                    + (position == PanRulebase.Position.PRE ? "pre" : "post") + " rulebase";
            Supplier<PanResult<List<PanRule>>> request = () -> client().readRulebase(session(), rulebase, view);
            all.put(position, followUp ? followUp(RuleChangeRequestLine.P3, sent, operation, group, request)
                    : read(RuleChangeRequestLine.P3, sent, operation, group, request));
        }
        return all;
    }

    /** Every rule the plan found standing is still there, above the narrowed rule. */
    private void alreadyThere(List<PanRule> rules, PanRule anchor) {
        Set<String> above = new LinkedHashSet<>();
        rules.stream().filter(rule -> rule.order() < anchor.order()).forEach(rule -> above.add(rule.uuid()));
        if (!above.containsAll(order.alreadyThere())) {
            frame.note("the rules above the narrowed rule are not what the approval showed");
            throw RunStop.stopped("PLAN_CHANGED");
        }
    }

    private void checkNames(PanLiveObjects live) {
        for (RuleChangeDigest.WriteObject object : order.objects()) {
            boolean address = !object.type().startsWith("service-");
            if (object.reusedUid() == null) {
                if (!live.free(object.name(), address)) {
                    frame.tell("look for the name of a new object", object.name(), "The name is in use.");
                    mark(seq("OBJECT", object.name()), RuleStatus.REFUSED, "NAME_TAKEN");
                    throw RunStop.stopped("NAME_TAKEN");
                }
            } else if (!live.holds(object.name(), PanLiveObjects.value(object.type(), object.value()), address)) {
                frame.tell("check an existing object the plan uses", object.name(), "not the planned value any more");
                throw RunStop.stopped("OBJECT_CHANGED");
            }
        }
    }

    /** No planned rule wider than the narrowed one, both sides read from the manager now. */
    private void contained(PanLiveObjects live, PanRule anchor) {
        Element entry = PanXml.parse(anchor.xml());
        List<Containment.Cell> old = new ArrayList<>();
        for (String column : COLUMNS) {
            boolean narrowed = order.rules().stream().anyMatch(rule -> !unchanged(tokens(rule, column)));
            old.add(narrowed ? new Containment.Cell(false, PanNewRule.negated(entry, column),
                    members(entry, column).stream().map(name -> live.resolve(name, !"service".equals(column))).toList())
                    : Containment.Cell.of(List.of(ResolvedObject.UNKNOWN)));
        }
        // A new rule is the narrowed rule's own content with three lists replaced, so every other field is the same.
        Containment.Conditions conditions = new Containment.Conditions(List.of(), List.of(), List.of(), List.of(),
                "allow", List.of());
        Containment proof = Containment.within(new Containment.Rule(old.get(0), old.get(1), old.get(2), conditions));
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            List<Containment.Cell> cells = new ArrayList<>();
            for (String column : COLUMNS) {
                List<String> tokens = tokens(rule, column);
                cells.add(unchanged(tokens) ? Containment.Cell.unchanged()
                        : Containment.Cell.of(tokens.stream().map(this::planned).toList()));
            }
            Containment.Verdict verdict = proof
                    .prove(new Containment.Rule(cells.get(0), cells.get(1), cells.get(2), conditions));
            if (verdict.state() != Containment.State.INSIDE) {
                String part = verdict.part().name();
                frame.tell("prove the new rules against the narrowed rule", rule.name(),
                        (verdict.state() == Containment.State.WIDER ? "Would be wider: " : "Cannot be proven: ")
                                + part.toLowerCase(Locale.ROOT));
                throw RunStop.stopped((verdict.state() == Containment.State.WIDER ? "WOULD_BE_WIDER_"
                        : "CANNOT_BE_PROVEN_") + part);
            }
        }
        frame.note("no new rule is wider than the narrowed rule, on the values read now");
    }

    private ResolvedObject planned(String token) {
        RuleChangeDigest.WriteObject object = object(token);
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

    /** No copy, no change: the narrowed rule as it was and every element that will be sent. */
    private void store(Before before) {
        List<RuleCopies.RuleCopy> copies = new ArrayList<>();
        String layer = before.rulebase().position() == PanRulebase.Position.PRE ? "pre" : "post";
        copies.add(new RuleCopies.RuleCopy(order.anchorUid(), before.anchor().name(), layer, before.anchor().order(),
                before.anchor().xml(), PanRuleState.text(before.anchor(), "description").orElse(null), null, null));
        for (ApprovedJobs.WriteItem item : write.items()) {
            Optional<String> body = switch (item.kind()) {
                case "LABEL" -> Optional.ofNullable(order.anchorComment());
                case "OBJECT" -> newObjects().stream().filter(object -> object.name().equals(item.name()))
                        .findFirst().map(PanWriteRun::element);
                default -> order.rules().stream().filter(rule -> rule.name().equals(item.name())).findFirst()
                        .map(rule -> newRule(rule, before.anchor()).content());
            };
            body.ifPresent(content -> copies.add(new RuleCopies.RuleCopy("item-" + item.seq(), item.name(), layer,
                    item.seq(), content, null, null, null)));
        }
        List<RuleCopies.Baseline> baselines = new ArrayList<>();
        before.rules().forEach((position, rules) -> baselines.add(new RuleCopies.Baseline(
                position == PanRulebase.Position.PRE ? "pre" : "post", PanRuleState.seen(rules),
                PanRuleState.seen(rules))));
        try {
            frame.copies().store(jobId, BATCH, new RuleCopies.Stored(copies, baselines));
        } catch (RuntimeException unstored) {
            throw RunStop.stopped("RULE_COPY_NOT_STORED");
        }
        frame.note("copy of the narrowed rule and of " + (copies.size() - 1) + " requests stored");
    }

    // ---- step 4 -------------------------------------------------------------------------------------------------

    /** The objects first, then per rule its creation and its move, then the label. */
    private void writeAll(Before before) {
        String group = before.group();
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            int seq = seq("OBJECT", object.name());
            RuleChangeRequestLine line = line(object.type());
            String sent = switch (line) {
                case A1 -> "set of an address entry with one ip-netmask";
                case A2 -> "set of an address entry with one ip-range";
                default -> "set of a service entry with a protocol and a port";
            };
            change(seq, Step.OBJECT_CREATE, line, sent, "create the object", object.name(),
                    () -> createObject(group, object), () -> mark(seq, RuleStatus.INTENT, ""),
                    () -> holdsSent(objects(Optional.of(group), kind(object.type()),
                            PanRuleChangeClient.View.CANDIDATE, false), object.name(), element(object)));
        }
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            int seq = seq("RULE", rule.name());
            PanNewRule made = newRule(rule, before.anchor());
            PanRuleRef ref = new PanRuleRef(before.rulebase(), rule.name());
            change(seq, Step.RULE_CREATE, RuleChangeRequestLine.A4,
                    "set of a new rule: the narrowed rule's content with its three lists, the request number, no uuid",
                    "create the new rule", rule.name(),
                    () -> client().createNewRule(session(), before.rulebase(), made),
                    () -> mark(seq, RuleStatus.INTENT, ""),
                    () -> PanRuleState.find(rulebase(before), rule.name())
                            .map(now -> sameEntry(now, made.content())).orElse(false));
            change(seq, Step.RULE_MOVE, RuleChangeRequestLine.A5, "move before the narrowed rule",
                    "move the new rule directly above the narrowed rule", rule.name(),
                    () -> client().moveAbove(session(), ref, before.anchor().name()), () -> {
                    }, () -> {
                        List<String> names = rulebase(before).stream().map(PanRule::name).toList();
                        int at = names.indexOf(rule.name());
                        return at >= 0 && at + 1 == names.indexOf(before.anchor().name());
                    });
        }
        if (order.anchorComment() != null) {
            int seq = seq("LABEL", null);
            PanRuleRef ref = new PanRuleRef(before.rulebase(), before.anchor().name());
            change(seq, Step.RULE_COMMENT, RuleChangeRequestLine.A6, "set of the description of the narrowed rule",
                    "write the label into the description of the narrowed rule", before.anchor().name(),
                    () -> client().writeDescription(session(), ref, order.anchorComment()),
                    () -> mark(seq, RuleStatus.INTENT, ""),
                    () -> PanRuleState.find(rulebase(before), before.anchor().name())
                            .flatMap(now -> PanRuleState.text(now, "description"))
                            .equals(Optional.of(order.anchorComment())));
        }
    }

    private PanResult<Void> createObject(String group, RuleChangeDigest.WriteObject object) {
        return switch (object.type()) {
            case "host" -> client().createAddress(session(), group, object.name(), object.value() + "/32");
            case "network" -> client().createAddress(session(), group, object.name(), object.value());
            case "address-range" -> client().createRange(session(), group, object.name(), object.value());
            case "service-tcp" -> client().createService(session(), group, object.name(), false, object.value());
            case "service-udp" -> client().createService(session(), group, object.name(), true, object.value());
            default -> throw RunStop.stopped("ORDER_HAS_AN_UNKNOWN_OBJECT");
        };
    }

    private List<PanRule> rulebase(Before before) {
        return read(RuleChangeRequestLine.P3, "get of a security rulebase of the device group",
                "read the candidate rulebase to settle the answer", before.group(),
                () -> client().readRulebase(session(), before.rulebase(), PanRuleChangeClient.View.CANDIDATE));
    }

    /**
     * One changing request with its ledger row. A refusal stops the job; a lost answer is settled by {@code settle}, one
     * read that says whether the wanted state is there.
     */
    private void change(int seq, Step step, RuleChangeRequestLine line, String sent, String operation, String target,
            Supplier<PanResult<Void>> request, Runnable intent, Supplier<Boolean> settle) {
        Reply<Void> answer = frame.change(key(seq, step, false), operation, target, () -> reply(request.get()),
                ignored -> "", intent);
        if (answer instanceof Reply.NotSent<Void> notSent) {
            if (records.item(jobId, seq).state() == RuleStatus.INTENT) {
                mark(seq, RuleStatus.PLANNED, "NOT_SENT");
            }
            throw RunStop.stopped(notSent.reason());
        }
        seen(line, sent, answer instanceof Reply.Accepted<Void>);
        changed = true;
        switch (answer) {
            case Reply.Accepted<Void> accepted -> mark(seq, RuleStatus.WRITTEN, "");
            case Reply.Refused<Void> refused -> {
                // A move that is refused leaves a rule that exists: it stays written and is taken back.
                if (step != Step.RULE_MOVE) {
                    mark(seq, RuleStatus.REFUSED, "REFUSED_" + refused.code());
                }
                throw RunStop.stopped("REFUSED_" + refused.code());
            }
            default -> {
                mark(seq, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
                if (!settle.get()) {
                    throw RunStop.unclear("WRITE_UNCLEAR");
                }
                frame.settled();
                frame.tell("the read proves the change", target, "written");
                mark(seq, RuleStatus.WRITTEN, "");
            }
        }
    }

    // ---- step 5 -------------------------------------------------------------------------------------------------

    /**
     * The new rules equal to what was sent and directly above the narrowed rule in the order of the list, the narrowed rule
     * changed in its description only, every other rule where it was, and the new objects holding exactly what was sent.
     */
    private void prove(Before before) {
        Map<PanRulebase.Position, List<PanRule>> now = rulebases(before.group(), PanRuleChangeClient.View.CANDIDATE);
        List<PanRule> here = now.get(before.rulebase().position());
        List<String> expected = new ArrayList<>(before.here().stream().map(PanRule::name).toList());
        expected.addAll(expected.indexOf(before.anchor().name()),
                order.rules().stream().map(RuleChangeDigest.NewRule::name).toList());
        List<String> failed = new ArrayList<>();
        boolean placed = here.stream().map(PanRule::name).toList().equals(expected);
        if (!placed) {
            failed.add("RULE_ORDER_DIFFERS");
        }
        boolean rulesSame = true;
        Set<String> added = new LinkedHashSet<>();
        for (RuleChangeDigest.NewRule rule : order.rules()) {
            PanNewRule made = newRule(rule, before.anchor());
            Optional<PanRule> read = PanRuleState.find(here, rule.name());
            boolean same = read.map(found -> sameEntry(found, made.content())
                    && !before.uuids().contains(found.uuid())).orElse(false);
            rulesSame &= same;
            read.filter(found -> !same).ifPresent(found -> added.addAll(added(found, made.content())));
        }
        if (!rulesSame) {
            failed.add("NEW_RULE_DIFFERS");
            if (!added.isEmpty()) {
                frame.note("fields the manager holds that were not sent: " + String.join(", ", added));
            }
        }
        Optional<PanRule> anchor = PanRuleState.find(here, before.anchor().name());
        String description = order.anchorComment() != null ? order.anchorComment()
                : PanRuleState.text(before.anchor(), "description").orElse(null);
        boolean label = anchor.map(found -> found.uuid().equals(before.anchor().uuid())
                && withoutDescription(found).equals(withoutDescription(before.anchor()))
                && Objects.equals(PanRuleState.text(found, "description").orElse(null), description)).orElse(false);
        if (!label) {
            failed.add("OLD_RULE_DIFFERS");
        }
        Set<String> ours = new LinkedHashSet<>(order.rules().stream().map(RuleChangeDigest.NewRule::name).toList());
        ours.add(before.anchor().name());
        for (var position : PanRulebase.Position.values()) {
            if (!PanRuleState.seen(now.get(position).stream().filter(rule -> !ours.contains(rule.name())).toList())
                    .equals(PanRuleState.seen(before.rules().get(position).stream()
                            .filter(rule -> !ours.contains(rule.name())).toList()))) {
                failed.add("OTHER_RULE_DIFFERS");
            }
        }
        boolean objectsSame = true;
        for (PanObjectKind kind : List.of(PanObjectKind.ADDRESS, PanObjectKind.SERVICE)) {
            List<PanObject> objects = objects(Optional.of(before.group()), kind, PanRuleChangeClient.View.CANDIDATE,
                    false);
            Map<String, String> wanted = contents(before.objects().get(kind));
            newObjects().stream().filter(object -> kind(object.type()) == kind)
                    .forEach(object -> wanted.put(object.name(), canonical(element(object))));
            Map<String, String> is = contents(objects);
            newObjects().stream().filter(object -> kind(object.type()) == kind).forEach(object -> {
                if (holdsSent(objects, object.name(), element(object))) {
                    is.put(object.name(), canonical(element(object)));
                }
            });
            objectsSame &= is.equals(wanted);
        }
        if (!objectsSame) {
            failed.add("OBJECT_DIFFERS");
        }
        if (!order.rules().isEmpty()) {
            fact(PanRehearsalFacts.RULE_CREATED, rulesSame);
            fact(PanRehearsalFacts.RULE_PLACED, placed);
        }
        if (order.anchorComment() != null) {
            fact(PanRehearsalFacts.LABEL_WRITTEN, label);
        }
        for (RuleChangeDigest.WriteObject object : newObjects()) {
            fact(switch (line(object.type())) {
                case A1 -> PanRehearsalFacts.ADDRESS_CREATED;
                case A2 -> PanRehearsalFacts.RANGE_CREATED;
                default -> PanRehearsalFacts.SERVICE_CREATED;
            }, objectsSame);
        }
        if (!failed.isEmpty()) {
            frame.note("the proof failed: " + String.join(", ", failed.stream().distinct().toList()));
            throw RunStop.stopped("PROOF_" + failed.get(0));
        }
        frame.note(order.rules().size() + " new rules read back as sent, directly above the narrowed rule");
    }

    /**
     * V2 and its job: a failure or an error line takes everything back; warning lines alone are shown and a person
     * decides. True when the validation warned and a person accepted it.
     */
    private boolean validate(String group, String narrowedRule) {
        Reply<PanJobId> answer = frame.change(frame.key(BATCH, "", Step.VALIDATE, false),
                "ask the manager to validate", group, () -> reply(client().validatePartial(session())),
                PanJobId::value);
        if (answer instanceof Reply.NotSent<PanJobId> notSent) {
            throw RunStop.stopped(notSent.reason());
        }
        seen(RuleChangeRequestLine.V2, "validate partial", answer instanceof Reply.Accepted<PanJobId>);
        if (!(answer instanceof Reply.Accepted<PanJobId> started)) {
            fact(PanRehearsalFacts.VALIDATED, false);
            throw RunStop.stopped(answer instanceof Reply.Refused<PanJobId> ? "VALIDATE_REFUSED" : "VALIDATE_NOT_SEEN");
        }
        Optional<PanJob> end = follow(group, started.value(), "validation");
        if (end.isEmpty()) {
            fact(PanRehearsalFacts.VALIDATED, false);
            throw RunStop.stopped("VALIDATE_NOT_SEEN");
        }
        sayValidation(end.get(), group, narrowedRule);
        if (!end.get().succeeded() || !end.get().errors().isEmpty()) {
            fact(PanRehearsalFacts.VALIDATED, false);
            throw RunStop.stopped("VALIDATE_FAILED");
        }
        if (end.get().warnings().isEmpty()) {
            fact(PanRehearsalFacts.VALIDATED, true);
            return false;
        }
        try {
            askAboutWarnings();
        } catch (RunStop stop) {
            fact(PanRehearsalFacts.VALIDATED, false);
            throw stop;
        }
        fact(PanRehearsalFacts.VALIDATED, PanRehearsalFacts.WARNED_ACCEPTED);
        return true;
    }

    /**
     * The job waits for a person with its session, its lock and what it wrote, at most its longest wait for a commit. No
     * request is sent while it waits. It returns only on "go on"; "stop", no answer in time and a cancellation stop the
     * run, which takes everything back.
     */
    private void askAboutWarnings() {
        Duration limit = job.settings().commitWait();
        frame.warning("the validation ended OK with warning lines. The job waits for a security administrator to answer, "
                + "at most " + limit.toMinutes() + " minutes. What it wrote and its lock stay and nothing is committed "
                + "meanwhile; a commit by another administrator would take these candidate changes along. With no answer "
                + "everything is taken back");
        Optional<WriteRecords.ValidationAnswer> given = frame.awaitPerson(
                RuleChangeTransitions.WAITING_FOR_VALIDATION_ANSWER, limit,
                "waiting for the answer to the validation warning", order.rules().size(),
                () -> records.takeValidationAnswer(jobId));
        if (given.isEmpty()) {
            frame.note("nobody answered the validation warning in time");
            throw RunStop.stopped("VALIDATE_WARNING_NOT_ANSWERED");
        }
        WriteRecords.ValidationAnswer answer = given.get();
        frame.warning(answer.goOn() ? "the validation warning was accepted: the job goes on"
                : "the validation warning was not accepted: the job stops and takes its changes back",
                RuleChangeLiveLines.VALIDATION_ANSWER, answer.by());
        frame.note(RuleChangeLiveLines.DECISION_REASON + answer.reason());
        if (!answer.goOn()) {
            throw RunStop.stopped("VALIDATE_WARNING_TAKEN_BACK");
        }
    }

    /**
     * The lines of the validation job, so the person sees what it said. The text is the manager's: it goes behind the
     * prefixes the masked view leaves out whole, and the live recorder removes secrets as from every other line.
     */
    private void sayValidation(PanJob end, String group, String narrowedRule) {
        List<String> details = end.details().stream().filter(line -> !line.isBlank()).toList();
        for (String line : details.subList(0, Math.min(VALIDATION_LINES, details.size()))) {
            frame.note(RuleChangeLiveLines.VALIDATION_DETAIL + line.strip());
        }
        List<String> warnings = end.warnings().stream().filter(line -> !line.isBlank()).toList();
        int shown = Math.min(VALIDATION_LINES, warnings.size());
        for (int at = 0; at < shown; at++) {
            String line = warnings.get(at).strip();
            frame.note(RuleChangeLiveLines.VALIDATION_WARNING_ABOUT + (at + 1) + " of " + warnings.size() + ": "
                    + named(line, group, narrowedRule));
            frame.note(RuleChangeLiveLines.MANAGER_WARNING + line);
        }
        if (details.size() > VALIDATION_LINES || warnings.size() > shown) {
            frame.note("validation job lines not shown: +" + Math.max(0, details.size() - VALIDATION_LINES)
                    + " detail more, +" + (warnings.size() - shown) + " warning more");
        }
    }

    /**
     * Which of this job's names stand in the line, in words without a name. No name in the line does not show that the
     * line is about something else, so that is said as "cannot be told".
     */
    private String named(String line, String group, String narrowedRule) {
        List<String> found = new ArrayList<>();
        if (order.rules().stream().anyMatch(rule -> holdsName(line, rule.name()))) {
            found.add("a new rule of this job");
        }
        if (newObjects().stream().anyMatch(object -> holdsName(line, object.name()))) {
            found.add("a new object of this job");
        }
        if (order.anchorComment() != null && holdsName(line, narrowedRule)) {
            found.add("the narrowed rule, whose description this job wrote");
        }
        if (holdsName(line, group)) {
            found.add("the device group");
        }
        return found.isEmpty() ? "it cannot be told from the text whether it concerns what this job wrote: no name of "
                + "a new rule, a new object, the narrowed rule or the device group was found in it"
                : "it names " + String.join(", ", found);
    }

    /** The name as a whole word: {@code web} is not found in {@code web-2} or {@code web.example}. */
    private static boolean holdsName(String line, String name) {
        return name != null && !name.isEmpty() && Pattern
                .compile("(?<![\\p{Alnum}_.-])" + Pattern.quote(name) + "(?![\\p{Alnum}_-]|\\.\\p{Alnum})")
                .matcher(line).find();
    }

    /** A job that was started is followed to its end, whatever the switches say meanwhile. Empty: the end was not seen. */
    private Optional<PanJob> follow(String group, PanJobId id, String words) {
        long deadline = System.nanoTime() + job.settings().commitWait().toNanos();
        try (RunFrame.Beat beat = frame.beat(words + " job " + id.value() + " is running")) {
            while (true) {
                Reply<PanJob> answer = frame.followUp("ask for the " + words + " job", group,
                        () -> reply(client().jobStatus(session(), id)));
                if (answer instanceof Reply.Accepted<PanJob> read && read.value().finished()) {
                    PanJob end = read.value();
                    seen(RuleChangeRequestLine.P2, "show jobs id", true);
                    frame.note(words + " job " + id.value() + " ended " + (end.succeeded() ? "OK" : "without OK")
                            + " with " + end.details().size() + " detail and " + end.warnings().size()
                            + " warning lines");
                    return Optional.of(end);
                }
                if (answer instanceof Reply.NotSent<PanJob> || System.nanoTime() - deadline >= 0) {
                    return Optional.empty();
                }
                try {
                    Thread.sleep(frame.pace().poll().toMillis());
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return Optional.empty();
                }
            }
        }
    }

    // ---- step 6: the take back ----------------------------------------------------------------------------------

    private void rehearsed(ApprovedBatch batch, Before before, boolean warned) {
        noTakeBack = true;
        if (!takeBack(before)) {
            throw RunStop.unclear("TAKE_BACK_NOT_PROVEN");
        }
        Optional<Boolean> gone = shared.removeLockOnce(batch);
        if (!gone.orElse(false)) {
            throw RunStop.unclear("UNLOCK_UNCLEAR");
        }
        lockRemoved();
        doneReason = ApprovedJobs.REHEARSAL_DONE;
        frame.note("rehearsal: everything was taken back and the lock is released; nothing was committed");
        if (warned) {
            frame.note("the validation is recorded as warned and accepted by a person, not as proven clean");
        }
        Set<String> notSent = new LinkedHashSet<>(write.requestLines().stream().map(Enum::name).toList());
        said.forEach(key -> notSent.remove(key.substring(0, key.indexOf(' '))));
        if (!notSent.isEmpty()) {
            frame.note("lines not sent in this run, so still to be proven: " + String.join(", ", notSent));
        }
    }

    /** What stops the run after the first change: everything is taken back and the lock left, or the job ends unclear. */
    private RunStop takenBack(ApprovedBatch batch, Before before, RunStop stop) {
        if (noTakeBack) {
            return stop;
        }
        if (!changed) {
            return abandon(batch, stop);
        }
        noTakeBack = true;
        frame.note("taking back what this job wrote: " + stop.reason());
        if (!takeBack(before)) {
            return RunStop.unclear(stop.reason());
        }
        frame.note("everything this job wrote is taken back");
        return abandon(batch, stop);
    }

    /** {@link PanRunDriver.Run#abandonLock}, with the fact of the removal when the lock list proved it. */
    private RunStop abandon(ApprovedBatch batch, RunStop stop) {
        RunStop end = shared.abandonLock(batch, stop);
        lockRemoved();
        return end;
    }

    /** Only a read of the lock list that shows our lock gone proves the removal. */
    private void lockRemoved() {
        if (shared.lockRemovalRead()) {
            seen(RuleChangeRequestLine.P4, "config-lock remove for the device group", true);
            fact(PanRehearsalFacts.LOCK_REMOVED, true);
        }
    }

    /** Section 5.1 as amended: the label, the new rules, the new objects and the proof. Nothing is ever reverted. */
    private boolean takeBack(Before before) {
        return frame.cleaning(() -> {
            try {
                if (order.anchorComment() != null && maybeWritten(seq("LABEL", null))) {
                    takeBackLabel(before);
                }
                for (RuleChangeDigest.NewRule rule : order.rules().reversed()) {
                    if (maybeWritten(seq("RULE", rule.name()))) {
                        takeBackRule(before, rule);
                    }
                }
                for (RuleChangeDigest.WriteObject object : newObjects().reversed()) {
                    if (maybeWritten(seq("OBJECT", object.name()))) {
                        takeBackObject(before, object);
                    }
                }
                boolean proven = asBefore(before);
                written(proven ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR, proven ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
                fact(PanRehearsalFacts.TAKEN_BACK, proven);
                if (proven) {
                    frame.settled();
                    frame.note("the candidate of the device group is as it was read before the job");
                }
                return proven;
            } catch (RunStop stop) {
                frame.note("the take back could not be done or proven: " + stop.reason());
                written(RuleStatus.UNCLEAR, "NOT_PROVEN_DISCARDED");
                return false;
            }
        });
    }

    private void takeBackLabel(Before before) {
        String name = before.anchor().name();
        Optional<String> old = PanRuleState.text(before.anchor(), "description").filter(text -> !text.isEmpty());
        Optional<String> now = PanRuleState.find(afterwards(before), name)
                .flatMap(rule -> PanRuleState.text(rule, "description"));
        if (now.equals(PanRuleState.text(before.anchor(), "description"))) {
            return;
        }
        if (!now.equals(Optional.of(order.anchorComment()))) {
            frame.tell("check the description before it is put back", name,
                    "left: differs from what the job wrote");
            return;
        }
        int seq = seq("LABEL", null);
        PanRuleRef ref = new PanRuleRef(before.rulebase(), name);
        if (old.isPresent()) {
            undo(seq, Step.RULE_COMMENT, RuleChangeRequestLine.P6, "set of the old description",
                    "put the old description back", name,
                    () -> client().restoreDescription(session(), ref, old.get()));
        } else {
            undo(seq, Step.RULE_REMOVE_DESCRIPTION, RuleChangeRequestLine.P6, "delete of the description",
                    "remove the description the job wrote", name, () -> client().removeDescription(session(), ref));
        }
    }

    private void takeBackRule(Before before, RuleChangeDigest.NewRule rule) {
        Optional<PanRule> now = PanRuleState.find(afterwards(before), rule.name());
        if (now.isEmpty()) {
            return;
        }
        if (!sameEntry(now.get(), newRule(rule, before.anchor()).content())
                || before.uuids().contains(now.get().uuid())) {
            frame.tell("check the rule before it is deleted", rule.name(), "left: differs from what the job wrote");
            return;
        }
        PanRuleRef ref = new PanRuleRef(before.rulebase(), rule.name());
        undo(seq("RULE", rule.name()), Step.RULE_DELETE, RuleChangeRequestLine.P7,
                "delete of a new rule by its exact path", "delete the new rule", rule.name(),
                () -> client().deleteRule(session(), ref));
    }

    private void takeBackObject(Before before, RuleChangeDigest.WriteObject object) {
        List<PanObject> now = objects(Optional.of(before.group()), kind(object.type()),
                PanRuleChangeClient.View.CANDIDATE, true);
        if (now.stream().noneMatch(found -> found.name().equals(object.name()))) {
            return;
        }
        if (!holdsSent(now, object.name(), element(object))) {
            frame.tell("check the object before it is deleted", object.name(), "left: differs from what the job wrote");
            return;
        }
        undo(seq("OBJECT", object.name()), Step.OBJECT_DELETE, RuleChangeRequestLine.A7,
                "delete of an object entry of the device group", "delete the new object", object.name(),
                () -> object.type().startsWith("service-")
                        ? client().deleteService(session(), before.group(), object.name())
                        : client().deleteAddress(session(), before.group(), object.name()));
    }

    /** A request of the take back: the proof reads afterwards say what it did, so its answer is not trusted. */
    private void undo(int seq, Step step, RuleChangeRequestLine line, String sent, String operation, String target,
            Supplier<PanResult<Void>> request) {
        Reply<Void> answer = frame.cleanup(key(seq, step, true), operation, target, () -> reply(request.get()),
                ignored -> "");
        if (answer instanceof Reply.NotSent<Void> notSent) {
            throw RunStop.stopped(notSent.reason());
        }
        seen(line, sent, answer instanceof Reply.Accepted<Void>);
    }

    private List<PanRule> afterwards(Before before) {
        return followUp(RuleChangeRequestLine.P3, "get of a security rulebase of the device group",
                "read the candidate rulebase", before.group(),
                () -> client().readRulebase(session(), before.rulebase(), PanRuleChangeClient.View.CANDIDATE));
    }

    /** Both rulebases and the group's object containers of the candidate as read before the first change. */
    private boolean asBefore(Before before) {
        boolean rules = sameRulebases(rulebases(before.group(), PanRuleChangeClient.View.CANDIDATE, true),
                before.rules());
        boolean same = same(groupObjects(before.group(), PanRuleChangeClient.View.CANDIDATE, true), before.objects());
        takenBack(RuleChangeRequestLine.P6, PanRehearsalFacts.LABEL_RESTORED, rules);
        takenBack(RuleChangeRequestLine.P7, PanRehearsalFacts.RULES_DELETED, rules);
        takenBack(RuleChangeRequestLine.A7, PanRehearsalFacts.OBJECTS_DELETED, same);
        if (!rules) {
            frame.note("the rulebases are not as before the job");
        }
        if (!same) {
            frame.note("the object containers are not as before the job");
        }
        return rules && same;
    }

    /** A fact of a take back line, only when the line was sent: the read after it says what it did. */
    private void takenBack(RuleChangeRequestLine line, PanRehearsalFacts.Fact fact, boolean asRead) {
        if (said.stream().anyMatch(key -> key.startsWith(line.name() + " "))) {
            fact(fact, asRead);
        }
    }

    // ---- section 5.3: the commit of the real run ----------------------------------------------------------------

    private void commit(ApprovedBatch batch, Before before) {
        String group = before.group();
        status(BatchStatus.COMMITTING);
        if (shared.locks(group, true).stream()
                .anyMatch(lock -> covers(lock, group) && !lock.holder().equals(session().account()))
                || shared.locks(group, false).stream()
                        .anyMatch(lock -> covers(lock, group) && !shared.own(lock, group))) {
            throw RunStop.stopped("FOREIGN_LOCK");
        }
        Map<String, String> parents = read(RuleChangeRequestLine.Q1, "show dg-hierarchy",
                "read the device group hierarchy", "", () -> client().deviceGroupHierarchy(session()));
        List<String> line = new ArrayList<>();
        for (String at = group; at != null && !at.isEmpty() && line.size() <= 16; at = parents.get(at)) {
            line.add(0, at);
        }
        if (!RuleChangeDigest.scopes(line, below(parents, group)).equals(order.scopes())) {
            throw RunStop.stopped("HIERARCHY_CHANGED");
        }
        Map<PanRulebase.Position, List<PanRule>> candidate = rulebases(group, PanRuleChangeClient.View.CANDIDATE);
        Reply<PanJobId> answer = frame.change(frame.key(BATCH, "", Step.COMMIT, false),
                "commit our changes of one device group", group,
                () -> reply(client().commitPartial(session(), group)), PanJobId::value);
        if (answer instanceof Reply.NotSent<PanJobId> notSent) {
            throw RunStop.stopped(notSent.reason());
        }
        seen(RuleChangeRequestLine.P9, "partial commit of the change account and the device group",
                answer instanceof Reply.Accepted<PanJobId>);
        if (answer instanceof Reply.Refused<PanJobId>) {
            throw RunStop.stopped("COMMIT_REFUSED");
        }
        if (!(answer instanceof Reply.Accepted<PanJobId> started)) {
            throw notProven("COMMIT_UNCLEAR");
        }
        Optional<PanJob> end = follow(group, started.value(), "commit");
        if (end.isEmpty()) {
            throw notProven("COMMIT_END_NOT_SEEN");
        }
        if (!end.get().succeeded()) {
            throw RunStop.stopped("COMMIT_FAILED");
        }
        noTakeBack = true;
        status(BatchStatus.PROVING_RUNNING);
        try {
            shared.signInAgain();
            Map<PanRulebase.Position, List<PanRule>> running = rulebases(group, PanRuleChangeClient.View.RUNNING, true);
            if (!runs(before, candidate, running,
                    groupObjects(group, PanRuleChangeClient.View.RUNNING, true))) {
                throw notProven("RUNNING_DIFFERS");
            }
            // The take back finds a rule by the UUID it runs with.
            for (RuleChangeDigest.NewRule rule : order.rules()) {
                PanRuleState.find(running.get(before.rulebase().position()), rule.name()).ifPresent(found -> records
                        .setItem(jobId, seq("RULE", rule.name()), RuleStatus.PROVEN, "", found.uuid()));
            }
            written(RuleStatus.PROVEN, "");
            shared.releaseOwnLock(batch);
        } catch (RunStop stop) {
            throw stop.unclear() ? stop : notProven(stop.reason());
        }
        doneReason = ApprovedJobs.PUBLISHED;
        frame.note("committed and proven in a new session; not pushed");
    }

    /**
     * The running configuration after the commit, when others may hold work that was not committed before the job
     * (decision record PAN pending work, section 3): the new rules, the label and the new objects are as written; every
     * other rule and object has the text the running or the candidate configuration had before the job, what both held is
     * still there, and each rule stands where one of the two had it.
     *
     * @param candidate the proven candidate right before the commit
     */
    private boolean runs(Before before, Map<PanRulebase.Position, List<PanRule>> candidate,
            Map<PanRulebase.Position, List<PanRule>> running, Map<PanObjectKind, List<PanObject>> objects) {
        Set<String> created = new LinkedHashSet<>(order.rules().stream().map(RuleChangeDigest.NewRule::name).toList());
        boolean proven = true;
        int wentAlong = 0;
        for (PanRulebase.Position position : PanRulebase.Position.values()) {
            boolean here = position == before.rulebase().position();
            String layer = position == PanRulebase.Position.PRE ? "pre" : "post";
            List<RuleCopies.Seen> was = PanRuleState.seen(before.running().get(position));
            List<RuleCopies.Seen> pending = PanRuleState.seen(before.rules().get(position));
            List<RuleCopies.RuleCopy> written = new ArrayList<>();
            if (here) {
                List<RuleCopies.Seen> wanted = PanRuleState.seen(candidate.get(position));
                List<RuleCopies.Seen> is = PanRuleState.seen(running.get(position));
                proven &= is.containsAll(wanted.stream().filter(rule -> created.contains(rule.name())).toList());
                created.forEach(name -> written.add(new RuleCopies.RuleCopy(name, name, layer, 0, "", null, null,
                        null)));
                if (order.anchorComment() != null) {
                    // The narrowed rule has to run with the label, whatever it said before.
                    was = labelled(was, wanted, before.anchor().name());
                    pending = labelled(pending, wanted, before.anchor().name());
                }
            }
            Optional<Integer> others = PanRuleState.runningRest(ApprovedJobs.Action.CREATE, running.get(position),
                    new RuleCopies.Baseline(layer, pending, was), candidate.get(position), written);
            proven &= others.isPresent();
            wentAlong += others.orElse(0);
        }
        for (PanObjectKind kind : PanObjectKind.values()) {
            Map<String, String> is = contents(objects.get(kind));
            for (RuleChangeDigest.WriteObject object : newObjects()) {
                if (kind(object.type()) == kind) {
                    proven &= holdsSent(objects.get(kind), object.name(), element(object));
                    is.remove(object.name());
                }
            }
            Map<String, String> was = contents(before.runningObjects().get(kind));
            Map<String, String> pending = contents(before.objects().get(kind));
            proven &= is.entrySet().stream().allMatch(entry -> entry.getValue().equals(was.get(entry.getKey()))
                    || entry.getValue().equals(pending.get(entry.getKey())));
            proven &= was.keySet().stream().filter(pending::containsKey).allMatch(is::containsKey);
        }
        if (proven && wentAlong > 0) {
            frame.note("other rules that went along with the commit: " + wentAlong);
        }
        return proven;
    }

    static List<RuleCopies.Seen> labelled(List<RuleCopies.Seen> view, List<RuleCopies.Seen> wanted,
            String anchor) {
        Optional<RuleCopies.Seen> now = wanted.stream().filter(rule -> rule.name().equals(anchor)).findFirst();
        return view.stream().map(rule -> rule.name().equals(anchor) ? now.orElse(rule) : rule).toList();
    }

    /** Never committed again and nothing deleted; the lock stays and a person looks. */
    private RunStop notProven(String reason) {
        noTakeBack = true;
        written(RuleStatus.UNCLEAR, "PUBLISH_NOT_PROVEN");
        frame.note("Commit not proven.");
        return RunStop.unclear(reason);
    }

    private void release(ApprovedBatch batch) {
        Optional<Boolean> gone = shared.removeLockOnce(batch);
        if (!gone.orElse(false)) {
            throw RunStop.unclear("UNLOCK_UNCLEAR");
        }
        lockRemoved();
    }

    // ---- restart, comparison and decisions ----------------------------------------------------------------------

    @Override
    public void commitAgain(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    /** Its commit is never refused with a word that offers this. */
    @Override
    public void commitEverything(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    @Override
    public void takeBack(ApprovedBatch batch) {
        throw RunStop.unclear("NOT_OFFERED_FOR_THIS_JOB");
    }

    @Override
    public void releaseLock(ApprovedBatch batch) {
        // The run releases its own lock before the batch is done.
    }

    @Override
    public boolean releaseLeftLock(ApprovedBatch batch) {
        boolean released = shared.releaseLeftLock(batch);
        lockRemoved();
        return released;
    }

    /** After the process died: reads only. Nothing is taken back; a person decides what is left. */
    @Override
    public boolean inspect(ApprovedBatch batch) {
        String group = batch.targetName();
        List<ChangeLedger.Row> rows = frame.rows(BATCH).stream()
                .filter(row -> !row.outcome().equals(Optional.of(ChangeLedger.Outcome.NOT_SENT))).toList();
        shared.signIn();
        boolean listed = shared.locks(group, false).stream().anyMatch(lock -> shared.own(lock, group));
        frame.lockHeld(listed);
        frame.note(listed ? "our configuration lock is on the manager" : "our configuration lock is not on the manager");
        boolean clean = rows.stream().noneMatch(row -> row.key().step() == Step.COMMIT
                && !row.outcome().equals(Optional.of(ChangeLedger.Outcome.REFUSED)));
        if (clean && rows.stream().anyMatch(row -> row.key().step() != Step.LOCK_ADD
                && row.key().step() != Step.LOCK_REMOVE)) {
            clean = nothingOfOurs(group);
        }
        written(clean ? RuleStatus.TAKEN_BACK : RuleStatus.UNCLEAR, clean ? "DISCARDED" : "NOT_PROVEN_DISCARDED");
        if (!clean) {
            frame.note("the candidate may hold what this job wrote; look at the device group on the manager");
        }
        afterRestart = clean && !listed ? JobStatus.STOPPED : JobStatus.UNCLEAR;
        status(afterRestart == JobStatus.STOPPED ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
        return afterRestart == JobStatus.STOPPED;
    }

    private boolean nothingOfOurs(String group) {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty()) {
            return false;
        }
        Map<PanRulebase.Position, List<PanRule>> now = rulebases(group, PanRuleChangeClient.View.CANDIDATE, true);
        boolean rules = stored.get().baselines().stream().allMatch(baseline -> PanRuleState
                .seen(now.get("post".equals(baseline.rulebase()) ? PanRulebase.Position.POST : PanRulebase.Position.PRE))
                .equals(baseline.candidate()));
        return rules && newObjects().stream().allMatch(object -> objects(Optional.of(group), kind(object.type()),
                PanRuleChangeClient.View.CANDIDATE, true).stream()
                .noneMatch(found -> found.name().equals(object.name())));
    }

    @Override
    public Optional<JobStatus> endAfterRestart(boolean proven) {
        return Optional.of(proven && afterRestart != JobStatus.UNCLEAR ? JobStatus.STOPPED : JobStatus.UNCLEAR);
    }

    /** For an unclear job: what of the order stands in the candidate now. Reads only; no state changes. */
    @Override
    public void compare(ApprovedBatch batch) {
        Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, BATCH);
        if (stored.isEmpty()) {
            return;
        }
        String group = batch.targetName();
        shared.signIn();
        List<PanRule> rules = rulebases(group, PanRuleChangeClient.View.CANDIDATE)
                .get(position(write.layer()));
        for (ApprovedJobs.WriteItem item : write.items()) {
            Optional<RuleCopies.RuleCopy> sent = stored.get().copies().stream()
                    .filter(copy -> copy.ruleUid().equals("item-" + item.seq())).findFirst();
            if (sent.isEmpty()) {
                continue;
            }
            VendorDriver.Compared result = VendorDriver.Compared.NEITHER;
            if ("LABEL".equals(item.kind())) {
                Optional<PanRule> anchor = PanRuleState.find(rules, write.anchorName());
                Optional<String> now = anchor.flatMap(rule -> PanRuleState.text(rule, "description"));
                String old = stored.get().copies().get(0).oldText();
                result = now.equals(Optional.of(sent.get().content())) ? VendorDriver.Compared.WANTED_STATE
                        : Objects.equals(now.orElse(null), old) ? VendorDriver.Compared.EARLIER_STATE
                                : VendorDriver.Compared.NEITHER;
            } else if ("RULE".equals(item.kind())) {
                Optional<PanRule> now = PanRuleState.find(rules, item.name());
                result = now.isEmpty() ? VendorDriver.Compared.EARLIER_STATE
                        : sameEntry(now.get(), sent.get().content()) ? VendorDriver.Compared.WANTED_STATE
                                : VendorDriver.Compared.NEITHER;
            } else {
                Optional<RuleChangeDigest.WriteObject> object = newObjects().stream()
                        .filter(planned -> planned.name().equals(item.name())).findFirst();
                if (object.isPresent()) {
                    List<PanObject> now = objects(Optional.of(group), kind(object.get().type()),
                            PanRuleChangeClient.View.CANDIDATE, false);
                    result = now.stream().noneMatch(found -> found.name().equals(item.name()))
                            ? VendorDriver.Compared.EARLIER_STATE
                            : holdsSent(now, item.name(), sent.get().content())
                                    ? VendorDriver.Compared.WANTED_STATE : VendorDriver.Compared.NEITHER;
                }
            }
            records.setItem(jobId, item.seq(), records.item(jobId, item.seq()).state(), "COMPARE_" + result.name(),
                    null);
            frame.tell("compare with what the job wanted and what it was", item.name(), result.name());
        }
    }

    // ---- requests -----------------------------------------------------------------------------------------------

    private PanRuleChangeClient client() {
        return shared.client();
    }

    private PanSession session() {
        return shared.session();
    }

    private <T> T read(RuleChangeRequestLine line, String sent, String operation, String target,
            Supplier<PanResult<T>> request) {
        return expected(line, sent, frame.read(operation, target, () -> shaped(sent, request.get())));
    }

    /** A read after a change: a cancellation does not stop it. */
    private <T> T followUp(RuleChangeRequestLine line, String sent, String operation, String target,
            Supplier<PanResult<T>> request) {
        return expected(line, sent, frame.followUp(operation, target, () -> shaped(sent, request.get())));
    }

    private <T> T expected(RuleChangeRequestLine line, String sent, Reply<T> answer) {
        if (!(answer instanceof Reply.NotSent<T>)) {
            seen(line, sent, answer instanceof Reply.Accepted<T>);
        }
        return need(answer);
    }

    /** The session log of a line still to be proven: once per line, request and outcome. */
    private void seen(RuleChangeRequestLine line, String sent, boolean expected) {
        if (said.add(line.name() + " " + sent + " " + expected)) {
            frame.note(line.name() + " (to be proven) sent: " + sent + ". The answer "
                    + (expected ? "had" : "did not have") + " the expected shape; "
                    + client().answerShape(PanRequestLine.valueOf(line.name())) + ".");
        }
    }

    // ---- records ------------------------------------------------------------------------------------------------

    private void status(BatchStatus status) {
        frame.states().setBatch(jobId, BATCH, status);
    }

    private ChangeLedger.Key key(int seq, Step step, boolean takeBack) {
        return frame.key(BATCH, "item-" + seq, step, takeBack);
    }

    private void mark(int seq, RuleStatus status, String note) {
        records.setItem(jobId, seq, status, note, null);
    }

    private boolean maybeWritten(int seq) {
        RuleStatus state = records.item(jobId, seq).state();
        return state == RuleStatus.INTENT || state == RuleStatus.WRITTEN || state == RuleStatus.UNCLEAR
                || state == RuleStatus.REFUSED;
    }

    /** Every item this job wrote, or meant to, gets the state. */
    private void written(RuleStatus status, String note) {
        for (ApprovedJobs.WriteItem item : write.items()) {
            RuleStatus was = records.item(jobId, item.seq()).state();
            if (was == RuleStatus.INTENT || was == RuleStatus.WRITTEN
                    || was == RuleStatus.UNCLEAR && status != RuleStatus.UNCLEAR) {
                mark(item.seq(), status, note);
            }
        }
    }

    private void fact(PanRehearsalFacts.Fact fact, boolean holds) {
        fact(fact, holds ? "YES" : "NO");
    }

    /** A code word, only of a rehearsal, once. */
    private void fact(PanRehearsalFacts.Fact fact, String value) {
        if (write.rehearsal() && facts.add(fact.key())) {
            records.fact(jobId, fact.test(), fact.fact(), value);
        }
    }

    private int seq(String kind, String name) {
        return write.items().stream()
                .filter(item -> item.kind().equals(kind) && (name == null || item.name().equals(name))).findFirst()
                .map(ApprovedJobs.WriteItem::seq).orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    // ---- the order ----------------------------------------------------------------------------------------------

    private List<RuleChangeDigest.WriteObject> newObjects() {
        return order.objects().stream().filter(object -> object.reusedUid() == null).toList();
    }

    /** The object a {@code uid:} or {@code new:} token of the order stands for. */
    private RuleChangeDigest.WriteObject object(String token) {
        String value = token.substring(token.indexOf(':') + 1);
        return order.objects().stream().filter(object -> token.startsWith("uid:") ? value.equals(object.reusedUid())
                : object.reusedUid() == null && value.equals(object.name()))
                .findFirst().orElseThrow(() -> RunStop.stopped("ORDER_HAS_NO_SUCH_ITEM"));
    }

    private PanNewRule newRule(RuleChangeDigest.NewRule rule, PanRule anchor) {
        return PanNewRule.of(anchor, rule.name(), list(rule.source()), list(rule.destination()), list(rule.service()),
                rule.comment());
    }

    private Optional<List<String>> list(List<String> tokens) {
        return unchanged(tokens) ? Optional.empty()
                : Optional.of(tokens.stream().map(token -> object(token).name()).distinct().toList());
    }

    private static boolean unchanged(List<String> tokens) {
        return tokens.stream().allMatch(token -> token.startsWith("same:"));
    }

    private static List<String> tokens(RuleChangeDigest.NewRule rule, String column) {
        return switch (column) {
            case "source" -> rule.source();
            case "destination" -> rule.destination();
            default -> rule.service();
        };
    }

    private static RuleChangeRequestLine line(String type) {
        return switch (type) {
            case "host", "network" -> RuleChangeRequestLine.A1;
            case "address-range" -> RuleChangeRequestLine.A2;
            default -> RuleChangeRequestLine.A3;
        };
    }

    private static PanObjectKind kind(String type) {
        return type.startsWith("service-") ? PanObjectKind.SERVICE : PanObjectKind.ADDRESS;
    }

    private static String element(RuleChangeDigest.WriteObject object) {
        return switch (object.type()) {
            case "host" -> PanObject.netmaskElement(object.value() + "/32");
            case "network" -> PanObject.netmaskElement(object.value());
            case "address-range" -> PanObject.rangeElement(object.value());
            case "service-tcp" -> PanObject.serviceElement(false, object.value());
            case "service-udp" -> PanObject.serviceElement(true, object.value());
            default -> throw RunStop.stopped("ORDER_HAS_AN_UNKNOWN_OBJECT");
        };
    }

    private static PanRulebase.Position position(String layer) {
        return switch (layer) {
            case "Pre rules" -> PanRulebase.Position.PRE;
            case "Post rules" -> PanRulebase.Position.POST;
            default -> throw RunStop.stopped("LAYER_NOT_A_SECURITY_RULEBASE");
        };
    }

    // ---- comparisons --------------------------------------------------------------------------------------------

    private static String canonical(String inside) {
        return PanXml.canonicalContent(PanXml.parse("<entry>" + inside + "</entry>"));
    }

    private static Map<String, String> contents(List<PanObject> objects) {
        Map<String, String> contents = new LinkedHashMap<>();
        objects.forEach(object -> contents.put(object.name(), object.content()));
        return contents;
    }

    /**
     * The entry of this name holds exactly the sent element. A service may also carry {@code override no}, which is the
     * manager's own default and changes nothing about its port (T4).
     */
    private static boolean holdsSent(List<PanObject> objects, String name, String element) {
        return objects.stream().filter(object -> object.name().equals(name)).findFirst()
                .map(object -> object.content().replace("<override><no/></override>", "").equals(canonical(element)))
                .orElse(false);
    }

    /** The top fields of an entry, sorted: the manager may hold them in another order than they were sent. */
    private static List<String> fields(Element entry) {
        return PanXml.children(entry).stream().map(PanXml::canonical).sorted().toList();
    }

    static boolean sameEntry(PanRule rule, String content) {
        return fields(PanXml.parse(rule.xml())).equals(fields(PanXml.parse("<entry>" + content + "</entry>")));
    }

    /** The names of the fields the manager's entry holds and the sent element does not. */
    private static List<String> added(PanRule rule, String content) {
        Set<String> sent = new LinkedHashSet<>(PanXml.children(PanXml.parse("<entry>" + content + "</entry>")).stream()
                .map(Element::getTagName).toList());
        return PanXml.children(PanXml.parse(rule.xml())).stream().map(Element::getTagName)
                .filter(name -> !sent.contains(name)).toList();
    }

    static List<String> withoutDescription(PanRule rule) {
        return PanXml.children(PanXml.parse(rule.xml())).stream()
                .filter(field -> !"description".equals(field.getTagName())).map(PanXml::canonical).toList();
    }

    private static boolean sameRulebases(Map<PanRulebase.Position, List<PanRule>> one,
            Map<PanRulebase.Position, List<PanRule>> other) {
        for (var position : PanRulebase.Position.values()) {
            if (!PanRuleState.seen(one.get(position)).equals(PanRuleState.seen(other.get(position)))) {
                return false;
            }
        }
        return true;
    }

    private static boolean same(Map<PanObjectKind, List<PanObject>> one, Map<PanObjectKind, List<PanObject>> other) {
        for (PanObjectKind kind : PanObjectKind.values()) {
            if (!contents(one.get(kind)).equals(contents(other.get(kind)))) {
                return false;
            }
        }
        return true;
    }

    private static List<String> members(Element entry, String field) {
        return PanXml.child(entry, field)
                .map(list -> PanXml.children(list).stream().map(Element::getTextContent).toList()).orElse(List.of());
    }
}
