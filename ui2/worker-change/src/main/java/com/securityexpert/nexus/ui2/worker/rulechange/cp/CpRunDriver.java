package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C1;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C2;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C3;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C4;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C5;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C6;
import static com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine.C7;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLiveLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedRule;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ChangeLedger.Step;
import com.securityexpert.nexus.ui2.worker.rulechange.run.Reply;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RuleCopies;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunFrame;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.BatchStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates.RuleStatus;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStates;
import com.securityexpert.nexus.ui2.worker.rulechange.run.RunStop;
import com.securityexpert.nexus.ui2.worker.rulechange.run.VendorDriver;
import com.securityexpert.nexus.ui2.worker.rulechange.run.WriteRecords;

/**
 * The Check Point batch of {@code RULE_CHANGE_JOBS_CONTRACT} 6.2, and its part of 6.3: one domain, one session, one
 * publish. A changing request is sent once; an unclear answer is settled by a read. Whatever stops a batch before its
 * publish succeeded, the job's own session is discarded and a new session reads that nothing was left. A publish without
 * a clear end is {@code UNCLEAR} and stops every part that follows. Nothing is ever locked that waits for a person.
 */
public final class CpRunDriver implements VendorDriver {

    /** Contract section 6.2 step 4. */
    private static final Duration TASK_POLL = Duration.ofSeconds(2);
    private static final String NOT_FOUND = "generic_err_object_not_found";

    private final CpConnector connector;
    /** Absent: this driver runs no job that writes new rules. */
    private final WriteRecords writes;

    public CpRunDriver(CpConnector connector) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.writes = null;
    }

    public CpRunDriver(CpConnector connector, WriteRecords writes) {
        this.connector = Objects.requireNonNull(connector, "connector");
        this.writes = Objects.requireNonNull(writes, "writes");
    }

    @Override
    public RuleChangeVendor vendor() {
        return RuleChangeVendor.CHECK_POINT;
    }

    @Override
    public List<RuleChangeRequestLine> lines(ApprovedJobs.Action action) {
        RuleChangeRequestLine write = switch (action) {
            case DISABLE -> C3;
            case ENABLE -> C4;
            case DELETE -> C5;
            case CREATE -> C6;
            // The lines of a write job are those of its approval ({@link VendorDriver#lines(ApprovedJobs.ApprovedJob)}).
            case WRITE -> throw new IllegalArgumentException("a write job names its own lines");
            case TAKE_BACK -> throw new IllegalArgumentException("a take back names its own lines");
        };
        return List.of(C1, C2, write, C7);
    }

    @Override
    public VendorRun open(RunFrame frame) {
        Clients clients = new Clients(connector);
        return new ClosingRun(run(frame, clients), clients);
    }

    private VendorRun run(RunFrame frame, CpConnector connector) {
        if (frame.job().write().isPresent() || frame.job().takeBack().isPresent()) {
            if (writes == null) {
                throw new IllegalStateException("no records for a job that writes new rules");
            }
            if (frame.job().write().isPresent()) {
                return frame.job().write().get().order().merge() == null ? new CpWriteRun(connector, writes, frame)
                        : new CpMergeRun(connector, writes, frame);
            }
            return frame.job().takeBack().get().order().merge() == null ? new CpTakeBackRun(connector, writes, frame)
                    : new CpMergeTakeBackRun(connector, writes, frame);
        }
        return new Run(frame, connector);
    }

    /** The clients one run was given, so that their connections end with it. */
    private static final class Clients implements CpConnector {
        private final CpConnector connector;
        private final List<CpRuleChangeClient> given = new ArrayList<>();

        private Clients(CpConnector connector) {
            this.connector = connector;
        }

        @Override
        public Connection connect(ApprovedJobs.ApprovedJob job, String domain) {
            Connection connection = connector.connect(job, domain);
            given.add(connection.client());
            return connection;
        }

        private void close() {
            given.forEach(CpRuleChangeClient::close);
            given.clear();
        }
    }

    /**
     * Every call of the run frame ends with the connections of its clients closed, also when it stops. No client is kept
     * from one call to the next.
     */
    private record ClosingRun(VendorRun run, Clients clients) implements VendorRun {

        @Override
        public void run(ApprovedBatch batch) {
            closing(() -> run.run(batch));
        }

        @Override
        public void commitAgain(ApprovedBatch batch) {
            closing(() -> run.commitAgain(batch));
        }

        @Override
        public void takeBack(ApprovedBatch batch) {
            closing(() -> run.takeBack(batch));
        }

        @Override
        public boolean inspect(ApprovedBatch batch) {
            try {
                return run.inspect(batch);
            } finally {
                clients.close();
            }
        }

        @Override
        public void compare(ApprovedBatch batch) {
            closing(() -> run.compare(batch));
        }

        @Override
        public void releaseLock(ApprovedBatch batch) {
            closing(() -> run.releaseLock(batch));
        }

        @Override
        public String doneReason() {
            return run.doneReason();
        }

        @Override
        public Optional<RunStates.JobStatus> endAfterRestart(boolean proven) {
            return run.endAfterRestart(proven);
        }

        private void closing(Runnable call) {
            try {
                call.run();
            } finally {
                clients.close();
            }
        }
    }

    /** A signed-in session of one domain and the client that holds it. */
    private record Signed(CpRuleChangeClient client, CpSession session, Function<String, List<String>> packages) {
    }

    private final class Run implements VendorRun {

        private final RunFrame frame;
        private final ApprovedJobs.ApprovedJob job;
        private final ApprovedJobs.Action action;
        private final String jobId;
        /** Rules of the running batch a write of which may stand in our unpublished session. */
        private final Map<String, RuleCopies.RuleCopy> unpublished = new LinkedHashMap<>();
        /** The UID the manager gave a created rule, by the approved UID. */
        private final Map<String, String> created = new HashMap<>();
        /** The comment the manager answered a change with, which it may have cut. */
        private final Map<String, String> answered = new HashMap<>();
        /** Sessions a sign-out was asked for: the manager refuses a second one of a session that is gone. */
        private final Set<String> signedOut = new HashSet<>();
        /** Built by {@link #lastCreated()} on the first rule that needs it. */
        private Map<String, String> lastCreated;

        private final CpConnector connector;

        private Run(RunFrame frame, CpConnector connector) {
            this.connector = connector;
            this.frame = frame;
            this.job = frame.job();
            this.action = job.action();
            this.jobId = job.jobId();
        }

        // ---- 6.2 ------------------------------------------------------------------------------------------------

        @Override
        public void run(ApprovedBatch batch) {
            unpublished.clear();
            created.clear();
            answered.clear();
            Signed write = signIn(batch, false, false);
            boolean publishUnclear = false;
            try {
                status(batch, BatchStatus.WRITING);
                List<RuleCopies.RuleCopy> selected = prepare(batch, write);
                if (selected.isEmpty()) {
                    frame.note("no rule of this batch is left to change");
                    signOut(write);
                    return;
                }
                store(batch, selected);
                write(batch, write, selected);
                List<RuleCopies.RuleCopy> written = inState(batch, selected, RuleStatus.WRITTEN);
                if (written.isEmpty()) {
                    signOut(write);
                    return;
                }
                // Every write was answered with the rule: nothing else can be read before the publish.
                status(batch, BatchStatus.PROVING_CANDIDATE);
                status(batch, BatchStatus.COMMITTING);
                String task = publish(batch, write);
                CpTask.State end = follow(write, task);
                if (end == CpTask.State.FAILED) {
                    throw RunStop.stopped("PUBLISH_FAILED");
                }
                if (end != CpTask.State.SUCCEEDED) {
                    publishUnclear = true;
                    unclear(batch, written, "PUBLISH_NOT_PROVEN");
                    throw RunStop.unclear(end == CpTask.State.PARTIALLY_SUCCEEDED
                            ? "PUBLISH_PARTIAL" : "PUBLISH_END_NOT_SEEN");
                }
                unpublished.clear();
                signOut(write);
                status(batch, BatchStatus.PROVING_RUNNING);
                prove(batch, written);
            } catch (RunStop stop) {
                if (publishUnclear) {
                    throw stop;
                }
                if (unpublished.isEmpty()) {
                    signOut(write);
                    throw stop;
                }
                if (!discard(batch, write)) {
                    throw RunStop.unclear(stop.reason());
                }
                throw stop;
            }
        }

        /** Never a second publish of a session that is gone, and nothing is locked: compare and end {@code UNCLEAR}. */
        @Override
        public void commitAgain(ApprovedBatch batch) {
            frame.lockHeld(false);
            unchanged(batch);
            throw RunStop.unclear("BATCH_SESSION_IS_GONE");
        }

        @Override
        public void takeBack(ApprovedBatch batch) {
            frame.lockHeld(false);
            if (!unchanged(batch)) {
                throw RunStop.unclear("RULES_NOT_AS_COPIED");
            }
        }

        /** In a new read-only session, which sees what is published. A created rule without its UID cannot be read. */
        @Override
        public void compare(ApprovedBatch batch) {
            created.clear();
            answered.clear();
            frame.rows(batch.number()).stream()
                    .filter(r -> r.key().step() == Step.RULE_CREATE && accepted(r))
                    .forEach(r -> created.put(r.key().ruleUid(), r.detail()));
            List<RuleCopies.RuleCopy> copies = frame.copies().read(jobId, batch.number())
                    .map(RuleCopies.Stored::copies).orElse(List.of());
            Signed signed = signIn(batch, true, false);
            for (RuleCopies.RuleCopy copy : ordered(copies)) {
                Compared result = Compared.NOT_READ;
                Reply<CpRule> seen = null;
                if (action != ApprovedJobs.Action.CREATE || created.containsKey(copy.ruleUid())) {
                    Reply<CpRule> now = read(signed, copy, false);
                    seen = now;
                    if (now instanceof Reply.Accepted<CpRule> || notThere(now)) {
                        result = wanted(now, copy) ? Compared.WANTED_STATE
                                : asCopied(now, copy) ? Compared.EARLIER_STATE : Compared.NEITHER;
                    }
                    if (result == Compared.NEITHER) {
                        frame.tell("look for the fields that are not as wanted", copy.ruleName(), notAsWanted(now, copy));
                    }
                    if (now instanceof Reply.Accepted<CpRule> rule && rule.value().lock() != CpLockState.UNLOCKED) {
                        frame.tell("check the lock of the rule", copy.ruleName(), "locked by another session");
                    }
                }
                if (frame.compared(batch.number(), copy, result)) {
                    provenContent(batch, copy, seen);
                }
            }
            signOut(signed);
        }

        @Override
        public void releaseLock(ApprovedBatch batch) {
            // The publish or the discard of a session released what it held.
        }

        // ---- 6.3 ------------------------------------------------------------------------------------------------

        @Override
        public boolean inspect(ApprovedBatch batch) {
            if (frame.states().batch(jobId, batch.number()) == BatchStatus.DONE) {
                return true;
            }
            List<ChangeLedger.Row> rows = frame.rows(batch.number());
            Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, batch.number());
            if (stored.isEmpty()) {
                status(batch, BatchStatus.STOPPED);
                return rows.isEmpty();
            }
            rows.stream().filter(r -> r.key().step() == Step.RULE_CREATE && accepted(r))
                    .forEach(r -> created.put(r.key().ruleUid(), r.detail()));
            List<RuleCopies.RuleCopy> touched = stored.get().copies().stream().filter(copy -> rows.stream()
                    .anyMatch(r -> r.key().ruleUid().equals(copy.ruleUid()))).toList();
            Optional<ChangeLedger.Row> publish = rows.stream().filter(r -> r.key().step() == Step.COMMIT)
                    .reduce((first, last) -> last)
                    .filter(r -> r.outcome().map(o -> o == ChangeLedger.Outcome.ACCEPTED
                            || o == ChangeLedger.Outcome.UNCLEAR).orElse(true));
            Signed read = signIn(batch, true, publish.isPresent());
            boolean discarded = rows.stream().anyMatch(r -> r.key().step() == Step.LOCK_REMOVE && accepted(r));
            Map<String, Reply<CpRule>> seen = new HashMap<>();
            boolean published = false;
            boolean noPublish = publish.isEmpty();
            if (publish.isPresent()) {
                CpTask.State end = publish.get().outcome().equals(Optional.of(ChangeLedger.Outcome.ACCEPTED))
                        ? follow(read, publish.get().detail()) : CpTask.State.UNKNOWN;
                noPublish = end == CpTask.State.FAILED;
                if (!noPublish) {
                    published = !touched.isEmpty() && touched.stream()
                            .filter(copy -> accepted(rows, copy.ruleUid()))
                            .allMatch(copy -> {
                                Reply<CpRule> now = read(read, copy, false);
                                seen.put(copy.ruleUid(), now);
                                return wanted(now, copy);
                            });
                }
                frame.note(published ? "the publish is proven by the rules" : "the publish is not proven");
            }
            boolean proven = true;
            for (RuleCopies.RuleCopy copy : touched) {
                List<ChangeLedger.Row> own = rows.stream().filter(r -> r.key().ruleUid().equals(copy.ruleUid()))
                        .toList();
                boolean sent = own.stream().anyMatch(r -> r.outcome()
                        .map(o -> o != ChangeLedger.Outcome.NOT_SENT && o != ChangeLedger.Outcome.REFUSED)
                        .orElse(true));
                RuleStatus status;
                if (!sent) {
                    status = own.stream().anyMatch(r -> r.outcome()
                            .equals(Optional.of(ChangeLedger.Outcome.REFUSED))) ? RuleStatus.REFUSED
                                    : RuleStatus.PLANNED;
                } else if (published && accepted(own, copy.ruleUid())) {
                    status = RuleStatus.PROVEN;
                } else if (noPublish) {
                    // A rule an earlier session added cannot be seen, nor is it locked: only a discard says it is gone.
                    boolean gone = untouched(read(read, copy, false), copy)
                            && (action != ApprovedJobs.Action.CREATE || discarded);
                    // A process that died before it noted the intent: the rule never left PLANNED.
                    status = !gone ? RuleStatus.UNCLEAR
                            : frame.states().rule(jobId, batch.number(), copy.ruleUid()) == RuleStatus.PLANNED
                                    ? RuleStatus.PLANNED : RuleStatus.TAKEN_BACK;
                } else {
                    status = RuleStatus.UNCLEAR;
                }
                rule(batch, copy.ruleUid(), status, "RESTART");
                if (status == RuleStatus.PROVEN) {
                    provenContent(batch, copy, seen.get(copy.ruleUid()));
                }
                frame.tell("after the restart", copy.ruleName(), status.name());
                proven &= status != RuleStatus.UNCLEAR;
            }
            signOut(read);
            status(batch, published && proven ? BatchStatus.DONE : proven ? BatchStatus.STOPPED : BatchStatus.UNCLEAR);
            return proven;
        }

        // ---- steps ----------------------------------------------------------------------------------------------

        private Signed signIn(ApprovedBatch batch, boolean readOnly, boolean afterPublish) {
            CpConnector.Connection connection = connector.connect(job, batch.targetName());
            CpRuleChangeClient client = connection.client();
            client.journal(frame::journal);
            if (afterPublish) {
                client.followPublishSentEarlier();
            }
            try {
                Supplier<Reply<CpSession>> login = () -> reply(client.login(connection.account(),
                        connection.password(), "Overwatch rule change job " + jobId, "batch " + batch.number(),
                        readOnly));
                Reply<CpSession> answer = afterPublish
                        ? frame.followUp("sign in to the domain, read only", batch.targetName(), login)
                        : frame.read("sign in to the domain" + (readOnly ? ", read only" : ""), batch.targetName(),
                                login);
                return new Signed(client, need(answer), connection.packageOfLayer());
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

        /** Step 2 and what is stored of each rule that passes the comparison with the approval. */
        private List<RuleCopies.RuleCopy> prepare(ApprovedBatch batch, Signed signed) {
            Set<String> listed = new HashSet<>();
            job.batches().stream().filter(b -> b.targetName().equals(batch.targetName()))
                    .forEach(b -> b.rules().forEach(r -> listed.add(r.uid())));
            Set<String> leaving = action == ApprovedJobs.Action.DELETE || action == ApprovedJobs.Action.CREATE
                    ? listed : Set.of();
            Map<String, CpRulebase> read = new HashMap<>();
            // One read of each policy package serves every layer of it in this batch (speed note 2026-12-29).
            Map<String, CpPackage> packages = new HashMap<>();
            Map<String, CpRulebase> layers = new LinkedHashMap<>();
            for (ApprovedRule rule : batch.rules()) {
                if (!layers.containsKey(rule.rulebase())) {
                    layers.put(rule.rulebase(), layer(signed, rule.rulebase(), read, packages));
                }
            }
            List<RuleCopies.RuleCopy> selected = new ArrayList<>();
            for (ApprovedRule approved : batch.rules()) {
                Optional<RuleCopies.RuleCopy> source = job.sourceJobId()
                        .flatMap(id -> frame.copies().copyOf(id, approved.uid()));
                if ((action == ApprovedJobs.Action.ENABLE || action == ApprovedJobs.Action.CREATE)
                        && source.isEmpty()) {
                    skip(batch, approved, "NO_STORED_COPY");
                    continue;
                }
                Optional<CpRule> now = readRule(signed, approved.rulebase(), approved.uid(), approved.name());
                if (action == ApprovedJobs.Action.CREATE) {
                    if (now.isPresent()) {
                        skip(batch, approved, "RULE_STILL_THERE");
                    } else if (!storedRule(source.get()).flatMap(CpRule::comparisonDigest)
                            .equals(Optional.of(approved.contentDigest()))) {
                        skip(batch, approved, "STORED_COPY_DIFFERS");
                    } else {
                        selected.add(source.get());
                    }
                    continue;
                }
                if (now.isEmpty()) {
                    skip(batch, approved, "NOT_FOUND");
                    continue;
                }
                Optional<String> refusal = differs(approved, now.get(), source);
                if (refusal.isPresent()) {
                    skip(batch, approved, refusal.get());
                    continue;
                }
                Optional<CpRulebase.Place> place = layers.get(approved.rulebase()).place(approved.uid(), leaving);
                if (place.isEmpty()) {
                    skip(batch, approved, "NOT_IN_THE_RULEBASE");
                    continue;
                }
                CpStoredRule stored = now.get().stored();
                if (action == ApprovedJobs.Action.DELETE
                        && !(stored.unknownFields().isEmpty() && stored.missingFields().isEmpty())) {
                    frame.tell("check that the rule can be created again", approved.name(),
                            "this program cannot create it again");
                }
                Optional<CpPosition> restore = place.get().restore();
                selected.add(new RuleCopies.RuleCopy(approved.uid(), approved.name(), approved.rulebase(),
                        place.get().number(), stored.json(), now.get().comments(),
                        restore.filter(p -> p.side() == CpPosition.Side.BELOW).map(CpPosition::neighbourUid)
                                .orElse(null),
                        restore.filter(p -> p.side() == CpPosition.Side.ABOVE).map(CpPosition::neighbourUid)
                                .orElse(null)));
            }
            return selected;
        }

        /**
         * The layer still belongs to its package, and all its rules in their order. A layer the package does not list is an
         * inline layer: it belongs to the package when exactly one rule of the package's own (ordered) layers opens it.
         * Only one level: an inline layer opened from another inline layer is not found this way and stops the run.
         *
         * @param read     the rulebases this batch has read already, by layer UID
         * @param packages the policy packages this batch's session has read already, by name: the same request in the
         *                 same session moments earlier, so each package is read once however many of its layers the
         *                 batch touches
         */
        private CpRulebase layer(Signed signed, String layerUid, Map<String, CpRulebase> read,
                Map<String, CpPackage> packages) {
            List<String> names = signed.packages().apply(layerUid);
            if (names.isEmpty()) {
                throw RunStop.stopped("PACKAGE_NOT_KNOWN");
            }
            // The job's list found the layer's rules under more than one package: none is picked for the person.
            if (names.size() > 1) {
                throw RunStop.stopped("LAYER_IN_SEVERAL_PACKAGES");
            }
            String name = names.get(0);
            CpPackage policyPackage = packages.get(name);
            if (policyPackage == null) {
                Reply<CpPackage> answer = frame.read("read the policy package", name,
                        () -> reply(signed.client().showPackage(signed.session(), name)));
                if (answer instanceof Reply.Refused<CpPackage> refused && NOT_FOUND.equals(refused.code())) {
                    throw RunStop.stopped("PACKAGE_NOT_ON_MANAGER");
                }
                policyPackage = need(answer);
                packages.put(name, policyPackage);
            }
            if (!policyPackage.holdsLayer(layerUid)) {
                provenInline(signed, policyPackage, layerUid, read);
            }
            CpRulebase rulebase = read.get(layerUid);
            if (rulebase == null) {
                rulebase = rulebase(signed, layerUid);
                read.put(layerUid, rulebase);
            }
            return rulebase;
        }

        /** Stops the run unless exactly one rule of the package's ordered layers opens {@code inlineUid}. */
        private void provenInline(Signed signed, CpPackage policyPackage, String inlineUid, Map<String, CpRulebase> read) {
            List<String> callers = new ArrayList<>();
            for (CpPackage.Layer ordered : policyPackage.accessLayers()) {
                CpRulebase rulebase = read.get(ordered.uid());
                if (rulebase == null) {
                    rulebase = rulebase(signed, ordered.uid());
                    read.put(ordered.uid(), rulebase);
                }
                rulebase.rules().stream().filter(row -> inlineUid.equals(row.inlineLayerUid()))
                        .forEach(row -> callers.add(row.uid()));
            }
            // Neither listed by the package nor opened from one of its layers: not a layer of this package.
            if (callers.isEmpty()) {
                throw RunStop.stopped("LAYER_NOT_IN_PACKAGE");
            }
            // Opened from more than one place: a change of one of its rules would act in each; none is picked.
            if (callers.size() > 1) {
                throw RunStop.stopped("INLINE_LAYER_CALLER_SEVERAL");
            }
            frame.note("the inline layer is opened by one rule of the policy package");
        }

        /** Every page of one layer's rulebase, which must fit together. */
        private CpRulebase rulebase(Signed signed, String layerUid) {
            List<CpRulebasePage> pages = new ArrayList<>();
            int offset = 0;
            while (true) {
                int from = offset;
                CpRulebasePage page = need(frame.read("read the rulebase of a layer", layerUid,
                        () -> reply(signed.client().showAccessRulebase(signed.session(), layerUid, from))));
                pages.add(page);
                if (page.last() || page.to() <= offset) {
                    break;
                }
                offset = page.to();
            }
            return CpRulebase.of(pages).orElseThrow(() -> RunStop.stopped("RULEBASE_CHANGED_WHILE_READ"));
        }

        private Optional<String> differs(ApprovedRule approved, CpRule now, Optional<RuleCopies.RuleCopy> source) {
            if (now.lock() != CpLockState.UNLOCKED) {
                return Optional.of("LOCKED_BY_ANOTHER_SESSION");
            }
            if (action == ApprovedJobs.Action.DISABLE && !now.enabled()) {
                return Optional.of("ALREADY_DISABLED");
            }
            if (action == ApprovedJobs.Action.ENABLE && now.enabled()) {
                return Optional.of("ALREADY_ENABLED");
            }
            if (action == ApprovedJobs.Action.DELETE && source.isPresent() && now.enabled()) {
                return Optional.of("ENABLED_AGAIN");
            }
            if (action == ApprovedJobs.Action.DELETE && now.inlineLayer().isPresent()) {
                return Optional.of("OPENS_AN_INLINE_LAYER");
            }
            if (!now.comparisonDigest().equals(Optional.of(approved.contentDigest()))) {
                return Optional.of("CHANGED_SINCE_APPROVAL");
            }
            return Optional.empty();
        }

        /** No copy, no change. */
        private void store(ApprovedBatch batch, List<RuleCopies.RuleCopy> selected) {
            try {
                frame.copies().store(jobId, batch.number(), new RuleCopies.Stored(selected, List.of()));
            } catch (RuntimeException unstored) {
                throw RunStop.stopped("RULE_COPY_NOT_STORED");
            }
            frame.note("copies of " + selected.size() + " rules stored");
        }

        /** Step 3. */
        private void write(ApprovedBatch batch, Signed signed, List<RuleCopies.RuleCopy> selected) {
            Map<String, ApprovedRule> approved = new HashMap<>();
            batch.rules().forEach(r -> approved.put(r.uid(), r));
            int refusedInARow = 0;
            for (RuleCopies.RuleCopy copy : ordered(selected)) {
                if (action != ApprovedJobs.Action.CREATE) {
                    Optional<CpRule> now = readRule(signed, copy.rulebase(), copy.ruleUid(), copy.ruleName());
                    Optional<String> refusal = now.isEmpty() ? Optional.of("NOT_FOUND")
                            : differs(approved.get(copy.ruleUid()), now.get(),
                                    job.sourceJobId().flatMap(id -> frame.copies().copyOf(id, copy.ruleUid())))
                                    .or(() -> now.get().comments().equals(copy.oldText())
                                            ? Optional.empty() : Optional.of("CHANGED_SINCE_APPROVAL"));
                    if (refusal.isPresent()) {
                        skip(batch, approved.get(copy.ruleUid()), refusal.get());
                        continue;
                    }
                }
                if (writeRule(batch, signed, copy)) {
                    refusedInARow = 0;
                } else if (++refusedInARow >= job.settings().failedInRowLimit()) {
                    throw RunStop.stopped("TOO_MANY_REFUSED_IN_A_ROW");
                }
            }
        }

        /** False when the rule was refused, so nothing of it was changed. */
        private boolean writeRule(ApprovedBatch batch, Signed signed, RuleCopies.RuleCopy copy) {
            CpRuleChangeClient client = signed.client();
            CpSession session = signed.session();
            String layer = copy.rulebase();
            String uid = copy.ruleUid();
            Step step;
            String operation;
            Supplier<Reply<Optional<CpRule>>> request;
            List<String> warnings = new ArrayList<>();
            switch (action) {
                case DISABLE -> {
                    step = Step.RULE_DISABLE;
                    operation = "disable the rule";
                    request = () -> changed(client.disableRule(session, layer, uid, wantedText(copy)),
                            warnings);
                }
                case ENABLE -> {
                    step = Step.RULE_ENABLE;
                    operation = "enable the rule";
                    request = () -> changed(client.enableRule(session, layer, uid, wantedText(copy)),
                            warnings);
                }
                case DELETE -> {
                    step = Step.RULE_DELETE;
                    operation = "delete the rule";
                    request = () -> switch (reply(client.deleteRule(session, layer, uid))) {
                        case Reply.Accepted<CpRuleChangeClient.Done> done -> {
                            warnings.addAll(done.value().warnings());
                            yield new Reply.Accepted<>(Optional.empty());
                        }
                        case Reply.Refused<CpRuleChangeClient.Done> no -> new Reply.Refused<>(no.code(), no.text());
                        case Reply.Unclear<CpRuleChangeClient.Done> lost -> new Reply.Unclear<>(lost.reason());
                        case Reply.NotSent<CpRuleChangeClient.Done> not -> new Reply.NotSent<>(not.reason());
                    };
                }
                default -> {
                    step = Step.RULE_CREATE;
                    operation = "create the rule from its copy";
                    Optional<CpStoredRule> stored = CpStoredRule.parse(copy.content());
                    Optional<CpPosition> position = position(copy);
                    if (stored.isEmpty() || position.isEmpty()) {
                        rule(batch, uid, RuleStatus.REFUSED, stored.isEmpty() ? "STORED_COPY_UNREADABLE"
                                : "NO_NEIGHBOUR_TO_PLACE_IT_BY");
                        return false;
                    }
                    request = () -> changed(client.addRule(session, layer, position.get(), stored.get()), warnings);
                }
            }
            Reply<Optional<CpRule>> reply = frame.change(key(batch, uid, step), operation, copy.ruleName(), request,
                    now -> action == ApprovedJobs.Action.CREATE ? now.map(CpRule::uid).orElse("") : "");
            switch (reply) {
                case Reply.Accepted<Optional<CpRule>> accepted -> {
                    if (action == ApprovedJobs.Action.CREATE && copy.staysAbove() != null) {
                        lastCreated().put(placeKey(copy), accepted.value().map(CpRule::uid).orElse(""));
                    }
                    if (!warnings.isEmpty()) {
                        warned(batch, copy, warnings);
                    }
                    written(batch, copy, accepted.value());
                    return true;
                }
                case Reply.Refused<Optional<CpRule>> refused -> {
                    rule(batch, uid, RuleStatus.REFUSED, "REFUSED_" + refused.code());
                    frame.tell("change the rule", copy.ruleName(), "skipped, refused: " + refused.code());
                    return false;
                }
                case Reply.NotSent<Optional<CpRule>> notSent -> {
                    // A copy the client will not send as it stands is this rule's problem only.
                    if (notSent.reason().startsWith("STORED_")) {
                        rule(batch, uid, RuleStatus.REFUSED, notSent.reason());
                        frame.tell("change the rule", copy.ruleName(), "skipped: " + notSent.reason());
                        return false;
                    }
                    if (frame.states().rule(jobId, batch.number(), uid) == RuleStatus.INTENT) {
                        rule(batch, uid, RuleStatus.PLANNED, "NOT_SENT");
                    }
                    throw RunStop.stopped(notSent.reason());
                }
                case Reply.Unclear<Optional<CpRule>> lost -> {
                    unpublished.put(uid, copy);
                    rule(batch, uid, RuleStatus.UNCLEAR, "NO_CLEAR_ANSWER");
                    // The UID of a created rule comes with the answer only, so no read can settle a create.
                    if (action != ApprovedJobs.Action.CREATE) {
                        Reply<CpRule> read = frame.read("read the rule to settle the answer", copy.ruleName(),
                                () -> reply(client.showAccessRule(session, layer, uid)));
                        if (wanted(read, copy)) {
                            frame.tell("the read proves the change", copy.ruleName(), "written");
                            frame.settled();
                            written(batch, copy, read instanceof Reply.Accepted<CpRule> now
                                    ? Optional.of(now.value()) : Optional.empty());
                            return true;
                        }
                    }
                    throw RunStop.unclear("RULE_WRITE_UNCLEAR");
                }
            }
        }

        /**
         * A warned change is refused like any rule, but it stands in our unpublished session and one change of a session
         * cannot be undone alone: the session is discarded and nothing of it is published.
         */
        private void warned(ApprovedBatch batch, RuleCopies.RuleCopy copy, List<String> warnings) {
            unpublished.put(copy.ruleUid(), copy);
            rule(batch, copy.ruleUid(), RuleStatus.REFUSED, "REFUSED_MANAGER_WARNED");
            frame.tell("change the rule", copy.ruleName(), "refused: MANAGER_WARNED");
            frame.note(RuleChangeLiveLines.MANAGER_WARNING + String.join("; ", warnings));
            frame.note("the manager answered with a warning; a warning is never passed over; nothing is published");
            throw RunStop.stopped("MANAGER_WARNED");
        }

        private void written(ApprovedBatch batch, RuleCopies.RuleCopy copy, Optional<CpRule> now) {
            unpublished.put(copy.ruleUid(), copy);
            now.ifPresent(rule -> {
                if (action == ApprovedJobs.Action.CREATE) {
                    created.put(copy.ruleUid(), rule.uid());
                } else {
                    answered.put(copy.ruleUid(), rule.comments());
                    if (!rule.comments().equals(wantedText(copy))) {
                        frame.tell("check the comment", copy.ruleName(), "the manager kept another comment");
                    }
                }
            });
            rule(batch, copy.ruleUid(), RuleStatus.WRITTEN, "");
        }

        /**
         * Rules go back from top to bottom: each below the one created before it next to the same rule that stayed, or
         * above the rule that stayed below it.
         */
        private Optional<CpPosition> position(RuleCopies.RuleCopy copy) {
            if (copy.staysAbove() != null) {
                return Optional.of(CpPosition.below(
                        lastCreated().getOrDefault(placeKey(copy), copy.staysAbove())));
            }
            return Optional.ofNullable(copy.staysBelow()).map(CpPosition::above);
        }

        private static String placeKey(RuleCopies.RuleCopy copy) {
            return copy.rulebase() + "\u0000" + copy.staysAbove();
        }

        /**
         * By rulebase and the rule that stayed above, the rule created last below it. Read from the ledger once a run and
         * kept up with what the run creates, so a job of many thousands does not read its ledger for every rule.
         */
        private Map<String, String> lastCreated() {
            if (lastCreated == null) {
                lastCreated = new HashMap<>();
                job.batches().stream().flatMap(b -> frame.rows(b.number()).stream())
                        .sorted(Comparator.comparingLong(ChangeLedger.Row::id))
                        .filter(row -> row.key().step() == Step.RULE_CREATE && accepted(row))
                        .forEach(row -> job.sourceJobId()
                                .flatMap(id -> frame.copies().copyOf(id, row.key().ruleUid()))
                                .filter(c -> c.staysAbove() != null)
                                .ifPresent(c -> lastCreated.put(placeKey(c), row.detail())));
            }
            return lastCreated;
        }

        private String publish(ApprovedBatch batch, Signed signed) {
            Reply<String> reply = frame.change(key(batch, "", Step.COMMIT), "publish the changes of our session",
                    batch.targetName(), () -> reply(signed.client().publish(signed.session())), Function.identity());
            return switch (reply) {
                case Reply.Accepted<String> accepted -> accepted.value();
                case Reply.Refused<String> refused -> throw RunStop.stopped("PUBLISH_REFUSED_" + refused.code());
                case Reply.NotSent<String> notSent -> throw RunStop.stopped(notSent.reason());
                case Reply.Unclear<String> lost -> {
                    unclear(batch, List.copyOf(unpublished.values()), "PUBLISH_NOT_PROVEN");
                    unpublished.clear();
                    throw RunStop.unclear("PUBLISH_UNCLEAR");
                }
            };
        }

        /** A publish that was sent is followed to its end, whatever the switches say meanwhile. */
        private CpTask.State follow(Signed signed, String task) {
            Duration poll = frame.pace().poll().compareTo(TASK_POLL) < 0 ? frame.pace().poll() : TASK_POLL;
            long until = System.nanoTime() + job.settings().commitWait().toNanos();
            try (RunFrame.Beat beat = frame.beat("publish task running")) {
                while (true) {
                    Reply<CpTask> reply = frame.followUp("read the publish task", "",
                            () -> reply(signed.client().showTask(signed.session(), task)));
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

        /** Step 5: a new read-only session; only what it shows counts. */
        private void prove(ApprovedBatch batch, List<RuleCopies.RuleCopy> written) {
            boolean all = true;
            try {
                Signed read = signIn(batch, true, true);
                for (RuleCopies.RuleCopy copy : written) {
                    Reply<CpRule> now = read(read, copy, true);
                    if (wanted(now, copy)) {
                        rule(batch, copy.ruleUid(), RuleStatus.PROVEN, "");
                        provenContent(batch, copy, now);
                        frame.tell("proven in a new session", copy.ruleName(), "proven");
                    } else {
                        rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, "PUBLISHED_STATE_DIFFERS");
                        all = false;
                    }
                }
                signOut(read);
            } catch (RunStop unread) {
                unclear(batch, inState(batch, written, RuleStatus.WRITTEN), "PUBLISHED_STATE_NOT_READ");
                throw RunStop.unclear("PUBLISHED_STATE_NOT_READ");
            }
            if (!all) {
                throw RunStop.unclear("PUBLISHED_STATE_DIFFERS");
            }
        }

        /** What a follow-up job starts from: the rule as published, or for a delete the rule that was stored. */
        private void provenContent(ApprovedBatch batch, RuleCopies.RuleCopy copy, Reply<CpRule> read) {
            Optional<CpRule> rule = action == ApprovedJobs.Action.DELETE ? storedRule(copy)
                    : read instanceof Reply.Accepted<CpRule> now ? Optional.of(now.value()) : Optional.empty();
            rule.flatMap(CpRule::comparisonDigest).ifPresent(
                    digest -> frame.states().provenContent(jobId, batch.number(), copy.ruleUid(), digest));
        }

        /**
         * Discards our own session only and reads in a new one that nothing of the batch was left. False when either is
         * not certain; the rules then stay as they were marked.
         */
        private boolean discard(ApprovedBatch batch, Signed write) {
            boolean answeredByManager;
            try {
                Reply<Integer> reply = frame.cleanup(key(batch, "", Step.LOCK_REMOVE),
                        "discard the changes of our own session", batch.targetName(),
                        () -> reply(write.client().discard(write.session())), String::valueOf);
                answeredByManager = reply instanceof Reply.Accepted<Integer>;
                if (!answeredByManager) {
                    frame.note("the discard was not confirmed");
                    return false;
                }
                signOut(write);
                Signed read = signIn(batch, true, true);
                boolean clean = true;
                for (RuleCopies.RuleCopy copy : unpublished.values()) {
                    RuleStatus was = frame.states().rule(jobId, batch.number(), copy.ruleUid());
                    if (untouched(read(read, copy, true), copy)) {
                        if (was == RuleStatus.WRITTEN) {
                            rule(batch, copy.ruleUid(), RuleStatus.TAKEN_BACK, "DISCARDED");
                        }
                    } else {
                        rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, "NOT_PROVEN_DISCARDED");
                        clean = false;
                    }
                }
                signOut(read);
                frame.note(clean ? "a new session shows that nothing was left" : "something may be left");
                return clean;
            } catch (RunStop stop) {
                frame.note("the discard could not be done or proven: " + stop.reason());
                return false;
            }
        }

        /** Whether the published rules of the batch's writes are as they were copied; marks them accordingly. */
        private boolean unchanged(ApprovedBatch batch) {
            Optional<RuleCopies.Stored> stored = frame.copies().read(jobId, batch.number());
            List<RuleCopies.RuleCopy> written = stored
                    .map(s -> inState(batch, s.copies(), RuleStatus.WRITTEN)).orElse(List.of());
            if (written.isEmpty()) {
                return true;
            }
            Signed read = signIn(batch, true, false);
            boolean all = true;
            for (RuleCopies.RuleCopy copy : written) {
                boolean same = action != ApprovedJobs.Action.CREATE && untouched(read(read, copy, false), copy);
                frame.tell("compare the rule with its copy", copy.ruleName(), same ? "the same" : "not proven");
                if (same) {
                    rule(batch, copy.ruleUid(), RuleStatus.TAKEN_BACK, "NOT_PUBLISHED");
                }
                all &= same;
            }
            signOut(read);
            return all;
        }

        // ---- reads and comparisons ------------------------------------------------------------------------------

        /** Empty only when the manager says the rule is not there; anything else but the rule stops the run. */
        private Optional<CpRule> readRule(Signed signed, String layerUid, String ruleUid, String name) {
            Reply<CpRule> reply = frame.read("read the rule", name,
                    () -> reply(signed.client().showAccessRule(signed.session(), layerUid, ruleUid)));
            if (reply instanceof Reply.Refused<CpRule> refused && NOT_FOUND.equals(refused.code())) {
                return Optional.empty();
            }
            return Optional.of(need(reply));
        }

        /** The rule under the UID it has now. */
        private Reply<CpRule> read(Signed signed, RuleCopies.RuleCopy copy, boolean followUp) {
            String uid = created.getOrDefault(copy.ruleUid(), copy.ruleUid());
            Supplier<Reply<CpRule>> call =
                    () -> reply(signed.client().showAccessRule(signed.session(), copy.rulebase(), uid));
            return followUp ? frame.followUp("read the rule", copy.ruleName(), call)
                    : frame.read("read the rule", copy.ruleName(), call);
        }

        /** Whether the rule is as this job's change leaves it. */
        private boolean wanted(Reply<CpRule> read, RuleCopies.RuleCopy copy) {
            if (action == ApprovedJobs.Action.DELETE) {
                return notThere(read);
            }
            if (action == ApprovedJobs.Action.CREATE) {
                return created.containsKey(copy.ruleUid()) && read instanceof Reply.Accepted<CpRule> now
                        && storedRule(copy).map(was -> now.value().contentDigest().equals(was.contentDigest())
                                && now.value().enabled() == was.enabled()
                                && now.value().comments().equals(was.comments())).orElse(false);
            }
            return read instanceof Reply.Accepted<CpRule> now && storedRule(copy)
                    .map(was -> now.value().contentDigest().equals(was.contentDigest())).orElse(false)
                    && now.value().enabled() == (action == ApprovedJobs.Action.ENABLE)
                    && now.value().comments().equals(answered.getOrDefault(copy.ruleUid(), wantedText(copy)));
        }

        /** Names of fields only, so that a person knows where to look; never a value. */
        private String notAsWanted(Reply<CpRule> read, RuleCopies.RuleCopy copy) {
            Optional<CpRule> was = storedRule(copy);
            if (!(read instanceof Reply.Accepted<CpRule> now) || was.isEmpty()) {
                return "not known";
            }
            List<String> fields = new ArrayList<>(was.get().stored().differingContent(now.value().stored()));
            if (action == ApprovedJobs.Action.ENABLE || action == ApprovedJobs.Action.DISABLE) {
                if (now.value().enabled() != (action == ApprovedJobs.Action.ENABLE)) {
                    fields.add("enabled");
                }
                if (!now.value().comments().equals(wantedText(copy))) {
                    fields.add("comments");
                }
            }
            return fields.isEmpty() ? "not known" : String.join(", ", fields);
        }

        /** Whether the rule is as it was before this job's change, and nobody holds it. */
        private boolean untouched(Reply<CpRule> read, RuleCopies.RuleCopy copy) {
            if (action != ApprovedJobs.Action.CREATE && !(read instanceof Reply.Accepted<CpRule> now
                    && now.value().lock() == CpLockState.UNLOCKED)) {
                return false;
            }
            return asCopied(read, copy);
        }

        /** Whether the rule's content is as it was before this job's change, whoever holds it. */
        private boolean asCopied(Reply<CpRule> read, RuleCopies.RuleCopy copy) {
            if (action == ApprovedJobs.Action.CREATE) {
                return !created.containsKey(copy.ruleUid()) || notThere(read);
            }
            return read instanceof Reply.Accepted<CpRule> now && storedRule(copy).map(was -> now.value().contentDigest().equals(was.contentDigest())
                            && now.value().enabled() == was.enabled()
                            && now.value().comments().equals(was.comments())).orElse(false);
        }

        /** The comment an enable or a disable of this job leaves on the rule. */
        private String wantedText(RuleCopies.RuleCopy copy) {
            String old = copy.oldText() == null ? "" : copy.oldText();
            if (action == ApprovedJobs.Action.DISABLE) {
                return job.settings().text().map(text -> old.isEmpty() ? text : old + " " + text).orElse(old);
            }
            if (action == ApprovedJobs.Action.ENABLE) {
                return job.sourceJobId().flatMap(id -> frame.copies().copyOf(id, copy.ruleUid()))
                        .map(RuleCopies.RuleCopy::oldText).orElse(old);
            }
            return old;
        }

        // ---- small things ---------------------------------------------------------------------------------------

        private ChangeLedger.Key key(ApprovedBatch batch, String ruleUid, Step step) {
            return frame.key(batch.number(), ruleUid, step, false);
        }

        private void status(ApprovedBatch batch, BatchStatus status) {
            frame.states().setBatch(jobId, batch.number(), status);
        }

        private void rule(ApprovedBatch batch, String uid, RuleStatus status, String note) {
            frame.states().setRule(jobId, batch.number(), uid, status, note);
        }

        private void skip(ApprovedBatch batch, ApprovedRule approved, String reason) {
            rule(batch, approved.uid(), RuleStatus.SKIPPED, reason);
            frame.tell("check the rule against the approval", approved.name(), "skipped: " + reason);
        }

        private void unclear(ApprovedBatch batch, List<RuleCopies.RuleCopy> copies, String note) {
            copies.forEach(copy -> rule(batch, copy.ruleUid(), RuleStatus.UNCLEAR, note));
        }

        private List<RuleCopies.RuleCopy> inState(ApprovedBatch batch, List<RuleCopies.RuleCopy> copies,
                RuleStatus status) {
            return copies.stream()
                    .filter(c -> frame.states().rule(jobId, batch.number(), c.ruleUid()) == status).toList();
        }
    }

    // ---- shared ---------------------------------------------------------------------------------------------------

    private static List<RuleCopies.RuleCopy> ordered(List<RuleCopies.RuleCopy> copies) {
        return copies.stream().sorted(Comparator.comparing(RuleCopies.RuleCopy::rulebase)
                .thenComparingInt(RuleCopies.RuleCopy::order)).toList();
    }

    private static Optional<CpRule> storedRule(RuleCopies.RuleCopy copy) {
        try {
            return CpParsers.rule(CpParsers.JSON.readTree(copy.content()));
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
    }

    private static boolean notThere(Reply<CpRule> read) {
        return read instanceof Reply.Refused<CpRule> refused && NOT_FOUND.equals(refused.code());
    }

    private static boolean accepted(ChangeLedger.Row row) {
        return row.outcome().equals(Optional.of(ChangeLedger.Outcome.ACCEPTED));
    }

    private static boolean accepted(List<ChangeLedger.Row> rows, String ruleUid) {
        return rows.stream().anyMatch(r -> r.key().ruleUid().equals(ruleUid) && accepted(r));
    }

    private static <T> T need(Reply<T> reply) {
        return switch (reply) {
            case Reply.Accepted<T> accepted -> accepted.value();
            case Reply.Refused<T> refused -> throw RunStop.stopped("REQUEST_REFUSED_" + refused.code());
            case Reply.Unclear<T> unclear -> throw RunStop.stopped("NO_CLEAR_ANSWER_TO_A_READ");
            case Reply.NotSent<T> notSent -> throw RunStop.stopped(notSent.reason());
        };
    }

    /** The rule of a change's answer; what the same answer said against the change goes into {@code warnings}. */
    private static Reply<Optional<CpRule>> changed(CpResult<CpRuleChangeClient.Changed> result, List<String> warnings) {
        return switch (reply(result)) {
            case Reply.Accepted<CpRuleChangeClient.Changed> accepted -> {
                warnings.addAll(accepted.value().warnings());
                yield new Reply.Accepted<>(Optional.of(accepted.value().rule()));
            }
            case Reply.Refused<CpRuleChangeClient.Changed> refused -> new Reply.Refused<>(refused.code(), refused.text());
            case Reply.Unclear<CpRuleChangeClient.Changed> unclear -> new Reply.Unclear<>(unclear.reason());
            case Reply.NotSent<CpRuleChangeClient.Changed> notSent -> new Reply.NotSent<>(notSent.reason());
        };
    }

    static <T> Reply<T> reply(CpResult<T> result) {
        return switch (result) {
            case CpResult.Accepted<T> accepted -> new Reply.Accepted<>(accepted.value());
            // A refusal of a value also says which field of our request it was, so that a person need not guess.
            case CpResult.Refused<T> refused -> refused.sent()
                    ? new Reply.Refused<>(refused.code().startsWith("generic_err_invalid_parameter")
                            ? refused.code() + CpStoredRule.namedField(refused.message()) : refused.code(),
                            refused.message()) : new Reply.NotSent<>(refused.code());
            case CpResult.Unclear<T> unclear -> new Reply.Unclear<>(unclear.reason());
        };
    }
}
