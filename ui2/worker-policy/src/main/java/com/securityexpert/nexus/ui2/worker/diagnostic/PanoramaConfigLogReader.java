package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.policy.PolicyCompletenessGates;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository.Cursor;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeEvidenceRepository.Evidence;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.worker.discovery.pan.PanoramaApiRoutes;
import com.securityexpert.nexus.ui2.worker.policy.PolicyCompletenessSettings;
import com.securityexpert.nexus.ui2.worker.transcript.JobLiveScope;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

/**
 * Panorama config-log reader for policy change evidence (PO approval 2026-10-18; plan
 * docs/design/POLICY_COLLECTION_COMPLETENESS_PLAN.md section 6, commands P-2, P-3, P-4): "who changed what, when", read
 * incrementally by {@code receive_time} cursor. It is the Panorama counterpart of the firewall config-log half of
 * {@link PanSystemLogCollectJobExecutor} and reuses its page parser ({@link PanLogPage}), its secret redaction
 * ({@link PanLogRedactor}, rule set {@value PanLogRedactor#RULE_SET_ID}) and its cursor semantics (the newest second plus
 * the seqnos already stored at that second); what differs is the target (Panorama, scope {@code panorama}), the gate rows
 * (V163) and what is kept: the raw entries are discarded after parsing and only evidence rows are stored.
 *
 * <ul>
 *   <li><b>Off by default (partial-first).</b> It reads only the one Panorama named by
 *       {@code UI2_POLICY_PAN_CONFIG_LOG_TRIAL_SOURCE}; every other source returns {@code OFF} without a call.</li>
 *   <li><b>Window and admission.</b> It runs inside a policy job, which the claim path admits through
 *       {@link JobWindowPolicy}; it also refuses to start when the job started outside the window, and it shares the
 *       existing six-hour {@code policy_collection_domain} throttle for automatic jobs.</li>
 *   <li><b>Bounds (plan section 6).</b> P-3 seed once per Panorama; P-2 at most {@value PolicyCompletenessGates#PAN_LOG_MAX_PAGES}
 *       pages per run, {@code <n>} 1 to 5000, 8 MiB per page; P-4 every 2 s, at most 30 polls per enqueued job; timeout
 *       30 s per call, no retry. The API key is the policy job's own, passed in; calls are serial.</li>
 *   <li><b>Fail closed.</b> An API error, an unfinished log job or an unreadable answer is {@code UNKNOWN} with the cursor
 *       unchanged and nothing stored; the next window is the retry. The reader never throws for those, so the policy
 *       collection is not affected.</li>
 *   <li><b>What is stored.</b> Per entry: the seqno, the receive time (device-local, never converted), the admin as an HMAC
 *       (or {@code masked:<length>} when a composition passes no key, which the policy pod no longer does), a shape-checked command class and result class, an
 *       HMAC of the path, the opaque device-group ref when the path names one, and the redaction count.
 *       {@code before-/after-change-detail}, names and raw text are never stored.</li>
 *   <li><b>Device groups touched.</b> A read also answers {@link PanChangedGroups} from the {@code full-path} of its own
 *       entries, and counts them in the run note. Nothing is stored for it and no read depends on it.</li>
 * </ul>
 *
 * <p><b>UNKNOWN (plan section 8), not resolved here:</b> the Panorama config-log field content for device-group changes.
 * The field names used below ({@code admin}, {@code cmd}, {@code result}, {@code path}) are the names the firewall
 * config-log measurement saw; whether Panorama writes the same names, and whether {@code path} names the device group, is
 * unmeasured. A field that is absent or not shaped as expected becomes NULL/UNKNOWN in the row, never a guess. Any API rate
 * limit is UNKNOWN as well. Vendor documentation: API Log Retrieval Parameters and Retrieve Logs (see
 * {@link PolicyCompletenessGates}).</p>
 */
public final class PanoramaConfigLogReader {
    @FunctionalInterface public interface Pause { void sleep(Duration duration) throws InterruptedException; }

    /** P-3: the first run reads the newest 100 entries (as the firewall config-log seed). */
    static final int SEED_ENTRIES = 100;
    /** P-2: entries per forward page, within the 1 to 5000 of the approved text. */
    static final int PAGE_SIZE = 1000;
    /**
     * The backfill's page bound per job (PROPOSED in the gate amendment of design section 14; the approved row allows
     * {@value PolicyCompletenessGates#PAN_LOG_MAX_PAGES} per job window): 40 pages of {@value #PAGE_SIZE} entries.
     */
    static final int BACKFILL_MAX_PAGES = 40;
    private static final String DOMAIN_ADMIN = "policy-change-admin-v1";
    /** Domain of {@code path_hmac}; {@link PolicyChangeActorResolver} recomputes it for a rule's own entry path. */
    static final String DOMAIN_PATH = "policy-change-path-v1";
    private static final DateTimeFormatter PAN_TIME = DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss");
    private static final DateTimeFormatter SQL_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final Pattern COMMAND_CLASS = Pattern.compile("[a-z][a-z0-9_-]{0,31}");
    private static final Pattern RESULT_CLASS = Pattern.compile("[A-Za-z][A-Za-z0-9_-]{0,31}");
    private static final Pattern DEVICE_GROUP_PATH = Pattern.compile("/device-group/entry\\[@name=(?:'([^'\\r\\n]{1,255})'|\"([^\"\\r\\n]{1,255})\")\\]");
    /** The documented {@code cmd} values that change configuration (Config Log Fields); commit is deliberately absent. */
    static final java.util.Set<String> CHANGE_COMMANDS = java.util.Set.of("add", "clone", "delete", "edit", "move", "rename", "set");
    /** 1 to 128 characters, no control characters, no redaction marker (the V208 column check repeats the first two). */
    private static final Pattern ADMIN_NAME = Pattern.compile("[^\\p{Cntrl}]{1,128}");
    private static final Comparator<String> SEQNO_ORDER = Comparator.comparing(java.math.BigInteger::new);

    /**
     * @param outcome OFF, COLLECTED, NO_NEW_DATA, BACKLOG or UNKNOWN; {@code reason} is a fixed code for UNKNOWN.
     * @param changedGroups the device groups the changes of this read touched, or NOT_DETERMINED; used by no read yet
     */
    public record Result(String outcome, String reason, int pages, int entries, int stored, long resultBytes, long enqueueToFinMs,
            PanConfigLogShapes.Counts shapes, PanChangedGroups changedGroups) {
        private static final PanChangedGroups NOT_READ = PanChangedGroups.notDetermined(PanChangedGroups.Reason.NOT_READ);
        static Result off() { return new Result("OFF", null, 0, 0, 0, 0, 0, PanConfigLogShapes.Counts.NONE, NOT_READ); }
        static Result unknown(String reason, int pages, long bytes, long ms) { return new Result("UNKNOWN", reason, pages, 0, 0, bytes, ms, PanConfigLogShapes.Counts.NONE, NOT_READ); }
        /** The safe telemetry of plan section 6 (P-2: entries, resultBytes, enqueueToFinMs, pages), plus counts-only shapes (never a name). */
        public String note() {
            return "PAN_CONFIG_LOG outcome=" + outcome + (reason == null ? "" : " reason=" + reason) + " entries=" + entries
                    + " resultBytes=" + resultBytes + " enqueueToFinMs=" + enqueueToFinMs + " pages=" + pages
                    + (shapes == PanConfigLogShapes.Counts.NONE ? "" : " " + shapes.note());
        }
    }

    /** A typed, per-run failure: becomes an UNKNOWN result; the cursor and the evidence are untouched. */
    private static final class Unknown extends RuntimeException {
        final String code;
        Unknown(String code) { super(code, null, false, false); this.code = code; }
    }

    private final DeviceTransport transport;
    private final GateRegistryPort gates;
    private final PolicyChangeEvidenceRepository evidence;
    private final PolicyCollectionRepository policies;
    private final PolicyCompletenessSettings settings;
    private final JobWindowPolicy windows;
    private final HostnameFingerprint fingerprint;
    private final Pause pause;

    /** @param fingerprint the product HMAC key holder, or null (tests, compositions without a key): the admin is then masked. The policy pod always passes it (PO 2026-10-18). */
    public PanoramaConfigLogReader(DeviceTransport transport, GateRegistryPort gates, PolicyChangeEvidenceRepository evidence,
            PolicyCollectionRepository policies, PolicyCompletenessSettings settings, JobWindowPolicy windows,
            HostnameFingerprint fingerprint) {
        this(transport, gates, evidence, policies, settings, windows, fingerprint, d -> Thread.sleep(d.toMillis()));
    }

    public PanoramaConfigLogReader(DeviceTransport transport, GateRegistryPort gates, PolicyChangeEvidenceRepository evidence,
            PolicyCollectionRepository policies, PolicyCompletenessSettings settings, JobWindowPolicy windows,
            HostnameFingerprint fingerprint, Pause pause) {
        this.transport = transport; this.gates = gates; this.evidence = evidence; this.policies = policies;
        this.settings = settings; this.windows = windows; this.fingerprint = fingerprint; this.pause = pause;
    }

    /**
     * Reads one run's worth of the trial Panorama's config log and stores its evidence.
     *
     * @param jobStart when the policy job began; the run is refused if that was outside the job window
     * @param key the policy job's Panorama API key (never logged, never stored)
     */
    public Result read(String sourceId, String jobId, boolean automatic, Instant jobStart, ApiTarget target, char[] key,
            BooleanSupplier lease) {
        if (!settings.panConfigLogTargets(sourceId)) return Result.off();
        if (!windows.isOpen(jobStart)) return Result.unknown("OUTSIDE_JOB_WINDOW", 0, 0, 0);
        if (!PolicyCompletenessGates.panConfigLogEnabled(gates)) return Result.unknown("POLICY_GATE_UNAVAILABLE", 0, 0, 0);
        if (!policies.beginDomain(sourceId, PolicySnapshot.ref("pan-config-log"), automatic)) return Result.unknown("THROTTLED", 0, 0, 0);
        long[] bytes = {0};
        long[] latency = {0};
        int[] pages = {0};
        try {
            Result result = collect(sourceId, jobId, target, new String(key), lease, bytes, latency, pages);
            JobTranscriptScope.add("job", "note", result.note());
            return result;
        } catch (Unknown unknown) {
            Result result = Result.unknown(unknown.code, pages[0], bytes[0], latency[0]);
            JobTranscriptScope.add("job", "note", result.note());
            return result;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return Result.unknown("INTERRUPTED", pages[0], bytes[0], latency[0]);
        }
    }

    private Result collect(String sourceId, String jobId, ApiTarget target, String key, BooleanSupplier lease, long[] bytes,
            long[] latency, int[] pages) throws InterruptedException {
        Optional<Cursor> stored = evidence.cursor(sourceId);
        List<PanLogPage.Entry> fresh = new ArrayList<>();
        Optional<Cursor> newCursor = Optional.empty();
        boolean backlog = false;
        if (stored.isEmpty()) {
            Map<String, String> params = new LinkedHashMap<>();
            params.put("log-type", "config");
            params.put("nlogs", String.valueOf(SEED_ENTRIES));
            List<PanLogPage.Entry> page = fetch(PolicyCompletenessGates.P3_CONFIG_LOG_SEED, params, target, key, lease, bytes, latency, pages);
            fresh.addAll(page);
            if (!page.isEmpty()) newCursor = Optional.of(cursorAt(page));
        } else {
            Forward forward = forward(stored.get().lastReceiveTime(), stored.get().boundarySeqnos(), PolicyCompletenessGates.PAN_LOG_MAX_PAGES,
                    fresh::addAll, target, key, lease, bytes, latency, pages);
            newCursor = forward.cursor();
            backlog = forward.backlog();
        }
        fresh.sort(Comparator.comparing(PanLogPage.Entry::receiveTime).thenComparing(PanLogPage.Entry::seqno, SEQNO_ORDER));
        List<Evidence> rows = new ArrayList<>();
        for (PanLogPage.Entry entry : fresh) rows.add(evidenceOf(sourceId, entry));
        int storedRows;
        try {
            storedRows = evidence.save(sourceId, jobId, rows, newCursor);
        } catch (RuntimeException notStored) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notStored);
            throw new Unknown("EVIDENCE_NOT_STORED");
        }
        String outcome = backlog ? "BACKLOG" : fresh.isEmpty() ? "NO_NEW_DATA" : "COLLECTED";
        // Only a read that went from a stored cursor to the end of the log can say which groups changed.
        PanChangedGroups changed = stored.isEmpty() ? PanChangedGroups.notDetermined(PanChangedGroups.Reason.FIRST_READ)
                : backlog ? PanChangedGroups.notDetermined(PanChangedGroups.Reason.LOG_UNFINISHED)
                : PanChangedGroups.of(sourceId, fresh);
        return new Result(outcome, null, pages[0], fresh.size(), storedRows, bytes[0], latency[0], PanConfigLogShapes.of(fresh), changed);
    }

    /** @param cursor the new cursor when the read moved it; @param backlog more entries remain than the page bound allowed */
    private record Forward(Optional<Cursor> cursor, boolean backlog) {}

    /**
     * The forward pages of P-2 from {@code startTime} (the stored cursor, or the backfill start): at most {@code maxPages}
     * pages of {@value #PAGE_SIZE}, each handed to {@code sink} (without the entries already stored at the boundary second)
     * as soon as it is read, so a long read never holds more than one page of raw entries.
     */
    private Forward forward(String startTime, List<String> startBoundary, int maxPages, java.util.function.Consumer<List<PanLogPage.Entry>> sink,
            ApiTarget target, String key, BooleanSupplier lease, long[] bytes, long[] latency, int[] pages) throws InterruptedException {
        String cursorTime = startTime;
        TreeSet<String> boundary = new TreeSet<>(SEQNO_ORDER);
        boundary.addAll(startBoundary);
        Optional<Cursor> newCursor = Optional.empty();
        boolean backlog = false;
        for (int pageNo = 1; pageNo <= maxPages; pageNo++) {
            if (!PolicyCompletenessGates.PAN_TIMESTAMP.matcher(cursorTime).matches()) throw new Unknown("CURSOR_SHAPE_INVALID");
            Map<String, String> params = new LinkedHashMap<>();
            params.put("log-type", "config");
            params.put("nlogs", String.valueOf(PAGE_SIZE));
            params.put("dir", "forward");
            params.put("query", "(receive_time geq '" + cursorTime + "')");
            List<PanLogPage.Entry> raw = fetch(PolicyCompletenessGates.P2_CONFIG_LOG_ENQUEUE, params, target, key, lease, bytes, latency, pages);
            // "geq <cursor>" never answers an older entry. If it does the query was not honoured (dir=forward and the
            // query syntax are vendor semantics not yet proven on Panorama): UNKNOWN, cursor unchanged.
            for (PanLogPage.Entry e : raw) if (e.receiveTime().compareTo(cursorTime) < 0) throw new Unknown("QUERY_NOT_HONORED");
            String newest = raw.stream().map(PanLogPage.Entry::receiveTime).max(String::compareTo).orElse(cursorTime);
            final String boundaryTime = cursorTime;
            final TreeSet<String> seen = boundary;
            List<PanLogPage.Entry> pageFresh = new ArrayList<>();
            for (PanLogPage.Entry e : raw) if (!(e.receiveTime().equals(boundaryTime) && seen.contains(e.seqno()))) pageFresh.add(e);
            sink.accept(pageFresh);
            TreeSet<String> atNewest = new TreeSet<>(SEQNO_ORDER);
            for (PanLogPage.Entry e : raw) if (e.receiveTime().equals(newest)) atNewest.add(e.seqno());
            if (newest.equals(cursorTime)) atNewest.addAll(boundary);
            boolean full = raw.size() >= PAGE_SIZE;
            if (full && newest.equals(cursorTime)) {
                // More than a page inside one second: paging cannot advance. Step over that second (the loss is not
                // measured here; the run is reported BACKLOG so it is visible, never silently complete).
                cursorTime = plusOneSecond(cursorTime);
                boundary = new TreeSet<>(SEQNO_ORDER);
                newCursor = Optional.of(new Cursor(cursorTime, List.of()));
                backlog = true;
                break;
            }
            if (!newest.equals(cursorTime) || !atNewest.equals(boundary)) {
                cursorTime = newest;
                boundary = atNewest;
                newCursor = Optional.of(new Cursor(cursorTime, new ArrayList<>(boundary)));
            }
            if (!full) break;
            if (pageNo == maxPages) backlog = true;
        }
        return new Forward(newCursor, backlog);
    }

    /**
     * The one-time backfill (PO 2026-12-16; design section 14): the config log read again from {@code sinceDeviceTime}, with the
     * same P-2/P-4 query shape, session, redaction and page size as {@link #read}, so the entries stored before the rule
     * reference could be derived (the path of an edit names a field of the rule) are completed in place. Never automatic: a
     * security administrator starts it as its own policy job, and it reads nothing unless the setting
     * {@value PolicyCompletenessSettings#PAN_CONFIG_LOG_BACKFILL_ENV} approves it (it stays off until the Product Owner approves
     * the gate amendment). It stores through {@link PolicyChangeEvidenceRepository#saveBackfill} and never moves the cursor.
     *
     * @param sinceDeviceTime {@code yyyy/MM/dd HH:mm:ss}, device-local, the first second to read
     * @return OFF when the backfill is not approved for this source; otherwise like {@link #read}, {@code stored} counting the
     *         rows inserted or completed
     */
    public Result backfill(String sourceId, String jobId, Instant jobStart, ApiTarget target, char[] key, BooleanSupplier lease,
            String sinceDeviceTime) {
        if (!settings.panConfigLogTargets(sourceId)) return Result.off();
        if (!settings.panConfigLogBackfillApproved()) return new Result("OFF", "BACKFILL_NOT_APPROVED", 0, 0, 0, 0, 0, PanConfigLogShapes.Counts.NONE, Result.NOT_READ);
        if (!windows.isOpen(jobStart)) return Result.unknown("OUTSIDE_JOB_WINDOW", 0, 0, 0);
        if (!PolicyCompletenessGates.panConfigLogEnabled(gates)) return Result.unknown("POLICY_GATE_UNAVAILABLE", 0, 0, 0);
        if (sinceDeviceTime == null || !PolicyCompletenessGates.PAN_TIMESTAMP.matcher(sinceDeviceTime).matches())
            return Result.unknown("CURSOR_SHAPE_INVALID", 0, 0, 0);
        long[] bytes = {0};
        long[] latency = {0};
        int[] pages = {0};
        int[] counted = {0, 0, 0};
        String[] oldest = {null};
        try {
            Forward forward = forward(sinceDeviceTime, List.of(), BACKFILL_MAX_PAGES, page -> {
                List<Evidence> rows = new ArrayList<>();
                for (PanLogPage.Entry entry : page) rows.add(evidenceOf(sourceId, entry));
                counted[2] += (int) rows.stream().filter(r -> r.ruleRefHmac() != null).count();
                try {
                    counted[1] += evidence.saveBackfill(sourceId, jobId, rows);
                } catch (RuntimeException notStored) {
                    com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(notStored);
                    throw new Unknown("EVIDENCE_NOT_STORED");
                }
                counted[0] += page.size();
                for (PanLogPage.Entry entry : page) if (oldest[0] == null || entry.receiveTime().compareTo(oldest[0]) < 0) oldest[0] = entry.receiveTime();
            }, target, new String(key), lease, bytes, latency, pages);
            Result result = new Result(forward.backlog() ? "BACKLOG" : counted[0] == 0 ? "NO_NEW_DATA" : "COLLECTED", null, pages[0], counted[0],
                    counted[1], bytes[0], latency[0], PanConfigLogShapes.Counts.NONE, Result.NOT_READ);
            JobTranscriptScope.add("job", "note", "PAN_CONFIG_LOG_BACKFILL " + result.note() + " withRuleRef=" + counted[2]
                    + (oldest[0] == null ? "" : " oldestEntryDate=" + oldest[0].substring(0, 10)));
            return result;
        } catch (Unknown unknown) {
            Result result = Result.unknown(unknown.code, pages[0], bytes[0], latency[0]);
            JobTranscriptScope.add("job", "note", "PAN_CONFIG_LOG_BACKFILL " + result.note());
            return result;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return Result.unknown("INTERRUPTED", pages[0], bytes[0], latency[0]);
        }
    }

    /** One page: enqueue (P-3 or P-2), bounded poll to FIN (P-4), parse. */
    private List<PanLogPage.Entry> fetch(PolicyCompletenessGates.Command enqueue, Map<String, String> params, ApiTarget target,
            String key, BooleanSupplier lease, long[] bytes, long[] latency, int[] pages) throws InterruptedException {
        String enqueued = call(enqueue, params, target, key, lease);
        long enqueuedAt = System.nanoTime();
        String logJob = PanLogMeasurementSummary.enqueuedJobId(enqueued)
                .filter(id -> PolicyCompletenessGates.PAN_JOB_ID.matcher(id).matches())
                .orElseThrow(() -> new Unknown("LOG_JOB_NOT_ENQUEUED"));
        for (int poll = 1; poll <= PolicyCompletenessGates.PAN_LOG_MAX_POLLS; poll++) {
            pause.sleep(Duration.ofSeconds(PolicyCompletenessGates.PAN_LOG_POLL_SECONDS));
            Map<String, String> getParams = new LinkedHashMap<>();
            getParams.put("action", "get");
            getParams.put("job-id", logJob);
            String answer = call(PolicyCompletenessGates.P4_LOG_JOB_GET, getParams, target, key, lease);
            String status = PanLogMeasurementSummary.jobStatus(answer).orElseThrow(() -> new Unknown("LOG_JOB_STATUS_UNAVAILABLE"));
            if ("FIN".equals(status)) {
                PanLogPage page;
                try {
                    page = PanLogPage.parse(answer);
                } catch (PanLogPage.Unreadable unreadable) {
                    throw new Unknown(unreadable.code);
                }
                pages[0]++;
                bytes[0] += answer.getBytes(StandardCharsets.UTF_8).length;
                latency[0] = Math.max(latency[0], (System.nanoTime() - enqueuedAt) / 1_000_000);
                return page.entries();
            }
        }
        throw new Unknown("LOG_JOB_NOT_FINISHED");
    }

    /** One gated read; an answer that is not an HTTP 200 success within the size bound is UNKNOWN. Never recorded in a transcript. */
    private String call(PolicyCompletenessGates.Command command, Map<String, String> params, ApiTarget target, String key,
            BooleanSupplier lease) {
        com.securityexpert.nexus.ui2.worker.JobCancellationScope.check();
        if (!lease.getAsBoolean()) throw new Unknown("LEASE_LOST");
        if (!PolicyCompletenessGates.enabled(gates, command)) throw new Unknown("POLICY_GATE_UNAVAILABLE");
        JobLiveScope.record(live -> live.sent("Panorama configuration log read", "panorama"));
        long started = System.nanoTime();
        XmlApiResult result = JobTranscriptScope.withoutRecording(() -> transport.xmlApiCall(target,
                new XmlApiSpec("POST", "log", "", "no_target", params, Map.of(PanoramaApiRoutes.KEY_HEADER_NAME, key)),
                Duration.ofSeconds(command.timeoutS())));
        long durationMs = (System.nanoTime() - started) / 1_000_000;
        JobLiveScope.record(live -> live.answer("Panorama configuration log read", "panorama",
                result.getClass().getSimpleName(), -1, durationMs));
        if (!(result instanceof XmlApiResult.Completed completed)) throw new Unknown("TRANSPORT_FAILED");
        if (completed.httpStatus() != 200 || completed.body() == null) throw new Unknown("API_ERROR");
        if (completed.body().length() > PolicyCompletenessGates.PAN_LOG_MAX_RESULT_CHARS) throw new Unknown("RESULT_TOO_LARGE");
        if (!PanLogMeasurementSummary.success(completed.body())) throw new Unknown("API_ERROR");
        return completed.body();
    }

    /** Redacts, then keeps only the shape-checked evidence fields of one entry. */
    Evidence evidenceOf(String sourceId, PanLogPage.Entry entry) {
        PanLogRedactor.Result redacted = PanLogRedactor.redact("pan_config", entry.fields());
        Map<String, String> fields = redacted.fields();
        String admin = strip(fields.get("admin"));
        String adminRef = admin.isEmpty() ? "UNKNOWN" : fingerprint != null ? fingerprint.ofContent(DOMAIN_ADMIN,
                admin.getBytes(StandardCharsets.UTF_8), 0, admin.getBytes(StandardCharsets.UTF_8).length)
                : "masked:" + Math.min(admin.length(), 999);
        String command = strip(fields.get("cmd")).toLowerCase(java.util.Locale.ROOT);
        String outcome = strip(fields.get("result"));
        String path = strip(fields.get("path"));
        String commandClass = COMMAND_CLASS.matcher(command).matches() ? command : null;
        String resultClass = RESULT_CLASS.matcher(outcome).matches() ? outcome : null;
        String pathOrJob = path.isEmpty() && ("commit".equals(commandClass) || "commit-all".equals(commandClass))
                ? commitJobRef(fields) : path;
        String pathHmac = fingerprint == null || pathOrJob.isEmpty() ? null : fingerprint.ofContent(DOMAIN_PATH,
                pathOrJob.getBytes(StandardCharsets.UTF_8), 0, pathOrJob.getBytes(StandardCharsets.UTF_8).length);
        // Rule reference and administrator name (design section 6, PO D2 2026-11-12). The reference needs the product key; the
        // name is kept only for a successful configuration-change command that names a rule, never for a commit, a failed
        // command or an entry whose path names no rule. A name that is not shaped as expected stays NULL (UNKNOWN).
        // The XPath form of the path is in full-path; path holds the CLI form (design section 15, root cause of 2026-12-17:
        // only path was read, and only in the XPath form, so no entry ever gave a reference). path_hmac stays the hash of path.
        String ruleRef = fingerprint == null ? null : PanRuleRef.fromEntry(fullPath(fields), path)
                .map(parts -> PanRuleRef.hmac(fingerprint, parts)).orElse(null);
        boolean keepName = ruleRef != null && commandClass != null && CHANGE_COMMANDS.contains(commandClass) && "Succeeded".equals(resultClass);
        String adminName = keepName && ADMIN_NAME.matcher(admin).matches() && !admin.contains(PanLogRedactor.REDACTED) ? admin : null;
        return new Evidence("palo_alto", PolicyChangeEvidenceRepository.PAN_CONFIG_LOG, containerRef(sourceId, path), entry.seqno(),
                sqlTime(entry.receiveTime()), "DEVICE_LOCAL", adminRef, commandClass, resultClass, pathHmac, redacted.redactions(),
                null, null, null, null, false, adminName, ruleRef);
    }

    /** The opaque device-group container ref when the path names one; null (UNKNOWN) otherwise. */
    static String containerRef(String sourceId, String path) {
        Matcher m = DEVICE_GROUP_PATH.matcher(path);
        if (!m.find()) return null;
        String name = m.group(1) != null ? m.group(1) : m.group(2);
        return name.contains(PanLogRedactor.REDACTED) ? null : PolicySnapshot.ref(sourceId, "device-group", name);
    }

    /** The XPath form of the entry's path ({@code full-path}); empty when the entry carries none. */
    static String fullPath(Map<String, String> fields) {
        return strip(fields.get("full-path"));
    }

    private static String commitJobRef(Map<String, String> fields) {
        for (String key : new String[] {"jobid", "job_id", "job-id", "job"}) {
            String value = strip(fields.get(key));
            if (!value.isEmpty() && !value.contains(PanLogRedactor.REDACTED)) return "job:" + value;
        }
        return "";
    }

    private static String strip(String value) { return value == null ? "" : value.strip(); }

    private static Cursor cursorAt(List<PanLogPage.Entry> entries) {
        String newest = entries.stream().map(PanLogPage.Entry::receiveTime).max(String::compareTo).orElseThrow();
        TreeSet<String> seqnos = new TreeSet<>(SEQNO_ORDER);
        for (PanLogPage.Entry e : entries) if (e.receiveTime().equals(newest)) seqnos.add(e.seqno());
        return new Cursor(newest, new ArrayList<>(seqnos));
    }

    private static String plusOneSecond(String receiveTime) {
        return LocalDateTime.parse(receiveTime, PAN_TIME).plusSeconds(1).format(PAN_TIME);
    }

    private static String sqlTime(String receiveTime) {
        return LocalDateTime.parse(receiveTime, PAN_TIME).format(SQL_TIME);
    }
}
