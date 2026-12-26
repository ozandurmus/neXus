package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.DomainRun;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository.Mode;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/**
 * Seeded decision oracle for the Check Point changed-only domain reuse of {@code CpDomainReuse} and the setting grammar
 * of {@code CpChangedOnlyDomains}. The property under test: reuse is the exception that needs every proof, and every
 * doubt reads the domain in full ("a partial collection never replaces a complete snapshot", CURRENT_STATE.md).
 *
 * <p>The model below is written from the javadoc of the two classes and from AGENTS.md (UNKNOWN / fail-closed law, identity
 * law), not from the branches of {@code decide}. A domain is reused only when every proof holds: the run is changed-only
 * (or resumes its own request), a scheduled non-resumed run names the domain in the changed-only set, the published-session
 * signal is valid and identical to the stored one, the previous run was complete, every stored snapshot belongs to this
 * source and container and is rule-complete (only the two advisory reasons are tolerated), no database write failed, and a
 * scheduled non-resumed run reuses evidence that is at most the max age old (exactly the max age is fresh). The model
 * reads the stored rows of the fake repository as data, with its own JSON reading and its own failure classification.
 * Where the text does not order several simultaneous doubts, the model accepts any of the doubts that really hold; the
 * order the code happens to use is pinned in the OBSERVED_ tests. Synthetic data only.
 */
class CpDomainReuseDecisionOracleTest {

    private static final int[] SEEDS = {20261129, 7};
    private static final int HISTORIES_PER_SEED = 600;
    private static final int GRAMMAR_CASES_PER_SEED = 1500;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String SOURCE = "mds-1";
    private static final long EPOCH0 = Instant.parse("2026-11-29T12:00:00Z").toEpochMilli();
    private static final long HOUR = 3_600_000L;
    private static final Set<String> VOCABULARY = Set.of("READ", "READ_FULL_MODE", "READ_NOT_IN_CHANGED_ONLY_SET",
        "READ_DATABASE_GAP", "READ_NO_SIGNAL", "READ_NO_COMPLETE_PREVIOUS", "READ_SIGNAL_CHANGED",
        "READ_PREVIOUS_NOT_REUSABLE", "READ_EVIDENCE_TOO_OLD", "RESUMED", "RESUMED_SIGNAL_CHANGED_RECOLLECT", "REUSED");
    private static final List<String> VALID_ISO = List.of("2026-10-05T00:00Z", "2026-10-05T00:00+0000",
        "2026-10-05T02:00+02:00", "2026-10-05T02:00:00+0200");

    // ------------------------------------------------------------------------------------------------------------
    // Seeded generator (mulberry32).
    // ------------------------------------------------------------------------------------------------------------

    private static final class Rng {
        private int state;
        Rng(long seed) { state = (int) (seed ^ (seed >>> 32)); }
        int next() {
            state += 0x6D2B79F5;
            int t = state;
            t = (t ^ (t >>> 15)) * (t | 1);
            t ^= t + (t ^ (t >>> 7)) * (t | 61);
            return t ^ (t >>> 14);
        }
        int nextInt(int bound) { return (int) ((next() & 0xFFFFFFFFL) % bound); }
        boolean chance(int percent) { return nextInt(100) < percent; }
        <T> T pick(List<T> items) { return items.get(nextInt(items.size())); }
        int weighted(int... weights) {
            int total = 0;
            for (int w : weights) total += w;
            int r = nextInt(total);
            for (int i = 0; i < weights.length; i++) { if (r < weights[i]) return i; r -= weights[i]; }
            return weights.length - 1;
        }
        String hex(int n) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < n; i++) b.append("0123456789abcdef".charAt(nextInt(16)));
            return b.toString();
        }
        String reference() { return hex(8) + "-" + hex(4) + "-" + hex(4) + "-" + hex(4) + "-" + hex(12); }
    }

    // ------------------------------------------------------------------------------------------------------------
    // The fake repository: the stored rows are data the model reads, never logic.
    // ------------------------------------------------------------------------------------------------------------

    private static final class Fake {
        record Attempt(String kind, String container, String key, String status, boolean complete, String signal,
                String snapshots, boolean failed) {}
        final Map<String, DomainRun> latest = new HashMap<>();
        final Map<String, String> latestJob = new HashMap<>();
        final Map<String, DomainRun> byJob = new HashMap<>();
        final Map<String, String[]> units = new HashMap<>();
        final List<Attempt> attempts = new ArrayList<>();
        final Map<String, Integer> failDomainAt = new HashMap<>(), failUnitAt = new HashMap<>();
        final Map<String, Integer> domainCalls = new HashMap<>(), unitCalls = new HashMap<>();

        void newRun() { failDomainAt.clear(); failUnitAt.clear(); domainCalls.clear(); unitCalls.clear(); attempts.clear(); }
        List<Attempt> drain() { var copy = List.copyOf(attempts); attempts.clear(); return copy; }
        void override(String container, DomainRun row, int serial) {
            latest.put(container, row); latestJob.put(container, "override-" + serial);
        }

        PolicyCollectionRepository repository() {
            var repo = mock(PolicyCollectionRepository.class);
            when(repo.previousDomain(anyString(), anyString())).thenAnswer(call ->
                Optional.ofNullable(latest.get((String) call.getArgument(1))));
            when(repo.domainForRequest(any(), anyString())).thenAnswer(call -> {
                var request = (PolicyCollectionRepository.Request) call.getArgument(0);
                if (request.jobId().isEmpty()) return Optional.<DomainRun>empty();
                return Optional.ofNullable(byJob.get(request.jobId() + "|" + call.getArgument(1)));
            });
            when(repo.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class), anyString(), anyInt(),
                    nullable(String.class), anyString())).thenAnswer(call -> {
                var request = (PolicyCollectionRepository.Request) call.getArgument(0);
                String container = call.getArgument(1), status = call.getArgument(2), signal = call.getArgument(4),
                    snapshots = call.getArgument(5);
                boolean complete = call.getArgument(3);
                int n = domainCalls.merge(container, 1, Integer::sum);
                boolean fail = Integer.valueOf(n).equals(failDomainAt.get(container));
                attempts.add(new Attempt("domain", container, container, status, complete, signal, snapshots, fail));
                if (fail) throw new PolicyDatabaseFailure("saveDomain", "DOMAIN_UPSERT", 0L);
                var row = new DomainRun(complete, signal, snapshots);
                String key = request.jobId() + "|" + container;
                boolean inserted = !byJob.containsKey(key);
                byJob.put(key, row);
                if (inserted || request.jobId().equals(latestJob.get(container))) { latest.put(container, row); latestJob.put(container, request.jobId()); }
                return true;
            });
            when(repo.saveUnit(any(), anyString(), anyString(), anyString())).thenAnswer(call -> {
                var request = (PolicyCollectionRepository.Request) call.getArgument(0);
                String unit = call.getArgument(1), version = call.getArgument(2), snapshot = call.getArgument(3);
                int n = unitCalls.merge(unit, 1, Integer::sum);
                boolean fail = Integer.valueOf(n).equals(failUnitAt.get(unit));
                attempts.add(new Attempt("unit", containerOf(snapshot), unit, "", true, version, snapshot, fail));
                if (fail) throw new PolicyDatabaseFailure("saveUnit", "UNIT_UPSERT", 0L);
                units.put(request.jobId() + "|" + unit, new String[] {version, snapshot});
                return true;
            });
            when(repo.resumedUnit(any(), anyString(), anyString())).thenAnswer(call -> {
                var request = (PolicyCollectionRepository.Request) call.getArgument(0);
                String[] stored = units.get(request.jobId() + "|" + call.getArgument(1));
                if (stored == null || !stored[0].equals(call.getArgument(2))) return Optional.<String>empty();
                return Optional.of(stored[1]);
            });
            return repo;
        }
        private static String containerOf(String snapshotJson) {
            try { return JSON.readTree(snapshotJson).path("metadata").path("containerId").asText(); }
            catch (Exception impossible) { throw new IllegalStateException(impossible); }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // The model's own reading of stored evidence.
    // ------------------------------------------------------------------------------------------------------------

    record MSig(String uid, long posix, String iso) {}
    record MSnap(String id, String source, String container, String collectedAt, boolean ruleComplete,
            boolean completeWithUnknown, boolean pending) {}

    /** A stored signal is readable when it is an object with the four fields the reuse writes. */
    static MSig readSig(String text) {
        if (text == null) return null;
        try {
            JsonNode n = JSON.readTree(text);
            if (n == null || !n.isObject() || !n.path("uid").isTextual() || !n.path("posix").isIntegralNumber()
                    || !n.path("iso8601").isTextual() || !n.path("publishTime").isTextual()) return null;
            return new MSig(n.get("uid").asText(), n.get("posix").asLong(), n.get("iso8601").asText());
        } catch (Exception unreadable) { return null; }
    }

    static String sigText(MSig sig) {
        ObjectNode n = JsonNodeFactory.instance.objectNode();
        n.put("uid", sig.uid()); n.put("posix", sig.posix()); n.put("iso8601", sig.iso());
        n.put("publishTime", Instant.ofEpochMilli(sig.posix()).toString());
        return n.toString();
    }

    /** Failure classification written from the javadoc: advisory reasons only for reuse; unknown parts count for completion. */
    static MSnap parseSnap(JsonNode n) {
        JsonNode m = n.path("metadata");
        if (!m.isObject()) return null;
        boolean ruleComplete = true, completeWithUnknown = true, pending = false;
        for (JsonNode f : n.path("failures")) {
            String reason = f.path("reason").asText(), layer = f.path("layerName").asText();
            boolean advisory = reason.equals("POLICY_HITS_UNAVAILABLE") || reason.equals("POLICY_DB_INVENTORY_WRITE_FAILED");
            if (!advisory) ruleComplete = false;
            if (!advisory && !(reason.equals("VENDOR_NAME_NOT_UNIQUE") && layer.equals("NAT"))) completeWithUnknown = false;
            if (reason.equals("COLLECTION_PENDING")) pending = true;
        }
        return new MSnap(m.path("id").asText(), m.path("sourceId").asText(), m.path("containerId").asText(),
            m.path("collectedAt").asText(), ruleComplete, completeWithUnknown, pending);
    }

    static List<MSnap> readSnaps(String text) {
        if (text == null) return null;
        try {
            JsonNode n = JSON.readTree(text);
            if (n == null || !n.isArray()) return null;
            List<MSnap> out = new ArrayList<>();
            for (JsonNode element : n) { MSnap s = parseSnap(element); if (s == null) return null; out.add(s); }
            return out;
        } catch (Exception unreadable) { return null; }
    }

    static boolean fresh(List<MSnap> snaps, long now, long maxAgeMillis) {
        for (MSnap s : snaps) {
            try { if (now - Instant.parse(s.collectedAt()).toEpochMilli() > maxAgeMillis) return false; }
            catch (RuntimeException unparseable) { return false; }
        }
        return true;
    }

    // ------------------------------------------------------------------------------------------------------------
    // Generators for evidence and signals.
    // ------------------------------------------------------------------------------------------------------------

    private enum Variant { SAME, CHANGED_UID, CHANGED_POSIX, CHANGED_ISO, NO_COLON, ABSENT, NO_PUBLISH_TIME, NON_INTEGRAL,
        NON_INTEGRAL_TEXT, NON_POSITIVE, BLANK_UID, BAD_ISO, TOO_BIG }
    private static final int[] VARIANT_WEIGHTS = {42, 7, 5, 3, 6, 6, 3, 3, 2, 3, 3, 2, 1};

    private static boolean variantValid(Variant v) {
        return v == Variant.SAME || v == Variant.CHANGED_UID || v == Variant.CHANGED_POSIX || v == Variant.CHANGED_ISO
            || v == Variant.NO_COLON;
    }

    private static MSig variantSig(Variant v, MSig reference) {
        return switch (v) {
            case SAME -> reference;
            case CHANGED_UID -> new MSig(reference.uid() + "-x", reference.posix(), reference.iso());
            case CHANGED_POSIX -> new MSig(reference.uid(), reference.posix() + 60_000L, reference.iso());
            case CHANGED_ISO -> new MSig(reference.uid(), reference.posix(),
                reference.iso().equals("2026-10-05T02:00+02:00") ? "2026-10-05T00:00Z" : "2026-10-05T02:00+02:00");
            case NO_COLON -> new MSig(reference.uid(), reference.posix(), "2026-10-05T02:00+0200");
            default -> null;
        };
    }

    private static JsonNode variantRoot(Variant v, MSig reference) {
        if (v == Variant.ABSENT) return null;
        ObjectNode root = JsonNodeFactory.instance.objectNode();
        MSig sig = variantValid(v) ? variantSig(v, reference) : reference;
        root.put("uid", v == Variant.BLANK_UID ? "  " : sig.uid());
        if (v == Variant.NO_PUBLISH_TIME) return root;
        ObjectNode time = root.putObject("publish-time");
        switch (v) {
            case NON_INTEGRAL -> time.put("posix", 1.5d);
            case NON_INTEGRAL_TEXT -> time.put("posix", Long.toString(sig.posix()));
            case NON_POSITIVE -> time.put("posix", sig.uid().hashCode() % 2 == 0 ? 0L : -5L);
            case TOO_BIG -> time.put("posix", new java.math.BigInteger("99999999999999999999"));
            default -> time.put("posix", sig.posix());
        }
        time.put("iso-8601", v == Variant.BAD_ISO ? "garbage" : sig.iso());
        return root;
    }

    private static List<PolicySnapshot.CollectionFailure> failures(int kind) {
        return switch (kind) {
            case 1 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "POLICY_HITS_UNAVAILABLE"));
            case 2 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "POLICY_DB_INVENTORY_WRITE_FAILED"));
            case 3 -> List.of(new PolicySnapshot.CollectionFailure("nat-1", PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "NAT", 0));
            case 4 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "COLLECTION_PENDING"));
            case 5 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "TIMEOUT"));
            case 6 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "SOMETHING_UNRECOGNISED_17"));
            case 7 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", PolicySnapshot.VENDOR_NAME_NOT_UNIQUE, "OBJ-LAYER-01", 0));
            case 8 -> List.of(new PolicySnapshot.CollectionFailure("layer-1", "POLICY_HITS_UNAVAILABLE"),
                new PolicySnapshot.CollectionFailure("layer-2", "TIMEOUT"));
            default -> List.of();
        };
    }

    private static PolicySnapshot snapshot(String id, String source, String container, String collectedAt, int failureKind) {
        var metadata = new PolicySnapshot.Metadata(id, source, "MGR-TANGO-01", "CP", container, "DOM-TANGO-01",
            "OBJ-POLICY-01", collectedAt, "", List.of());
        return new PolicySnapshot(metadata, List.of(), Map.of(), failures(failureKind));
    }

    private static String toJson(Object value) {
        try { return JSON.writeValueAsString(value); }
        catch (Exception impossible) { throw new IllegalStateException(impossible); }
    }

    // ------------------------------------------------------------------------------------------------------------
    // The model of one domain in one run.
    // ------------------------------------------------------------------------------------------------------------

    private record Spec(String container, String name, List<String> plan, MSig base) {}

    private static final class Dm {
        final Spec spec;
        DomainRun prevAtBegin, ownAtBegin, previousRow;
        boolean resumedAtBegin, resumed, begun, decided, reused, gap, dbFailed;
        int expected = -1;
        MSig current;
        final LinkedHashMap<String, MSnap> snaps = new LinkedHashMap<>();
        Set<String> allowed = Set.of("READ");
        /** Packages a resumed, not reused domain took over from this job's earlier attempt: recorded as reused. */
        final Set<String> takenOver = new LinkedHashSet<>();
        Dm(Spec spec) { this.spec = spec; }
        boolean allCompleteWithUnknown() { return snaps.values().stream().allMatch(MSnap::completeWithUnknown); }
        /** The text's completeness: no gap, reused or every planned package arrived, nothing but advisory/unknown failures. */
        boolean complete() { return !gap && (reused || expected >= 0 && snaps.size() == expected) && allCompleteWithUnknown(); }
        boolean terminal() { return expected >= 0 && snaps.size() == expected && snaps.values().stream().noneMatch(MSnap::pending); }
    }

    private record Exp(String kind, String container, String key, String status, boolean complete, MSig sig, List<String> ids) {}

    private static final class Stats {
        final Map<String, Integer> decisions = new TreeMap<>();
        int reusedDomains, historiesOnlySignal, historiesOnlyAge;
    }

    private static final class Run {
        int index;
        PolicyCollectionRepository.Request request;
        boolean scheduled, resumedRequest;
        Mode mode;
        boolean setAll;
        Set<String> setRefs = new LinkedHashSet<>();
        long now, maxAgeMillis;
        CpDomainReuse reuse;
        final Map<String, Dm> models = new LinkedHashMap<>();
        final List<PolicySnapshot.CollectionFailure> gaps = new ArrayList<>();
        final List<String> expectedGaps = new ArrayList<>();
        int budget = Integer.MAX_VALUE;
        boolean yielded;
        boolean inSet(String container) { return setAll || setRefs.contains(container); }
    }

    // ------------------------------------------------------------------------------------------------------------
    // One history.
    // ------------------------------------------------------------------------------------------------------------

    private static final class History {
        final long seed; final int index; final Rng rng; final Stats stats;
        final Fake fake = new Fake();
        final PolicyCollectionRepository repository = fake.repository();
        final List<Spec> specs = new ArrayList<>();
        int overrideSerial;
        boolean sawOnlySignal, sawOnlyAge;

        History(long seed, int index, Stats stats) {
            this.seed = seed; this.index = index; this.stats = stats;
            this.rng = new Rng(seed * 1_000_003L + index * 7919L + 13L);
        }

        private String at(Run run, Dm d, String step) {
            return "seed=" + seed + " history=" + index + " run=" + run.index + " mode=" + run.mode + " scheduled="
                + run.scheduled + " resumedRequest=" + run.resumedRequest + " domain="
                + (d == null ? "-" : d.spec.name()) + " step=" + step;
        }

        void play() throws Exception {
            int domainCount = 1 + rng.nextInt(3);
            for (int i = 0; i < domainCount; i++) {
                String container = rng.reference();
                List<String> plan = new ArrayList<>();
                int packages = 1 + rng.nextInt(3);
                for (int k = 0; k < packages; k++) plan.add("pol-" + container.substring(0, 8) + "-" + k);
                MSig base = new MSig("sess-" + rng.hex(6), 1_791_158_400_000L + rng.nextInt(1000) * 60_000L, rng.pick(VALID_ISO));
                specs.add(new Spec(container, "DOM-TANGO-0" + (i + 1), plan, base));
            }
            int runs = 2 + rng.nextInt(4);
            PolicyCollectionRepository.Request lastRequest = null;
            long lastNow = EPOCH0;
            for (int k = 0; k < runs; k++) {
                Run run = new Run();
                run.index = k;
                run.resumedRequest = k > 0 && lastRequest != null && rng.chance(28);
                if (run.resumedRequest) {
                    run.request = lastRequest; run.mode = lastRequest.mode(); run.scheduled = lastRequest.scheduled();
                } else {
                    run.mode = rng.chance(35) ? Mode.FULL : Mode.CHANGED_ONLY;
                    run.scheduled = rng.chance(60);
                    boolean automatic = run.scheduled || rng.chance(30);
                    run.request = new PolicyCollectionRepository.Request(SOURCE, "", automatic, run.mode,
                        "job-" + index + "-" + k, 1L, run.scheduled);
                }
                int hours = rng.pick(List.of(1, 24, 168));
                run.maxAgeMillis = hours * HOUR;
                // The age of the stored evidence relative to this run: exactly the max age, a millisecond older/newer, clearly fresh or stale.
                long[] offsets = {0L, 1L, -1L, -(run.maxAgeMillis / 2), 90 * 60_000L};
                long ageOffset = offsets[rng.weighted(22, 22, 14, 22, 20)];
                run.now = k == 0 ? EPOCH0 : run.resumedRequest ? lastNow + 5_000L : (lastNow - 1_000L) + run.maxAgeMillis + ageOffset;
                lastNow = run.now;
                int setKind = rng.weighted(25, 20, 30, 25);
                String setText;
                switch (setKind) {
                    case 0 -> { run.setAll = true; setText = rng.chance(50) ? "*" : " * "; }
                    case 1 -> setText = rng.pick(List.of("none", "", "  "));
                    default -> {
                        int wanted = setKind == 2 ? 1 : 2;
                        List<String> names = new ArrayList<>();
                        for (int i = 0; i < wanted; i++) names.add(rng.chance(80) ? rng.pick(specs).container() : rng.reference());
                        run.setRefs.addAll(names);
                        setText = String.join(rng.chance(50) ? ", " : " , ", names);
                    }
                }
                run.reuse = new CpDomainReuse(repository, run.request,
                    CpChangedOnlyDomains.parse(setText, String.valueOf(hours)), () -> run.now);
                run.reuse.onDatabaseGap(run.gaps::add);
                fake.newRun();
                if (rng.chance(14)) run.budget = 1 + rng.nextInt(specs.size() * 5);
                // Which domains take part, in order.
                List<Spec> taking = new ArrayList<>();
                for (Spec s : specs) if (taking.isEmpty() && s == specs.get(specs.size() - 1) || rng.chance(75)) taking.add(s);
                // Pre-run stored evidence for a fresh request (a resumed request keeps its own rows).
                if (!run.resumedRequest) for (Spec s : taking) maybeOverride(run, s, ageOffset);
                // Injected database failures.
                for (Spec s : taking) {
                    if (rng.chance(11)) fake.failDomainAt.put(s.container(), rng.chance(40) ? 1 : 2 + rng.nextInt(3));
                    if (rng.chance(5)) fake.failUnitAt.put(s.plan().get(rng.nextInt(s.plan().size())), 1);
                }
                try (var trace = new PolicyCollectionTrace("run-" + k, (step, total) -> {})) {
                    runOnce(run, taking, ageOffset);
                    checkObserveAndRecord(run, trace);
                }
                lastRequest = run.request;
            }
            if (sawOnlySignal) stats.historiesOnlySignal++;
            if (sawOnlyAge) stats.historiesOnlyAge++;
        }

        private void maybeOverride(Run run, Spec s, long ageOffset) {
            if (!rng.chance(45)) return;
            int kind = rng.weighted(45, 12, 10, 8, 8, 8);
            long collectedMillis = run.now - run.maxAgeMillis - ageOffset;
            List<String> ids = new ArrayList<>(s.plan());
            int count = 1 + rng.nextInt(ids.size());
            List<PolicySnapshot> list = new ArrayList<>();
            boolean clean = rng.chance(75);
            for (int i = 0; i < count; i++) {
                int failure = clean ? (rng.chance(80) ? 0 : 1 + rng.nextInt(2)) : rng.weighted(50, 9, 7, 6, 5, 6, 5, 3, 4);
                String collectedAt = Instant.ofEpochMilli(collectedMillis).toString();
                if (rng.chance(4)) collectedAt = "yesterday-ish";
                else if (i > 0 && rng.chance(12)) collectedAt = Instant.ofEpochMilli(collectedMillis - 2 * HOUR).toString();
                String source = SOURCE, container = s.container();
                if (rng.chance(7)) { if (rng.chance(50)) source = "mds-2"; else container = rng.reference(); }
                list.add(snapshot(ids.get(i), source, container, collectedAt, failure));
            }
            String signal = sigText(s.base());
            DomainRun row = switch (kind) {
                case 0 -> new DomainRun(true, signal, toJson(list));
                case 1 -> new DomainRun(false, signal, toJson(list));
                case 2 -> new DomainRun(false, signal, "[]");
                case 3 -> new DomainRun(true, null, toJson(list));
                case 4 -> new DomainRun(true, rng.pick(List.of("{broken", "[1]")), toJson(list));
                default -> new DomainRun(true, signal, rng.pick(java.util.Arrays.asList("{oops", "null", null, "{}")));
            };
            fake.override(s.container(), row, overrideSerial++);
        }

        // ------------------------------------------------------------------------------------------------------
        // One run, one domain at a time, comparing after every call.
        // ------------------------------------------------------------------------------------------------------

        private boolean step(Run run) {
            if (run.budget <= 0) { run.yielded = true; return false; }
            run.budget--;
            return true;
        }

        void runOnce(Run run, List<Spec> taking, long ageOffset) {
            int serial = 0;
            for (Spec spec : taking) {
                Dm d = new Dm(spec);
                run.models.put(spec.container(), d);
                if (!playDomain(run, d, serial++)) break;
            }
            if (!run.yielded) finish(run);
        }

        private boolean playDomain(Run run, Dm d, int serial) {
            String c = d.spec.container();
            // begin
            if (!step(run)) { run.models.remove(c); return false; }
            d.prevAtBegin = fake.latest.get(c);
            d.ownAtBegin = run.request.jobId().isEmpty() ? null : fake.byJob.get(run.request.jobId() + "|" + c);
            d.resumedAtBegin = d.ownAtBegin != null;
            d.resumed = d.resumedAtBegin;
            d.previousRow = d.resumed ? d.ownAtBegin : d.prevAtBegin;
            d.begun = true;
            MSig reference = readSigOr(d.previousRow, d.spec.base());
            run.reuse.begin(c, d.spec.name());
            reconcile(run, d, "begin", d.resumedAtBegin ? List.of()
                : List.of(new Exp("domain", c, c, "COLLECTING", false, null, List.of())));
            if (rng.chance(4)) { run.yielded = true; return false; }
            // decide
            if (!step(run)) return false;
            Variant variant = Variant.values()[rng.weighted(VARIANT_WEIGHTS)];
            d.current = variantValid(variant) ? variantSig(variant, reference) : null;
            JsonNode root = variantRoot(variant, reference);
            boolean dbBefore = d.dbFailed;
            Outcome outcome = modelDecide(run, d, dbBefore);
            List<PolicySnapshot> got = run.reuse.decide(c, root);
            d.decided = true;
            String stepName = "decide(" + variant + ")";
            assertEquals(outcome.reuse, got != null, at(run, d, stepName) + " reuse expected=" + outcome.reuse + " allowed=" + d.allowed);
            if (got != null) {
                List<String> ids = new ArrayList<>();
                for (PolicySnapshot s : got) ids.add(s.metadata().id());
                assertEquals(new ArrayList<>(d.snaps.keySet()), ids, at(run, d, stepName) + " reused snapshot ids");
            }
            List<Exp> exp = dbBefore ? List.of() : List.of(d.reused
                ? new Exp("domain", c, c, "REUSED", true, d.current, new ArrayList<>(d.snaps.keySet()))
                : new Exp("domain", c, c, "COLLECTING", false, d.current, List.of()));
            reconcile(run, d, stepName, exp);
            countFloors(run, d, dbBefore);
            if (d.reused) return true;
            // planned
            if (!step(run)) return false;
            d.expected = d.spec.plan().size();
            run.reuse.planned(c, d.expected);
            reconcile(run, d, "planned", d.dbFailed ? List.of() : List.of(updateRow(d)));
            // packages
            for (String id : d.spec.plan()) {
                if (!step(run)) return false;
                MSnap expectedStored = modelResumedPackage(run, d, id);
                PolicySnapshot stored = run.reuse.resumedPackage(c, id);
                assertEquals(expectedStored == null ? null : expectedStored.id(), stored == null ? null : stored.metadata().id(),
                    at(run, d, "resumedPackage " + id));
                if (expectedStored != null) { d.snaps.put(id, expectedStored); d.takenOver.add(id); continue; }
                int failure = rng.weighted(70, 8, 5, 4, 3, 4, 3, 1, 2);
                PolicySnapshot fresh = snapshot(id, SOURCE, c, Instant.ofEpochMilli(run.now - 1_000L).toString(), failure);
                MSnap m = parseSnap(JSON.valueToTree(fresh));
                List<Exp> exps = new ArrayList<>();
                if (!d.dbFailed && d.current != null && m.ruleComplete())
                    exps.add(new Exp("unit", c, id, "", true, d.current, List.of(id)));
                boolean unitFails = fake.failUnitAt.getOrDefault(id, -1) == 1 && !exps.isEmpty();
                if (!d.dbFailed && !unitFails) {
                    d.snaps.put(id, m);
                    exps.add(updateRow(d));
                }
                // Mirror the real order: the unit write precedes the domain write, and a failed unit write silences the domain write.
                run.reuse.snapshot(fresh);
                if (d.dbFailed || unitFails) d.snaps.put(id, m);
                reconcile(run, d, "snapshot " + id, exps);
            }
            if (rng.chance(4)) {
                if (!step(run)) return false;
                run.reuse.gap(c);
                boolean wasFailed = d.dbFailed;
                d.gap = true;
                reconcile(run, d, "gap", wasFailed ? List.of()
                    : List.of(new Exp("domain", c, c, "COLLECTED", false, d.current, rowIds(d, "COLLECTED", false))));
            }
            return true;
        }

        private static MSig readSigOr(DomainRun row, MSig fallback) {
            MSig sig = row == null ? null : readSig(row.signalJson());
            return sig == null ? fallback : sig;
        }

        private List<String> rowIds(Dm d, String status, boolean complete) {
            if (status.equals("COLLECTING") || d.reused && !complete) return List.of();
            return new ArrayList<>(d.snaps.keySet());
        }

        private Exp updateRow(Dm d) {
            // update(): terminal only when every planned package arrived and none is still pending.
            String status = d.terminal() ? "COLLECTED" : "COLLECTING";
            boolean complete = d.complete();
            return new Exp("domain", d.spec.container(), d.spec.container(), status, complete, d.current, rowIds(d, status, complete));
        }

        private record Outcome(boolean reuse) {}

        /** The decision of the text. Sets d.reused, d.snaps, d.allowed and d.resumed (false after a recollect). */
        private Outcome modelDecide(Run run, Dm d, boolean dbBefore) {
            DomainRun prev = d.previousRow;
            MSig cur = d.current;
            MSig storedSig = prev == null ? null : readSig(prev.signalJson());
            List<MSnap> storedSnaps = prev == null ? null : readSnaps(prev.snapshotsJson());
            boolean signalText = prev != null && prev.signalJson() != null;
            boolean sameSignal = cur != null && storedSig != null && cur.equals(storedSig);
            d.snaps.clear();
            d.reused = false;
            boolean identity = storedSnaps != null && storedSnaps.stream()
                .allMatch(s -> s.source().equals(SOURCE) && s.container().equals(d.spec.container()));
            if (d.resumed) {
                if (signalText && !sameSignal) {
                    // A changed or unprovable signal discards the checkpointed evidence: read again in full.
                    d.resumed = false;
                    d.allowed = Set.of("RESUMED_SIGNAL_CHANGED_RECOLLECT");
                    return new Outcome(false);
                }
                // Here the own row has no signal text, or its signal equals the current one.
                if (cur != null && signalText && storedSnaps != null && identity) {
                    for (MSnap s : storedSnaps) if (s.ruleComplete()) d.snaps.put(s.id(), s);
                    d.reused = prev.complete() && d.snaps.size() == storedSnaps.size();
                }
                d.allowed = Set.of(d.reused ? "REUSED" : "RESUMED");
                return new Outcome(d.reused);
            }
            if (run.mode == Mode.FULL) { d.allowed = Set.of("READ_FULL_MODE"); return new Outcome(false); }
            if (run.scheduled && !run.inSet(d.spec.container())) { d.allowed = Set.of("READ_NOT_IN_CHANGED_ONLY_SET"); return new Outcome(false); }
            if (dbBefore) { d.allowed = Set.of("READ_DATABASE_GAP"); return new Outcome(false); }
            if (cur == null) { d.allowed = Set.of("READ_NO_SIGNAL"); return new Outcome(false); }
            if (prev == null || !prev.complete() || !signalText) { d.allowed = Set.of("READ_NO_COMPLETE_PREVIOUS"); return new Outcome(false); }
            Set<String> doubts = new LinkedHashSet<>();
            if (storedSig == null) { doubts.add("READ_SIGNAL_CHANGED"); doubts.add("READ_PREVIOUS_NOT_REUSABLE"); }
            else if (!cur.equals(storedSig)) doubts.add("READ_SIGNAL_CHANGED");
            if (storedSnaps == null || !identity || !storedSnaps.stream().allMatch(MSnap::ruleComplete)) doubts.add("READ_PREVIOUS_NOT_REUSABLE");
            boolean stale = doubts.isEmpty() && run.scheduled && !fresh(storedSnaps, run.now, run.maxAgeMillis);
            if (doubts.isEmpty() && stale) doubts.add("READ_EVIDENCE_TOO_OLD");
            if (!doubts.isEmpty()) { d.allowed = doubts; return new Outcome(false); }
            for (MSnap s : storedSnaps) d.snaps.put(s.id(), s);
            d.reused = true;
            d.allowed = Set.of("REUSED");
            return new Outcome(true);
        }

        private MSnap modelResumedPackage(Run run, Dm d, String id) {
            if (!d.resumed || d.dbFailed) return null;
            MSnap stored = d.snaps.get(id);
            if (stored != null) return stored;
            if (d.current == null) return null;
            String[] checkpoint = fake.units.get(run.request.jobId() + "|" + id);
            if (checkpoint == null || !d.current.equals(readSig(checkpoint[0]))) return null;
            try { return parseSnap(JSON.readTree(checkpoint[1])); }
            catch (Exception unreadable) { return null; }
        }

        private void finish(Run run) {
            run.reuse.finish();
            List<Exp> exp = new ArrayList<>();
            for (Dm d : run.models.values()) {
                if (d.dbFailed || !d.begun) continue;
                String status = d.reused ? "REUSED" : "COLLECTED";
                boolean complete = d.complete();
                exp.add(new Exp("domain", d.spec.container(), d.spec.container(), status, complete, d.current, rowIds(d, status, complete)));
            }
            reconcile(run, null, "finish", exp);
        }

        /** Compares the write attempts of the call just made, then applies the injected failures to the model. */
        private void reconcile(Run run, Dm d, String step, List<Exp> expected) {
            List<Fake.Attempt> got = fake.drain();
            String where = at(run, d, step);
            assertEquals(expected.size(), got.size(), where + " number of repository writes: " + got);
            for (int i = 0; i < got.size(); i++) {
                Fake.Attempt a = got.get(i);
                Exp e = expected.get(i);
                assertEquals(e.kind(), a.kind(), where + " write kind");
                assertEquals(e.key(), a.key(), where + " write key");
                if (e.kind().equals("domain")) {
                    assertEquals(e.status(), a.status(), where + " saved status");
                    assertEquals(e.complete(), a.complete(), where + " saved complete flag");
                    List<MSnap> saved = readSnaps(a.snapshots());
                    List<String> ids = new ArrayList<>();
                    if (saved != null) for (MSnap s : saved) ids.add(s.id());
                    assertEquals(e.ids(), ids, where + " saved snapshots");
                    if (a.complete()) assertTrue(saved.stream().allMatch(MSnap::completeWithUnknown), where + " a complete domain holds a failed snapshot");
                    if (a.complete()) assertTrue(saved.stream().noneMatch(MSnap::pending), where + " a complete domain holds a pending snapshot");
                }
                assertEquals(e.sig(), readSig(a.signal()), where + " saved signal");
                if (a.failed()) {
                    Dm target = run.models.get(e.container());
                    target.dbFailed = true; target.gap = true;
                    run.expectedGaps.add(e.container() + (e.kind().equals("domain") ? ":POLICY_DB_DOMAIN_WRITE_FAILED" : ":POLICY_DB_UNIT_WRITE_FAILED"));
                }
            }
            List<String> seen = new ArrayList<>();
            for (var gap : run.gaps) seen.add(gap.layerRef() + ":" + gap.reason());
            assertEquals(run.expectedGaps, seen, where + " database gap callbacks");
        }

        private void countFloors(Run run, Dm d, boolean dbBefore) {
            if (d.reused) stats.reusedDomains++;
            // Histories where exactly one proof is missing from an otherwise reusable state.
            if (d.resumedAtBegin || run.mode == Mode.FULL || run.scheduled && !run.inSet(d.spec.container()) || dbBefore) return;
            if (d.current == null || d.previousRow == null || !d.previousRow.complete() || d.previousRow.signalJson() == null) return;
            MSig storedSig = readSig(d.previousRow.signalJson());
            List<MSnap> storedSnaps = readSnaps(d.previousRow.snapshotsJson());
            if (storedSig == null || storedSnaps == null) return;
            boolean identity = storedSnaps.stream().allMatch(s -> s.source().equals(SOURCE) && s.container().equals(d.spec.container()));
            boolean ruleComplete = storedSnaps.stream().allMatch(MSnap::ruleComplete);
            if (!identity || !ruleComplete) return;
            boolean sameSignal = d.current.equals(storedSig);
            boolean stale = run.scheduled && !fresh(storedSnaps, run.now, run.maxAgeMillis);
            if (!sameSignal && !stale) sawOnlySignal = true;
            if (sameSignal && stale) sawOnlyAge = true;
        }

        private void checkObserveAndRecord(Run run, PolicyCollectionTrace trace) throws Exception {
            var sink = new PolicyObservations();
            run.reuse.observe(sink);
            var seen = sink.cp();
            assertEquals(run.models.size(), seen.size(), at(run, null, "observe") + " observation count");
            int i = 0;
            for (Dm d : run.models.values()) {
                var o = seen.get(i++);
                String where = at(run, d, "observe");
                assertEquals(d.spec.container(), o.container(), where);
                assertEquals(d.spec.name(), o.domainName(), where);
                assertEquals(d.complete(), o.complete(), where + " complete flag");
                assertEquals(d.reused, o.reused(), where + " reused flag");
                if (d.complete()) assertTrue(d.snaps.values().stream().allMatch(MSnap::completeWithUnknown), where);
                assertMarker(d.current, o.markerJson(), where + " marker");
                MSig previous = !d.resumedAtBegin && d.prevAtBegin != null ? readSig(d.prevAtBegin.signalJson()) : null;
                assertMarker(previous, o.previousMarkerJson(), where + " previous marker");
            }
            run.reuse.record();
            var decisions = trace.decisions();
            for (Dm d : run.models.values()) {
                var decision = decisions.get(d.spec.container());
                String where = at(run, d, "record");
                assertNotNull(decision, where);
                assertTrue(VOCABULARY.contains(decision.decision()), where + " outside the vocabulary: " + decision.decision());
                assertTrue(d.allowed.contains(decision.decision()), where + " decision " + decision.decision() + " not in " + d.allowed);
                int reusedPackages = d.reused ? d.snaps.size() : d.takenOver.size();
                assertEquals(reusedPackages, decision.packagesReused(), where + " packages reused");
                assertEquals(d.reused ? 0 : Math.max(d.expected - reusedPackages, 0), decision.packagesRead(), where + " packages read");
                stats.decisions.merge(decision.decision(), 1, Integer::sum);
            }
        }

        private static void assertMarker(MSig expected, String markerJson, String where) throws Exception {
            if (expected == null) { assertNull(markerJson, where); return; }
            assertNotNull(markerJson, where);
            JsonNode n = JSON.readTree(markerJson);
            assertEquals(Set.of("uid", "publish_time", "posix"), Set.copyOf(java.util.stream.StreamSupport
                .stream(java.util.Spliterators.spliteratorUnknownSize(n.fieldNames(), 0), false).toList()), where);
            assertEquals(expected, new MSig(n.path("uid").asText(), n.path("posix").asLong(), n.path("publish_time").asText()), where);
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // The decision oracle.
    // ------------------------------------------------------------------------------------------------------------

    @Test void everyDoubtReadsTheDomainInFull_seed20261129() throws Exception { runSeed(SEEDS[0]); }

    @Test void everyDoubtReadsTheDomainInFull_seed7() throws Exception { runSeed(SEEDS[1]); }

    private void runSeed(int seed) throws Exception {
        Stats stats = new Stats();
        for (int h = 0; h < HISTORIES_PER_SEED; h++) new History(seed, h, stats).play();
        String summary = "seed=" + seed + " decisions=" + stats.decisions + " reused=" + stats.reusedDomains
            + " onlySignal=" + stats.historiesOnlySignal + " onlyAge=" + stats.historiesOnlyAge;
        System.out.println("CpDomainReuseDecisionOracleTest " + summary);
        assertTrue(stats.reusedDomains >= 60, "non-vacuity: reused domains " + summary);
        for (String reason : VOCABULARY)
            assertTrue(stats.decisions.getOrDefault(reason, 0) >= 25, "non-vacuity: " + reason + " " + summary);
        assertTrue(stats.historiesOnlySignal >= 30, "non-vacuity: only the signal differs " + summary);
        assertTrue(stats.historiesOnlyAge >= 20, "non-vacuity: only the evidence age differs " + summary);
    }

    // ------------------------------------------------------------------------------------------------------------
    // The setting grammar.
    // ------------------------------------------------------------------------------------------------------------

    /** Reference grammar from the javadoc: {@code *}, {@code none}/blank, or comma separated lower-case references; hours 1-168. */
    private record Reference(boolean accepted, boolean all, Set<String> refs, long hours) {}

    private static Reference referenceParse(String value, String hoursText, String uuidShape) {
        String h = hoursText.trim();
        if (!h.matches("[0-9]{1,3}")) return new Reference(false, false, Set.of(), 0);
        long hours = Long.parseLong(h);
        if (hours < 1 || hours > 168) return new Reference(false, false, Set.of(), 0);
        String t = value.trim();
        if (t.equals("*")) return new Reference(true, true, Set.of(), hours);
        if (t.isEmpty() || t.equals("none")) return new Reference(true, false, Set.of(), hours);
        Set<String> refs = new LinkedHashSet<>();
        for (String part : t.split(",", -1)) {
            String ref = part.trim();
            if (!ref.matches(uuidShape)) return new Reference(false, false, Set.of(), 0);
            refs.add(ref);
        }
        return new Reference(true, false, refs, hours);
    }

    @Test void settingGrammarMatchesTheReferenceAndNeverWidensOnRefusal_seed20261129() { grammar(SEEDS[0]); }

    @Test void settingGrammarMatchesTheReferenceAndNeverWidensOnRefusal_seed7() { grammar(SEEDS[1]); }

    private void grammar(int seed) {
        Rng rng = new Rng(seed * 31L + 5);
        String shape = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
        int accepted = 0, refused = 0, refusedValue = 0, refusedHours = 0;
        for (int i = 0; i < GRAMMAR_CASES_PER_SEED; i++) {
            List<String> refs = new ArrayList<>();
            for (int k = 0; k < 4; k++) refs.add(rng.reference());
            String value = switch (rng.weighted(10, 10, 6, 25, 10, 7, 7, 7, 6, 6, 6)) {
                case 0 -> "*";
                case 1 -> rng.pick(List.of("none", "", "   "));
                case 2 -> "  *  ";
                case 3 -> String.join(rng.pick(List.of(",", ", ", " , ")), refs.subList(0, 1 + rng.nextInt(3)));
                case 4 -> refs.get(0).toUpperCase(Locale.ROOT);
                case 5 -> refs.get(0) + ",," + refs.get(1);
                case 6 -> "," + refs.get(0);
                case 7 -> refs.get(0) + " " + refs.get(1);
                case 8 -> "*," + refs.get(0);
                case 9 -> refs.get(0).substring(1);
                default -> refs.get(0).replace('-', '_');
            };
            String hours = switch (rng.weighted(60, 6, 6, 6, 6, 6, 5, 5)) {
                case 0 -> String.valueOf(1 + rng.nextInt(168));
                case 1 -> "0";
                case 2 -> "169";
                case 3 -> "x";
                case 4 -> "";
                case 5 -> "-1";
                case 6 -> "1.5";
                default -> " 24 ".trim();
            };
            Reference expected = referenceParse(value, hours, shape);
            String where = "seed=" + seed + " case=" + i + " value=[" + value + "] hours=[" + hours + "]";
            if (!expected.accepted()) {
                refused++;
                if (referenceParse(value, "24", shape).accepted()) refusedHours++; else refusedValue++;
                assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse(value, hours), where);
                continue;
            }
            accepted++;
            var parsed = CpChangedOnlyDomains.parse(value, hours);
            assertEquals(Duration.ofHours(expected.hours()), parsed.maxAge(), where);
            assertEquals(expected.all(), parsed.includes("00000000-0000-0000-0000-00000000dead"), where + " wildcard");
            assertEquals(!expected.all() && expected.refs().isEmpty(), parsed.none(), where + " none");
            for (String probe : refs) {
                assertEquals(expected.all() || expected.refs().contains(probe), parsed.includes(probe), where + " probe " + probe);
                // Opaque references: a case-folded or padded probe is never a member of an exact set.
                if (!expected.all()) {
                    assertFalse(parsed.includes(probe.toUpperCase(Locale.ROOT)), where + " upper-case probe");
                    assertFalse(parsed.includes(" " + probe), where + " padded probe");
                }
            }
        }
        assertTrue(accepted >= 400 && refused >= 400 && refusedValue >= 150 && refusedHours >= 100,
            "non-vacuity: accepted=" + accepted + " refused=" + refused + " byValue=" + refusedValue + " byHours=" + refusedHours);
    }

    // ------------------------------------------------------------------------------------------------------------
    // Behaviour the text is silent about, pinned as observed.
    // ------------------------------------------------------------------------------------------------------------

    @Test void OBSERVED_hoursAcceptALeadingPlusSignLeadingZerosAndSurroundingSpace() {
        assertEquals(Duration.ofHours(5), CpChangedOnlyDomains.parse("none", "+5").maxAge());
        assertEquals(Duration.ofHours(24), CpChangedOnlyDomains.parse("none", "024").maxAge());
        assertEquals(Duration.ofHours(168), CpChangedOnlyDomains.parse("none", " 168 ").maxAge());
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse("none", "+0"));
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse("none", null));
    }

    @Test void OBSERVED_aTrailingOrLeadingCommaIsAnEmptyElementAndRefusedNeverIgnored() {
        String ref = "09b087a8-d1bc-30ce-bcf9-5cd5027ab10b";
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse(ref + ",", "24"));
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse("," + ref, "24"));
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse(",", "24"));
    }

    @Test void OBSERVED_noneIsCaseInsensitiveAndAnUnsetValueMeansNone() {
        assertTrue(CpChangedOnlyDomains.parse("NoNe", "24").none());
        assertTrue(CpChangedOnlyDomains.parse(null, "24").none());
        assertThrows(IllegalArgumentException.class, () -> CpChangedOnlyDomains.parse("none,*", "24"));
    }

    /** Builds a repository holding one stored row for the container and returns the request/reuse pair. */
    private record Case(CpDomainReuse reuse, Fake fake, List<String> gaps) {}

    private static Case oneDomain(String container, DomainRun stored, Mode mode, boolean scheduled, String setText, long now) {
        var fake = new Fake();
        if (stored != null) fake.latest.put(container, stored);
        var request = new PolicyCollectionRepository.Request(SOURCE, "", scheduled, mode, "job-observed", 1L, scheduled);
        var reuse = new CpDomainReuse(fake.repository(), request, CpChangedOnlyDomains.parse(setText, "24"), () -> now);
        List<String> gaps = new ArrayList<>();
        reuse.onDatabaseGap(f -> gaps.add(f.reason()));
        return new Case(reuse, fake, gaps);
    }

    private static JsonNode root(MSig sig) { return variantRoot(Variant.SAME, sig); }

    private static final MSig BASE = new MSig("sess-abc", 1_791_158_400_000L, "2026-10-05T00:00Z");
    private static final String DOMAIN = "11111111-2222-3333-4444-555555555555";

    private static String decisionOf(CpDomainReuse reuse) throws Exception {
        try (var trace = new PolicyCollectionTrace("run-observed", (s, t) -> {})) {
            reuse.record();
            return trace.decisions().get(DOMAIN).decision();
        }
    }

    @Test void OBSERVED_aCompleteDomainWithNoPackagesAndAnEqualSignalIsReusedAsAnEmptyList() throws Exception {
        var c = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), "[]"), Mode.CHANGED_ONLY, true, "*", EPOCH0);
        c.reuse().begin(DOMAIN, "DOM-TANGO-01");
        var reused = c.reuse().decide(DOMAIN, root(BASE));
        assertNotNull(reused);
        assertTrue(reused.isEmpty());
        assertEquals("REUSED", decisionOf(c.reuse()));
    }

    @Test void OBSERVED_aDatabaseFailureWritingTheReusedMarkerStillReturnsTheProvenSnapshotsAndRecordsTheGap() throws Exception {
        var stored = snapshot("pol-a", SOURCE, DOMAIN, Instant.ofEpochMilli(EPOCH0 - HOUR).toString(), 0);
        var c = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), toJson(List.of(stored))), Mode.CHANGED_ONLY, true, "*", EPOCH0);
        c.fake().failDomainAt.put(DOMAIN, 2); // the begin write succeeds, the REUSED marker write fails
        c.reuse().begin(DOMAIN, "DOM-TANGO-01");
        var reused = c.reuse().decide(DOMAIN, root(BASE));
        assertNotNull(reused);
        assertEquals(1, reused.size());
        assertEquals(List.of("POLICY_DB_DOMAIN_WRITE_FAILED"), c.gaps());
        var sink = new PolicyObservations();
        c.reuse().observe(sink);
        assertFalse(sink.cp().get(0).complete(), "the run is never complete after a failed domain write");
    }

    @Test void OBSERVED_severalDoubtsAtOnceAreNamedInTheOrderTheCodeChecksThem() throws Exception {
        long now = EPOCH0;
        var changed = new MSig("sess-other", BASE.posix(), BASE.iso());
        String fresh = Instant.ofEpochMilli(now - HOUR).toString();
        var timeout = snapshot("pol-a", SOURCE, DOMAIN, fresh, 5);
        var foreign = snapshot("pol-a", "mds-2", DOMAIN, fresh, 0);
        // Signal changed and a gapped snapshot: the signal is named.
        var a = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), toJson(List.of(timeout))), Mode.CHANGED_ONLY, true, "*", now);
        a.reuse().begin(DOMAIN, "n"); assertNull(a.reuse().decide(DOMAIN, root(changed)));
        assertEquals("READ_SIGNAL_CHANGED", decisionOf(a.reuse()));
        // Signal changed and a foreign snapshot: the unprovable evidence is named.
        var b = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), toJson(List.of(foreign))), Mode.CHANGED_ONLY, true, "*", now);
        b.reuse().begin(DOMAIN, "n"); assertNull(b.reuse().decide(DOMAIN, root(changed)));
        assertEquals("READ_PREVIOUS_NOT_REUSABLE", decisionOf(b.reuse()));
        // Unreadable stored signal text: the unprovable evidence is named.
        var c = oneDomain(DOMAIN, new DomainRun(true, "{broken", toJson(List.of(snapshot("pol-a", SOURCE, DOMAIN, fresh, 0)))),
            Mode.CHANGED_ONLY, true, "*", now);
        c.reuse().begin(DOMAIN, "n"); assertNull(c.reuse().decide(DOMAIN, root(BASE)));
        assertEquals("READ_PREVIOUS_NOT_REUSABLE", decisionOf(c.reuse()));
        // A full-mode run names the mode even when the domain is outside the set.
        var d = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), "[]"), Mode.FULL, true, "none", now);
        d.reuse().begin(DOMAIN, "n"); assertNull(d.reuse().decide(DOMAIN, root(BASE)));
        assertEquals("READ_FULL_MODE", decisionOf(d.reuse()));
    }

    @Test void OBSERVED_aManualRequestReusesEvidenceOfAnyAgeAndAResumedOneIsNeverAgeChecked() throws Exception {
        var stale = snapshot("pol-a", SOURCE, DOMAIN, Instant.ofEpochMilli(EPOCH0 - 100 * HOUR).toString(), 0);
        var row = new DomainRun(true, sigText(BASE), toJson(List.of(stale)));
        var manual = oneDomain(DOMAIN, row, Mode.CHANGED_ONLY, false, "none", EPOCH0);
        manual.reuse().begin(DOMAIN, "n");
        assertNotNull(manual.reuse().decide(DOMAIN, root(BASE)));
        // A scheduled request that resumes its own finished domain reuses it although the evidence is old.
        var scheduled = oneDomain(DOMAIN, null, Mode.CHANGED_ONLY, true, "*", EPOCH0);
        scheduled.fake().byJob.put("job-observed|" + DOMAIN, row);
        scheduled.reuse().begin(DOMAIN, "n");
        assertNotNull(scheduled.reuse().decide(DOMAIN, root(BASE)));
        assertEquals("REUSED", decisionOf(scheduled.reuse()));
    }

    @Test void OBSERVED_aStoredPublishTimeThatOnlyDiffersInTheIsoTextIsAChangedSignal() throws Exception {
        var stored = snapshot("pol-a", SOURCE, DOMAIN, Instant.ofEpochMilli(EPOCH0 - HOUR).toString(), 0);
        var c = oneDomain(DOMAIN, new DomainRun(true, sigText(BASE), toJson(List.of(stored))), Mode.CHANGED_ONLY, true, "*", EPOCH0);
        c.reuse().begin(DOMAIN, "n");
        assertNull(c.reuse().decide(DOMAIN, root(new MSig(BASE.uid(), BASE.posix(), "2026-10-05T02:00+02:00"))));
        assertEquals("READ_SIGNAL_CHANGED", decisionOf(c.reuse()));
    }
}
