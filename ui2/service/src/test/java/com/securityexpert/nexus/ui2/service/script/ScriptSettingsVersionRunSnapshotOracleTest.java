package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.CreateScriptCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.NewVersionCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.Outcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.RunOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.UpdateSettingsCommand;

/**
 * Seeded sequence oracle for Script Execution settings, versions and run snapshots
 * ({@code ScriptExecutionService.create} / {@code addVersion} / {@code updateSettings} / {@code setEnabled} /
 * {@code runNow}).
 *
 * <p>Three fixed seeds; per seed several hundred sequences of 3 to 12 steps over one or two scripts. The reference
 * model below is written from the contract text only and shares no code with the service:
 * {@code SCRIPT_EXECUTION_CONTRACT.md} 3.1 (every save is a new version, the run records the version that ran), 3.3
 * (run, {@code run_as} never {@code security_admin}), 3.4 ({@code enabled=false} fires nothing, "Run now" submits the
 * same job), Amendment 2026-11-18 item 2 (egress device targets), item 5 and Amendment 2026-11-18 (b) item 10
 * (credential references are versioned: a run injects exactly its version's references; changing them records a new
 * version with the same encrypted body and the new references) and
 * {@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md} (only technical impossibility is refused;
 * warnings are never refusals). The persistence port is replaced by an in-memory fake that mirrors the JDBC
 * repository's observable semantics (a refs-carrying {@code appendVersion} rewrites the script's references and device
 * targets; the "mail on failure only" flag is stored only with an {@code smtp} / {@code both} channel).
 *
 * <p>Per step the oracle compares: the refusal code and HTTP status against the model (a refused step changes nothing:
 * script record, version list, run list and artefact writes equal to before); the accepted settings against the
 * model's merge of the old record with only the supplied fields (an absent field never resets another,
 * {@code clearSchedule} wins over a schedule value); the credential-reference version rule (a change appends exactly one
 * version that keeps the previous version's sha256, size, artefact reference and wrapped key, an unchanged list appends
 * none); the manual run snapshot (the CURRENT version's references, the script's {@code run_as}, egress and egress
 * device targets at that moment, kept unchanged by every later settings change); the next-fire list; and that no
 * exception escapes. The same seed twice gives the same transcript.
 *
 * <p>Where a step has several simultaneous defects the contract fixes no order, so the model answers with the set of
 * codes any one of which is correct; authentication is the one fixed precedence (a blank actor is always
 * {@code AUTHENTICATION_REQUIRED}, whatever else is wrong), as is a blank id before a lookup.
 *
 * <p>By design (documented, not defects): a settings change carries no body, so the new version of a reference change
 * shares the previous artefact; the reference list is compared as an ordered list, so a pure reordering of the same
 * references is a change; a settings-only change of egress rewrites the script's device targets (what a run records)
 * without a new version. Where the contract is silent the observed behaviour is pinned by the {@code OBSERVED_} tests
 * at the end of this class, each of them a question for the Product Owner.
 *
 * <p>Automated validation only: nothing here is REAL_ENV_VALIDATED.
 */
class ScriptSettingsVersionRunSnapshotOracleTest {

    private static final Instant NOW = Instant.parse("2026-11-29T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final int CAP = 64;
    private static final int SEQUENCES = 520;
    private static final long[] SEEDS = {20261129L, 424242L, 987654321L};

    // ---- contract vocabulary ----------------------------------------------------------------------------------------

    private static final String AUTH = "AUTHENTICATION_REQUIRED";
    private static final String BAD_ID = "INVALID_SCRIPT_ID";
    private static final String NOT_FOUND = "SCRIPT_NOT_FOUND";
    private static final String NO_BODY = "BODY_REQUIRED";
    private static final String BAD_SCHEDULE = "INVALID_SCHEDULE";
    private static final String BAD_TIMEOUT = "INVALID_TIMEOUT";
    private static final String BAD_EGRESS = "INVALID_EGRESS";
    private static final String BAD_REF = "INVALID_CREDENTIAL_REFERENCE";
    private static final String UNKNOWN_REF = "UNKNOWN_CREDENTIAL_REFERENCE";
    private static final String BAD_NOTIFY = "INVALID_NOTIFY";
    private static final String BAD_RUN_AS = "INVALID_RUN_AS";
    private static final String NO_VERSION = "SCRIPT_VERSION_MISSING";
    private static final String NO_ADMIT = "RUN_ADMISSION_FAILED";
    private static final String DISABLED = "SCRIPT_DISABLED";

    private static final Map<String, Integer> STATUS = Map.ofEntries(
            Map.entry(AUTH, 403), Map.entry(BAD_ID, 400), Map.entry(NOT_FOUND, 404), Map.entry(NO_BODY, 400),
            Map.entry(BAD_SCHEDULE, 400), Map.entry(BAD_TIMEOUT, 400), Map.entry(BAD_EGRESS, 400),
            Map.entry(BAD_REF, 400), Map.entry(UNKNOWN_REF, 400), Map.entry(BAD_NOTIFY, 400),
            Map.entry(BAD_RUN_AS, 400), Map.entry(NO_VERSION, 409), Map.entry(NO_ADMIT, 500),
            Map.entry(DISABLED, 409));

    private static final List<String> FLOOR_CODES = List.of(AUTH, BAD_ID, NOT_FOUND, NO_BODY, BAD_SCHEDULE,
            BAD_TIMEOUT, BAD_EGRESS, BAD_REF, UNKNOWN_REF, BAD_NOTIFY, BAD_RUN_AS, NO_VERSION, NO_ADMIT, DISABLED);

    private static final Set<String> ALLOWED_RUN_AS = Set.of("role:operator", "role:viewer", "role:replay_viewer");
    private static final Set<String> NOTIFY = Set.of("syslog", "smtp", "both", "none");
    private static final Set<String> STORED_CREDENTIALS = Set.of("cred-a", "cred-b", "cred-c");

    // ---- input pools (every entry's verdict is known by construction, never computed by the service) -----------------

    private enum SchedKind { VALID, BLANK, INVALID }

    private record Sched(String raw, SchedKind kind) {
    }

    private static final List<Sched> SCHEDULES = List.of(
            new Sched("0 2 * * *", SchedKind.VALID), new Sched("*/15 * * * *", SchedKind.VALID),
            new Sched("  30  4 * * 1  ", SchedKind.VALID), new Sched("5 0 1 * *", SchedKind.VALID),
            new Sched("0 */6 * * *", SchedKind.VALID),
            new Sched("", SchedKind.BLANK), new Sched("   ", SchedKind.BLANK), new Sched("\t", SchedKind.BLANK),
            new Sched("* * * *", SchedKind.INVALID), new Sched("61 * * * *", SchedKind.INVALID),
            new Sched("0 0 * * * *", SchedKind.INVALID), new Sched("every day", SchedKind.INVALID),
            new Sched("0 25 * * *", SchedKind.INVALID), new Sched("0 2 * * * extra", SchedKind.INVALID));

    /** raw entry, canonical form (null when malformed), the host a device lookup uses (null when none). */
    private record Egress(String raw, String canonical, String lookupHost) {
    }

    private static final List<Egress> EGRESS = List.of(
            new Egress("192.0.2.10:22", "192.0.2.10:22", "192.0.2.10"),
            new Egress(" 192.0.2.10:22 ", "192.0.2.10:22", "192.0.2.10"),
            new Egress("192.0.2.10:443", "192.0.2.10:443", "192.0.2.10"),
            new Egress("198.51.100.7:443", "198.51.100.7:443", "198.51.100.7"),
            new Egress("FW-TANGO-04.example.net:8443", "fw-tango-04.example.net:8443", "fw-tango-04.example.net"),
            new Egress("fw-tango-04.example.net:8443", "fw-tango-04.example.net:8443", "fw-tango-04.example.net"),
            new Egress("203.0.113.9:25", "203.0.113.9:25", "203.0.113.9"),
            new Egress("relay.example.net:587", "relay.example.net:587", "relay.example.net"),
            new Egress("[2001:db8::5]:22", "[2001:db8::5]:22", "2001:db8::5"),
            new Egress("[2001:DB8::5]:22", "[2001:db8::5]:22", "2001:db8::5"));

    private static final List<String> BAD_EGRESS_ENTRIES = Arrays.asList(
            "no-port", "host:0", "host:70000", "host:abc", "a b:22", "192.0.2.10:22/x", ":22", "host:", "a:b:22",
            "[2001:db8::5]22", "", "   ", null);

    /** The enrolled devices the fake endpoint lookup knows, by lower-case host. */
    private static final Map<String, String> ENROLLED = Map.of(
            "192.0.2.10", "dev-01", "198.51.100.7", "dev-02", "fw-tango-04.example.net", "dev-03",
            "2001:db8::5", "dev-04");

    private static final List<String> GOOD_REFS = List.of("cred-a", "cred-b", "cred-c", " cred-a ", " cred-c\t");
    private static final List<String> UNKNOWN_REFS = List.of("cred-zz", "cred-missing", "Cred-A");
    private static final List<String> BLANK_REFS = Arrays.asList("", "  ", null);

    private static final List<String> GOOD_NOTIFY = List.of("none", "syslog", "smtp", "both", "SMTP", "Both", " syslog ",
            "NONE");
    private static final List<String> BAD_NOTIFY_VALUES = List.of("email", "", "  ", "smtp,syslog", "none_", "sms");

    private static final List<String> GOOD_RUN_AS = List.of("role:operator", "role:viewer", "role:replay_viewer",
            " role:viewer ", " role:operator");
    private static final List<String> BAD_RUN_AS_VALUES = List.of("role:security_admin", "ROLE:SECURITY_ADMIN",
            "security_admin", " role:security_admin ", "alice", "role:auditor", "", "  ", "ROLE:OPERATOR");

    // ---- the reference model (plain records, written from the contract) --------------------------------------------

    private record MVer(int no, String sha, long size, String artefactRef, String keyId, String wrappedB64,
            List<String> refs, List<String> targets) {
    }

    private record MScript(String id, String name, boolean enabled, Optional<String> schedule, int timeout,
            List<String> egress, List<String> targets, List<String> refs, String notifyMode, boolean mail, String runAs,
            int cur, List<MVer> versions) {

        Optional<MVer> curRow() {
            return versions.stream().filter(v -> v.no() == cur).findFirst();
        }
    }

    private record MRun(String scriptId, int version, String runAs, List<String> egress, List<String> targets,
            List<String> refs, String actor) {
    }

    private static boolean mailChannel(String notify) {
        return "smtp".equals(notify) || "both".equals(notify);
    }

    private static boolean blank(String s) {
        return s == null || s.strip().isEmpty();
    }

    /** Result of validating a list against the model: either the normalised list or the set of candidate codes. */
    private record Checked<T>(T value, Set<String> codes) {
        boolean ok() {
            return codes.isEmpty();
        }
    }

    private static Checked<Optional<String>> modelSchedule(String raw) {
        for (Sched s : SCHEDULES) {
            if (s.raw().equals(raw)) {
                return switch (s.kind()) {
                    case VALID -> new Checked<>(Optional.of(raw.strip().replaceAll("\\s+", " ")), Set.of());
                    case BLANK -> new Checked<>(Optional.empty(), Set.of());
                    case INVALID -> new Checked<>(Optional.empty(), Set.of(BAD_SCHEDULE));
                };
            }
        }
        throw new IllegalStateException("schedule not in the pool: " + raw);
    }

    /** Canonical egress list and its device targets, or {@link #BAD_EGRESS}. */
    private record EgressResult(List<String> canonical, List<String> targets, Set<String> codes) {
    }

    private static EgressResult modelEgress(List<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return new EgressResult(List.of(), List.of(), Set.of());
        }
        LinkedHashSet<String> canonical = new LinkedHashSet<>();
        LinkedHashSet<String> targets = new LinkedHashSet<>();
        for (String entry : raw) {
            Egress known = null;
            for (Egress e : EGRESS) {
                if (e.raw().equals(entry)) {
                    known = e;
                    break;
                }
            }
            if (known == null) {
                if (!BAD_EGRESS_ENTRIES.contains(entry)) {
                    throw new IllegalStateException("egress not in the pool: " + entry);
                }
                return new EgressResult(List.of(), List.of(), Set.of(BAD_EGRESS));
            }
            canonical.add(known.canonical());
            String device = ENROLLED.get(known.lookupHost());
            if (device != null) {
                targets.add(device);
            }
        }
        return new EgressResult(List.copyOf(canonical), List.copyOf(targets), Set.of());
    }

    private static Checked<List<String>> modelRefs(List<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return new Checked<>(List.of(), Set.of());
        }
        LinkedHashSet<String> out = new LinkedHashSet<>();
        Set<String> codes = new LinkedHashSet<>();
        for (String entry : raw) {
            if (blank(entry)) {
                codes.add(BAD_REF);
            } else if (!STORED_CREDENTIALS.contains(entry.strip())) {
                codes.add(UNKNOWN_REF);
            } else {
                out.add(entry.strip());
            }
        }
        return new Checked<>(List.copyOf(out), codes);
    }

    private static boolean runAsAllowed(String raw) {
        return raw != null && ALLOWED_RUN_AS.contains(raw.strip());
    }

    private static String sha256Hex(byte[] body) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(body);
            StringBuilder sb = new StringBuilder();
            for (byte b : d) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- the harness ------------------------------------------------------------------------------------------------

    private static final class Harness {
        final InMemoryScriptRepository repo = new InMemoryScriptRepository();
        final Path artefactRoot;
        final ScriptExecutionService service;
        long opened;

        Harness(Path tempDir) {
            artefactRoot = tempDir.resolve("artefacts");
            String key = Base64.getEncoder().encodeToString(new byte[32]);
            FileArtefactStore inner = new FileArtefactStore(artefactRoot, ArtefactStoreCipher.fromBase64Key(key));
            ArtefactStore store = new ArtefactStore() {
                @Override
                public ArtefactHandle open(String deviceId, String jobId, String vendor, boolean gzip) throws IOException {
                    opened++;
                    return inner.open(deviceId, jobId, vendor, gzip);
                }

                @Override
                public InputStream retrieve(ArtefactRef ref, byte[] wrappedDataKey, boolean gzip) throws IOException {
                    return inner.retrieve(ref, wrappedDataKey, gzip);
                }
            };
            CredentialReferenceRepository creds = new CredentialReferenceRepository() {
                @Override
                public boolean exists(String id) {
                    return STORED_CREDENTIALS.contains(id);
                }

                @Override
                public Optional<CredentialReferenceRecord> find(String id) {
                    return Optional.empty();
                }
            };
            service = new ScriptExecutionService(repo, creds, null, store, CLOCK, CAP);
        }

        long artefactFilesOnDisk() {
            if (!Files.exists(artefactRoot)) {
                return 0;
            }
            try (Stream<Path> walk = Files.walk(artefactRoot)) {
                return walk.filter(Files::isRegularFile).count();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** An observed result in one shape for both outcome families. */
    private record Obs(boolean ok, int status, String code, ScriptExecutionService.ScriptDetails details,
            ScriptRunRecord run) {
    }

    private static Obs obs(Outcome o) {
        if (o instanceof Outcome.Ok ok) {
            return new Obs(true, 200, null, ok.details(), null);
        }
        Outcome.Refused r = (Outcome.Refused) o;
        return new Obs(false, r.status(), r.code(), null, null);
    }

    private static Obs obs(RunOutcome o) {
        if (o instanceof RunOutcome.RunSubmitted s) {
            return new Obs(true, 200, null, null, s.run());
        }
        RunOutcome.Refused r = (RunOutcome.Refused) o;
        return new Obs(false, r.status(), r.code(), null, null);
    }

    // ---- the simulation ---------------------------------------------------------------------------------------------

    private static final class Stats {
        int acceptedUpdates;
        int refAppends;
        int manualRuns;
        int steps;
        int disabledRefusals;
        final Map<String, Integer> refused = new TreeMap<>();
    }

    private enum Tgt { REAL, PADDED, UNKNOWN, BLANK, NULL }

    private static final class Sim {
        final Random r;
        final Harness h;
        final Stats stats;
        final StringBuilder transcript;
        final Map<String, MScript> model = new LinkedHashMap<>();
        final List<MRun> runs = new ArrayList<>();
        final List<String> order = new ArrayList<>();
        long modelOpened;
        int nameCounter;
        int bodyCounter;
        boolean failNextAdmit;
        String where = "";

        Sim(Random r, Harness h, Stats stats, StringBuilder transcript) {
            this.r = r;
            this.h = h;
            this.stats = stats;
            this.transcript = transcript;
        }

        // -- generators -------------------------------------------------------------------------------------------

        <T> T pick(List<T> l) {
            return l.get(r.nextInt(l.size()));
        }

        boolean chance(double p) {
            return r.nextDouble() < p;
        }

        String genSchedule(boolean valid) {
            while (true) {
                Sched s = pick(SCHEDULES);
                boolean ok = s.kind() != SchedKind.INVALID;
                if (!valid || ok) {
                    return s.raw();
                }
            }
        }

        int genTimeout(boolean bad) {
            if (bad) {
                return pick(List.of(0, -5, 3601, 100000, Integer.MIN_VALUE + 1));
            }
            return pick(List.of(1, 3600, 300, 600, 1 + r.nextInt(3600), 2, 3599));
        }

        List<String> genEgress(boolean bad) {
            List<String> l = new ArrayList<>();
            int n = r.nextInt(4);
            for (int i = 0; i < n; i++) {
                l.add(pick(EGRESS).raw());
            }
            if (bad) {
                l.add(r.nextInt(l.size() + 1), pick(BAD_EGRESS_ENTRIES));
            }
            return l;
        }

        List<String> genRefs(boolean bad) {
            List<String> l = new ArrayList<>();
            int n = r.nextInt(4);
            for (int i = 0; i < n; i++) {
                l.add(pick(GOOD_REFS));
            }
            if (bad) {
                l.add(r.nextInt(l.size() + 1), chance(0.5) ? pick(UNKNOWN_REFS) : pick(BLANK_REFS));
            }
            return l;
        }

        String genNotify(boolean bad) {
            return bad ? pick(BAD_NOTIFY_VALUES) : pick(GOOD_NOTIFY);
        }

        String genRunAs(boolean bad) {
            return bad ? pick(BAD_RUN_AS_VALUES) : pick(GOOD_RUN_AS);
        }

        UpdateSettingsCommand genUpdate(double badRate) {
            Optional<String> schedule = Optional.empty();
            boolean clear = false;
            if (chance(0.25)) {
                schedule = Optional.of(genSchedule(!chance(badRate)));
            }
            if (chance(0.12)) {
                clear = true;
            }
            Optional<Boolean> enabled = chance(0.3) ? Optional.of(r.nextBoolean()) : Optional.empty();
            Optional<Integer> timeout = chance(0.25) ? Optional.of(genTimeout(chance(badRate))) : Optional.empty();
            Optional<List<String>> egress = chance(0.25) ? Optional.of(genEgress(chance(badRate))) : Optional.empty();
            Optional<List<String>> refs = chance(0.4) ? Optional.of(genRefs(chance(badRate))) : Optional.empty();
            Optional<String> notify = chance(0.25) ? Optional.of(genNotify(chance(badRate))) : Optional.empty();
            Optional<String> runAs = chance(0.25) ? Optional.of(genRunAs(chance(badRate))) : Optional.empty();
            int mail = r.nextInt(4);
            Optional<Boolean> mailOnly = mail == 0 ? Optional.of(true) : mail == 1 ? Optional.of(false)
                    : Optional.empty();
            return new UpdateSettingsCommand(schedule, clear, enabled, timeout, egress, refs, notify, runAs,
                    mail == 3 ? null : mailOnly);
        }

        byte[] genBody() {
            return ("echo oracle-" + (bodyCounter++) + "-" + r.nextInt(1000) + "\n").getBytes(StandardCharsets.UTF_8);
        }

        // -- target ids -------------------------------------------------------------------------------------------

        Tgt genTarget() {
            if (order.isEmpty()) {
                return Tgt.UNKNOWN;
            }
            double p = r.nextDouble();
            if (p < 0.86) {
                return Tgt.REAL;
            }
            if (p < 0.90) {
                return Tgt.PADDED;
            }
            if (p < 0.94) {
                return Tgt.UNKNOWN;
            }
            if (p < 0.97) {
                return Tgt.BLANK;
            }
            return Tgt.NULL;
        }

        String idFor(Tgt t, String realId) {
            return switch (t) {
                case REAL -> realId;
                case PADDED -> "  " + realId + " ";
                case UNKNOWN -> "no-such-script-" + (nameCounter++);
                case BLANK -> chance(0.5) ? "" : "   ";
                case NULL -> null;
            };
        }

        // -- model helpers ----------------------------------------------------------------------------------------

        String label(String id) {
            int i = order.indexOf(id);
            return i < 0 ? "?" : "S" + i;
        }

        /** Candidate codes for the preconditions common to every operation, or null when they pass. */
        Set<String> preconditions(String actor, Tgt t, MScript target) {
            if (blank(actor)) {
                return Set.of(AUTH);
            }
            if (t == Tgt.BLANK || t == Tgt.NULL) {
                return Set.of(BAD_ID);
            }
            if (t == Tgt.UNKNOWN) {
                return Set.of(NOT_FOUND);
            }
            return target == null ? Set.of(NOT_FOUND) : null;
        }

        // -- checks -----------------------------------------------------------------------------------------------

        void expectRefused(Obs o, Set<String> candidates, String what) {
            assertFalse(o.ok(), where + " " + what + ": expected a refusal among " + candidates + " but it was accepted");
            assertTrue(candidates.contains(o.code()),
                    where + " " + what + ": refusal " + o.code() + " is not among " + candidates);
            assertEquals(STATUS.get(o.code()), o.status(), where + " " + what + ": HTTP status of " + o.code());
            stats.refused.merge(o.code(), 1, Integer::sum);
        }

        void note(String text) {
            transcript.append(where).append(' ').append(text).append('\n');
        }

        /** The whole repository equals the model (scripts, versions, runs) and the artefact writes equal the model's. */
        void compareAll() {
            assertEquals(model.keySet(), new LinkedHashSet<>(h.repo.scripts.keySet()), where + ": script set");
            for (MScript m : model.values()) {
                ScriptRecord s = h.repo.scripts.get(m.id());
                String l = where + " " + label(m.id());
                assertEquals(m.name(), s.name(), l + " name");
                assertEquals(m.enabled(), s.enabled(), l + " enabled");
                assertEquals(m.schedule(), s.schedule(), l + " schedule");
                assertEquals(m.timeout(), s.timeoutSeconds(), l + " timeout");
                assertEquals(m.egress(), s.egress(), l + " egress");
                assertEquals(m.targets(), s.egressDeviceTargets(), l + " egress device targets");
                assertEquals(m.refs(), s.credentialRefs(), l + " credential refs");
                assertEquals(m.notifyMode(), s.notifyMode(), l + " notify");
                assertEquals(m.mail(), s.notifyMailOnFailureOnly(), l + " mail on failure only");
                assertEquals(m.runAs(), s.runAs(), l + " run_as");
                assertEquals(m.cur(), s.currentVersion(), l + " current version");
                List<ScriptVersionRecord> rows = h.repo.versions.get(m.id());
                assertEquals(m.versions().size(), rows.size(), l + " version row count");
                for (int i = 0; i < rows.size(); i++) {
                    ScriptVersionRecord row = rows.get(i);
                    MVer v = m.versions().get(i);
                    assertEquals(v.no(), row.version(), l + " version number at " + i);
                    assertEquals(v.sha(), row.sha256(), l + " v" + v.no() + " sha256");
                    assertEquals(v.size(), row.sizeBytes(), l + " v" + v.no() + " size");
                    assertEquals(v.artefactRef(), row.artefactRef(), l + " v" + v.no() + " artefact ref");
                    assertEquals(v.keyId(), row.keyId(), l + " v" + v.no() + " key id");
                    assertEquals(v.wrappedB64(), Base64.getEncoder().encodeToString(row.wrappedDataKey()),
                            l + " v" + v.no() + " wrapped key");
                    assertEquals(v.refs(), row.credentialRefs(), l + " v" + v.no() + " refs");
                    assertEquals(v.targets(), row.egressDeviceTargets(), l + " v" + v.no() + " device targets");
                }
            }
            assertEquals(runs.size(), h.repo.runs.size(), where + ": run count");
            for (int i = 0; i < runs.size(); i++) {
                MRun m = runs.get(i);
                ScriptRunRecord run = h.repo.runs.get(i);
                String l = where + " run#" + i;
                assertEquals(m.scriptId(), run.scriptId(), l + " script");
                assertEquals(m.version(), run.version(), l + " version it ran");
                assertEquals("MANUAL", run.triggerKind(), l + " trigger");
                assertEquals(Optional.empty(), run.scheduledSlot(), l + " slot");
                assertEquals(m.runAs(), run.runAs(), l + " run_as snapshot");
                assertEquals(m.egress(), run.egressDeclared(), l + " egress snapshot");
                assertEquals(m.targets(), run.egressDeviceTargets(), l + " device target snapshot");
                assertEquals(m.refs(), run.credentialRefsUsed(), l + " credential refs snapshot");
                assertEquals(m.actor(), run.requestedBy(), l + " requested by");
            }
            assertEquals(modelOpened, h.opened, where + ": artefact writes");
        }

        void checkDetails(MScript m, ScriptExecutionService.ScriptDetails d, boolean mailWarningExpected, String what) {
            assertEquals(m.id(), d.script().scriptId(), where + " " + what + " details script");
            List<Instant> fires = d.nextFiveFires();
            if (m.schedule().isEmpty()) {
                assertTrue(fires.isEmpty(), where + " " + what + ": a schedule-less script has no next fires");
            } else {
                assertEquals(5, fires.size(), where + " " + what + ": five fires for a valid cron");
                assertTrue(fires.get(0).isAfter(NOW), where + " " + what + ": fires are in the future");
                for (int i = 1; i < fires.size(); i++) {
                    assertTrue(fires.get(i).isAfter(fires.get(i - 1)), where + " " + what + ": fires strictly increase");
                }
            }
            boolean deviceWarning = d.warnings().stream().anyMatch(w -> w.contains("outside Overwatch command gates"));
            assertEquals(!m.targets().isEmpty(), deviceWarning, where + " " + what + ": egress device warning");
            boolean mailWarning = d.warnings().stream().anyMatch(w -> w.contains("Mail on failure only"));
            assertEquals(mailWarningExpected, mailWarning, where + " " + what + ": mail on failure only warning");
            assertEquals(m.versions().size(), d.versions().size(), where + " " + what + ": details version list");
        }

        // -- operations ---------------------------------------------------------------------------------------------

        void create(boolean force) {
            String actor = !force && chance(0.06) ? pick(Arrays.asList(null, "", "  ")) : "actor-secadmin";
            boolean nullCmd = !force && chance(0.05);
            String name = "oracle-" + (nameCounter++);
            String schedule = chance(0.5) ? genSchedule(true) : null;
            Boolean enabled = chance(0.2) ? null : r.nextBoolean();
            int timeout = genTimeout(false);
            List<String> egress = genEgress(false);
            List<String> refs = genRefs(false);
            String notify = chance(0.15) ? null : genNotify(false);
            String runAs = chance(0.2) ? null : genRunAs(false);
            Boolean mail = chance(0.3) ? null : r.nextBoolean();
            byte[] body = genBody();
            CreateScriptCommand cmd = nullCmd ? null : new CreateScriptCommand(name, name + ".sh", null, body, schedule,
                    enabled, timeout, egress, refs, notify, runAs, mail);
            Obs o = obs(h.service.create(cmd, actor));
            if (blank(actor)) {
                expectRefused(o, Set.of(AUTH), "create");
                note("create refused " + o.code());
                compareAll();
                return;
            }
            if (nullCmd) {
                expectRefused(o, Set.of(NO_BODY), "create");
                note("create refused " + o.code());
                compareAll();
                return;
            }
            assertTrue(o.ok(), where + " create refused unexpectedly: " + o.code());
            ScriptRecord s = o.details().script();
            EgressResult eg = modelEgress(egress);
            String modelNotify = notify == null ? "none" : notify.strip().toLowerCase(Locale.ROOT);
            String modelRunAs = runAs == null ? "role:operator" : runAs.strip();
            boolean modelMail = Boolean.TRUE.equals(mail) && mailChannel(modelNotify);
            Optional<String> sched = schedule == null ? Optional.empty() : modelSchedule(schedule).value();
            List<String> modelRefs = modelRefs(refs).value();
            ScriptVersionRecord v1 = h.repo.versions.get(s.scriptId()).get(0);
            assertEquals(sha256Hex(body), v1.sha256(), where + " create sha");
            MVer ver = new MVer(1, sha256Hex(body), body.length, v1.artefactRef(), v1.keyId(),
                    Base64.getEncoder().encodeToString(v1.wrappedDataKey()), modelRefs, eg.targets());
            MScript m = new MScript(s.scriptId(), name, Boolean.TRUE.equals(enabled), sched, timeout, eg.canonical(),
                    eg.targets(), modelRefs, modelNotify, modelMail, modelRunAs, 1, List.of(ver));
            model.put(m.id(), m);
            order.add(m.id());
            modelOpened++;
            checkDetails(m, o.details(), Boolean.TRUE.equals(mail) && !mailChannel(modelNotify), "create");
            note("create ok");
            compareAll();
        }

        MScript realTarget() {
            return model.get(order.get(r.nextInt(order.size())));
        }

        void addVersion() {
            MScript t = realTarget();
            String actor = chance(0.05) ? pick(Arrays.asList(null, "", "  ")) : "actor-secadmin";
            Tgt tg = genTarget();
            String id = idFor(tg, t.id());
            boolean nullCmd = chance(0.04);
            List<String> refs = chance(0.35) ? null : genRefs(chance(0.2));
            byte[] body = genBody();
            NewVersionCommand cmd = nullCmd ? null : new NewVersionCommand("next.sh", null, body, refs);
            where = where + " addVersion(" + label(t.id()) + "," + tg + ")";
            Obs o = obs(h.service.addVersion(id, cmd, actor));
            MScript target = tg == Tgt.REAL || tg == Tgt.PADDED ? t : null;
            Set<String> pre = preconditions(actor, tg, target);
            if (pre != null) {
                expectRefused(o, pre, "addVersion");
                note("refused " + o.code());
                compareAll();
                return;
            }
            if (nullCmd) {
                expectRefused(o, Set.of(NO_BODY), "addVersion");
                note("refused " + o.code());
                compareAll();
                return;
            }
            Checked<List<String>> ck = refs == null ? new Checked<>(t.refs(), Set.of()) : modelRefs(refs);
            if (!ck.ok()) {
                expectRefused(o, ck.codes(), "addVersion");
                note("refused " + o.code());
                compareAll();
                return;
            }
            assertTrue(o.ok(), where + " addVersion refused unexpectedly: " + o.code());
            ScriptVersionRecord row = h.repo.versions.get(t.id()).get(h.repo.versions.get(t.id()).size() - 1);
            assertEquals(t.cur() + 1, row.version(), where + " the version number grows by exactly one");
            assertEquals(sha256Hex(body), row.sha256(), where + " addVersion sha");
            MVer ver = new MVer(t.cur() + 1, sha256Hex(body), body.length, row.artefactRef(), row.keyId(),
                    Base64.getEncoder().encodeToString(row.wrappedDataKey()), ck.value(), t.targets());
            List<MVer> versions = new ArrayList<>(t.versions());
            versions.add(ver);
            MScript next = new MScript(t.id(), t.name(), t.enabled(), t.schedule(), t.timeout(), t.egress(), t.targets(),
                    ck.value(), t.notifyMode(), t.mail(), t.runAs(), t.cur() + 1, List.copyOf(versions));
            model.put(t.id(), next);
            modelOpened++;
            checkDetails(next, o.details(), false, "addVersion");
            note("ok -> v" + next.cur());
            compareAll();
        }

        void updateSettings(boolean defect) {
            MScript t = realTarget();
            String actor = "actor-secadmin";
            Tgt tg = Tgt.REAL;
            boolean nullCmd = false;
            if (defect) {
                int k = r.nextInt(6);
                switch (k) {
                    case 0 -> actor = pick(Arrays.asList(null, "", "  "));
                    case 1 -> tg = chance(0.5) ? Tgt.BLANK : Tgt.NULL;
                    case 2 -> tg = Tgt.UNKNOWN;
                    default -> nullCmd = true;
                }
            } else if (chance(0.05)) {
                tg = Tgt.PADDED;
            }
            UpdateSettingsCommand cmd = nullCmd ? null : genUpdate(0.28);
            String id = idFor(tg, t.id());
            where = where + " updateSettings(" + label(t.id()) + "," + tg + ")";
            Obs o = obs(h.service.updateSettings(id, cmd, actor));
            MScript target = tg == Tgt.REAL || tg == Tgt.PADDED ? t : null;
            Set<String> pre = preconditions(actor, tg, target);
            if (pre != null) {
                Set<String> cands = pre;
                if (nullCmd && pre.equals(Set.of(NOT_FOUND)) && tg == Tgt.UNKNOWN) {
                    cands = Set.of(NOT_FOUND, NO_BODY);
                }
                expectRefused(o, cands, "updateSettings");
                note("refused " + o.code());
                compareAll();
                return;
            }
            if (nullCmd) {
                expectRefused(o, Set.of(NO_BODY), "updateSettings");
                note("refused " + o.code());
                compareAll();
                return;
            }
            Set<String> problems = new LinkedHashSet<>();
            Optional<String> schedule = t.schedule();
            if (cmd.clearSchedule()) {
                schedule = Optional.empty();
            } else if (cmd.schedule().isPresent()) {
                Checked<Optional<String>> s = modelSchedule(cmd.schedule().get());
                problems.addAll(s.codes());
                schedule = s.value();
            }
            int timeout = cmd.timeoutSeconds().orElse(t.timeout());
            if (timeout < 1 || timeout > 3600) {
                problems.add(BAD_TIMEOUT);
            }
            List<String> egress = t.egress();
            List<String> targets = t.targets();
            if (cmd.egress().isPresent()) {
                EgressResult e = modelEgress(cmd.egress().get());
                problems.addAll(e.codes());
                egress = e.canonical();
                targets = e.targets();
            }
            List<String> refs = t.refs();
            if (cmd.credentialRefs().isPresent()) {
                Checked<List<String>> c = modelRefs(cmd.credentialRefs().get());
                problems.addAll(c.codes());
                refs = c.value();
            }
            String notify = t.notifyMode();
            if (cmd.notifyMode().isPresent()) {
                notify = cmd.notifyMode().get().strip().toLowerCase(Locale.ROOT);
                if (!NOTIFY.contains(notify)) {
                    problems.add(BAD_NOTIFY);
                }
            }
            String runAs = t.runAs();
            if (cmd.runAs().isPresent()) {
                runAs = cmd.runAs().get().strip();
                if (!runAsAllowed(cmd.runAs().get())) {
                    problems.add(BAD_RUN_AS);
                }
            }
            if (!problems.isEmpty()) {
                expectRefused(o, problems, "updateSettings");
                note("refused " + o.code());
                compareAll();
                return;
            }
            assertTrue(o.ok(), where + " updateSettings refused unexpectedly: " + o.code());
            stats.acceptedUpdates++;
            boolean enabled = cmd.enabled().orElse(t.enabled());
            boolean requestedMail = cmd.notifyMailOnFailureOnly() != null
                    && cmd.notifyMailOnFailureOnly().orElse(false);
            boolean mailMerged = cmd.notifyMailOnFailureOnly() == null ? t.mail()
                    : cmd.notifyMailOnFailureOnly().orElse(t.mail());
            boolean mail = mailMerged && mailChannel(notify);
            int cur = t.cur();
            List<MVer> versions = new ArrayList<>(t.versions());
            Optional<MVer> curRow = t.curRow();
            if (cmd.credentialRefs().isPresent() && curRow.isPresent() && !curRow.get().refs().equals(refs)) {
                MVer base = curRow.get();
                cur = t.cur() + 1;
                versions.add(new MVer(cur, base.sha(), base.size(), base.artefactRef(), base.keyId(),
                        base.wrappedB64(), refs, targets));
                stats.refAppends++;
            }
            MScript next = new MScript(t.id(), t.name(), enabled, schedule, timeout, egress, targets, refs, notify, mail,
                    runAs, cur, List.copyOf(versions));
            model.put(t.id(), next);
            checkDetails(next, o.details(), requestedMail && !mailChannel(notify), "updateSettings");
            note("ok -> v" + next.cur() + (cur != t.cur() ? " (refs version)" : ""));
            compareAll();
        }

        void setEnabled(boolean defect) {
            MScript t = realTarget();
            String actor = "actor-secadmin";
            Tgt tg = defect ? pick(List.of(Tgt.BLANK, Tgt.NULL, Tgt.UNKNOWN)) : Tgt.REAL;
            if (defect && chance(0.3)) {
                actor = pick(Arrays.asList(null, "", "  "));
                tg = Tgt.REAL;
            }
            boolean flag = r.nextBoolean();
            String id = idFor(tg, t.id());
            where = where + " setEnabled(" + label(t.id()) + "," + tg + "," + flag + ")";
            Obs o = obs(h.service.setEnabled(id, flag, actor));
            Set<String> pre = preconditions(actor, tg, tg == Tgt.REAL ? t : null);
            if (pre != null) {
                expectRefused(o, pre, "setEnabled");
                note("refused " + o.code());
                compareAll();
                return;
            }
            assertTrue(o.ok(), where + " setEnabled refused unexpectedly: " + o.code());
            MScript next = new MScript(t.id(), t.name(), flag, t.schedule(), t.timeout(), t.egress(), t.targets(), t.refs(),
                    t.notifyMode(), t.mail(), t.runAs(), t.cur(), t.versions());
            model.put(t.id(), next);
            checkDetails(next, o.details(), false, "setEnabled");
            note("ok enabled=" + flag);
            compareAll();
        }

        void runNow(boolean defect) {
            MScript t = realTarget();
            String actor = "actor-operator";
            Tgt tg = Tgt.REAL;
            if (defect) {
                int k = r.nextInt(4);
                switch (k) {
                    case 0 -> actor = pick(Arrays.asList(null, "", "  "));
                    case 1 -> tg = chance(0.5) ? Tgt.BLANK : Tgt.NULL;
                    default -> tg = Tgt.UNKNOWN;
                }
            } else if (chance(0.05)) {
                tg = Tgt.PADDED;
            }
            String id = idFor(tg, t.id());
            where = where + " runNow(" + label(t.id()) + "," + tg + ")";
            Obs o = obs(h.service.runNow(id, actor));
            Set<String> pre = preconditions(actor, tg, tg == Tgt.REAL || tg == Tgt.PADDED ? t : null);
            if (pre != null) {
                expectRefused(o, pre, "runNow");
                note("refused " + o.code());
                compareAll();
                return;
            }
            Set<String> cands = new LinkedHashSet<>();
            if (!t.enabled()) {
                // PO 2026-11-30: a disabled script is refused before the run-as and version checks.
                cands.add(DISABLED);
                stats.disabledRefusals++;
            } else {
                if (!runAsAllowed(t.runAs())) {
                    cands.add(BAD_RUN_AS);
                }
                if (t.curRow().isEmpty()) {
                    cands.add(NO_VERSION);
                }
            }
            if (cands.isEmpty() && failNextAdmit) {
                failNextAdmit = false;
                cands.add(NO_ADMIT);
            }
            if (!cands.isEmpty()) {
                expectRefused(o, cands, "runNow");
                note("refused " + o.code());
                compareAll();
                return;
            }
            assertTrue(o.ok(), where + " runNow refused unexpectedly: " + o.code());
            MVer row = t.curRow().orElseThrow();
            runs.add(new MRun(t.id(), t.cur(), t.runAs(), t.egress(), t.targets(), row.refs(), actor));
            stats.manualRuns++;
            ScriptRunRecord run = o.run();
            assertEquals("MANUAL", run.triggerKind(), where + " trigger");
            assertEquals(t.cur(), run.version(), where + " the run records the version that ran");
            assertEquals(row.refs(), run.credentialRefsUsed(), where + " the run injects exactly its version's refs");
            note("ok run of v" + t.cur() + " refs=" + row.refs());
            compareAll();
        }

        /** Direct edits of stored state, as an operator-less migration or a damaged row would leave it. */
        void legacyRunAs() {
            MScript t = realTarget();
            String forbidden = pick(List.of("role:security_admin", "alice", "ROLE:OPERATOR", "role:auditor"));
            ScriptRecord s = h.repo.scripts.get(t.id());
            h.repo.scripts.put(t.id(), new ScriptRecord(s.scriptId(), s.name(), s.kind(), s.currentVersion(), s.enabled(),
                    s.schedule(), s.timeoutSeconds(), s.egress(), s.egressDeviceTargets(), s.credentialRefs(),
                    s.notifyMode(), forbidden, s.createdByActorFingerprint(), s.createdAt(), s.updatedAt(),
                    s.notifyMailOnFailureOnly()));
            model.put(t.id(), new MScript(t.id(), t.name(), t.enabled(), t.schedule(), t.timeout(), t.egress(),
                    t.targets(), t.refs(), t.notifyMode(), t.mail(), forbidden, t.cur(), t.versions()));
            where = where + " tamper-run_as(" + label(t.id()) + ")";
            note("stored run_as forbidden");
            compareAll();
        }

        void dropCurrentVersion() {
            MScript t = realTarget();
            where = where + " tamper-drop-version(" + label(t.id()) + ")";
            if (t.curRow().isEmpty()) {
                note("already missing");
                return;
            }
            h.repo.versions.get(t.id()).removeIf(v -> v.version() == t.cur());
            List<MVer> versions = new ArrayList<>(t.versions());
            versions.removeIf(v -> v.no() == t.cur());
            model.put(t.id(), new MScript(t.id(), t.name(), t.enabled(), t.schedule(), t.timeout(), t.egress(),
                    t.targets(), t.refs(), t.notifyMode(), t.mail(), t.runAs(), t.cur(), List.copyOf(versions)));
            note("current version row removed");
            compareAll();
        }

        void armAdmissionFailure() {
            failNextAdmit = true;
            h.repo.failNextAdmit = true;
            where = where + " arm-admission-failure";
            note("armed");
        }
    }

    // ---- driver -------------------------------------------------------------------------------------------------------

    private record SeedResult(Stats stats, String transcript) {
    }

    private static SeedResult runSeed(long seed, int sequences, Path tempDir) {
        Random r = new Random(seed);
        Stats stats = new Stats();
        StringBuilder transcript = new StringBuilder();
        for (int q = 0; q < sequences; q++) {
            Harness h = new Harness(tempDir.resolve("seed" + seed + "-seq" + q));
            Sim sim = new Sim(r, h, stats, transcript);
            int steps = 3 + r.nextInt(10);
            String base = "seed" + seed + "/seq" + q;
            for (int i = 0; i < steps; i++) {
                sim.where = base + "/step" + i;
                stats.steps++;
                try {
                    step(sim);
                    transcript.append("--\n");
                } catch (AssertionError | RuntimeException e) {
                    if (e instanceof AssertionError ae) {
                        throw new AssertionError(sim.where + ": " + ae.getMessage(), ae);
                    }
                    throw new AssertionError(sim.where + ": an exception escaped: " + e, e);
                }
            }
            assertEquals(sim.modelOpened, h.artefactFilesOnDisk(), base + ": artefact files on disk");
        }
        return new SeedResult(stats, transcript.toString());
    }

    private static void step(Sim s) {
        if (s.order.isEmpty()) {
            s.create(true);
            return;
        }
        double p = s.r.nextDouble();
        if (p < 0.06 && s.order.size() < 2) {
            s.create(false);
        } else if (p < 0.18) {
            s.addVersion();
        } else if (p < 0.52) {
            s.updateSettings(s.chance(0.1));
        } else if (p < 0.59) {
            s.setEnabled(s.chance(0.2));
        } else if (p < 0.77) {
            s.runNow(s.chance(0.08));
        } else if (p < 0.85) {
            switch (s.r.nextInt(4)) {
                case 0 -> s.updateSettings(true);
                case 1 -> s.setEnabled(true);
                case 2 -> s.runNow(true);
                default -> s.addVersion();
            }
        } else if (p < 0.90) {
            s.legacyRunAs();
            if (s.chance(0.7)) {
                s.where = s.where + "+follow";
                s.runNow(false);
            }
        } else if (p < 0.94) {
            s.dropCurrentVersion();
            if (s.chance(0.7)) {
                s.where = s.where + "+follow";
                s.runNow(false);
            }
        } else if (p < 0.97) {
            s.armAdmissionFailure();
            if (s.chance(0.8)) {
                s.where = s.where + "+follow";
                s.runNow(false);
            }
        } else {
            s.updateSettings(false);
        }
    }

    private static void assertFloors(long seed, Stats stats) {
        String ctx = "seed " + seed + " stats " + stats.refused + " accepted=" + stats.acceptedUpdates + " refs="
                + stats.refAppends + " runs=" + stats.manualRuns;
        assertTrue(stats.acceptedUpdates >= 30, "accepted settings updates: " + ctx);
        assertTrue(stats.refAppends >= 15, "credential-ref version appends: " + ctx);
        assertTrue(stats.manualRuns >= 40, "admitted manual runs: " + ctx);
        for (String code : FLOOR_CODES) {
            assertTrue(stats.refused.getOrDefault(code, 0) >= 20, "refusals of " + code + ": " + ctx);
        }
        assertTrue(stats.disabledRefusals > 0, "the disabled-script refusal is exercised: " + ctx);
    }

    @Test
    void seedA(@TempDir Path tempDir) {
        SeedResult res = runSeed(SEEDS[0], SEQUENCES, tempDir);
        assertFloors(SEEDS[0], res.stats());
    }

    @Test
    void seedB(@TempDir Path tempDir) {
        SeedResult res = runSeed(SEEDS[1], SEQUENCES, tempDir);
        assertFloors(SEEDS[1], res.stats());
    }

    @Test
    void seedC(@TempDir Path tempDir) {
        SeedResult res = runSeed(SEEDS[2], SEQUENCES, tempDir);
        assertFloors(SEEDS[2], res.stats());
    }

    @Test
    void theSameSeedTwiceGivesTheSameTranscript(@TempDir Path tempDir) {
        for (long seed : SEEDS) {
            SeedResult first = runSeed(seed, 40, tempDir.resolve("first"));
            SeedResult second = runSeed(seed, 40, tempDir.resolve("second"));
            assertEquals(first.transcript(), second.transcript(), "seed " + seed);
            assertFalse(first.transcript().isEmpty());
        }
    }

    // ---- OBSERVED_ pins: the contract is silent, the behaviour is pinned and reported as a question --------------------

    private static Harness harnessFor(Path tempDir) {
        return new Harness(tempDir);
    }

    private static ScriptRecord createScript(Harness h, String name, String schedule, boolean enabled,
            List<String> refs) {
        Outcome o = h.service.create(new CreateScriptCommand(name, name + ".sh", null,
                "echo pinned\n".getBytes(StandardCharsets.UTF_8), schedule, enabled, 120, List.of("192.0.2.10:22"), refs,
                "none", "role:operator"), "actor-secadmin");
        return ((Outcome.Ok) o).details().script();
    }

    private static UpdateSettingsCommand only(Optional<List<String>> refs, Optional<String> runAs,
            Optional<List<String>> egress) {
        return new UpdateSettingsCommand(Optional.empty(), false, Optional.empty(), Optional.empty(), egress, refs,
                Optional.empty(), runAs);
    }

    /**
     * PO 2026-11-30 (OBSERVED_PINS_PO_READING_SHEET S-01, refill recommendation B2, first clause): "Run now" of a
     * disabled script is refused with 409 {@code SCRIPT_DISABLED}. Nothing is admitted; the schedule still fires
     * nothing; enabling the script admits the same call as a MANUAL run.
     */
    @Test
    void aDisabledScriptIsRefusedOnRunNow(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-disabled", "0 2 * * *", false, List.of("cred-a"));
        assertFalse(s.enabled());
        RunOutcome o = h.service.runNow(s.scriptId(), "actor-operator");
        assertTrue(o instanceof RunOutcome.Refused, "a disabled script is refused on Run now");
        assertEquals(409, ((RunOutcome.Refused) o).status());
        assertEquals("SCRIPT_DISABLED", ((RunOutcome.Refused) o).code());
        assertTrue(h.repo.runs.isEmpty(), "no run row exists");
        assertEquals(Optional.empty(), h.service.runScheduledSlot(s, NOW), "the schedule itself fires nothing");
        assertTrue(h.repo.runs.isEmpty(), "still no run row");
        assertTrue(h.service.setEnabled(s.scriptId(), true, "actor-secadmin") instanceof Outcome.Ok);
        RunOutcome admitted = h.service.runNow(s.scriptId(), "actor-operator");
        assertTrue(admitted instanceof RunOutcome.RunSubmitted, "once enabled the same call is admitted");
        assertEquals("MANUAL", ((RunOutcome.RunSubmitted) admitted).run().triggerKind());
    }

    /**
     * QUESTION: the "next five fires" preview is the schedule field's preview (contract 3.6) and
     * {@code ScriptExecutionServiceTest} pins it for a disabled script; the contract does not say whether a disabled
     * script's preview should be empty. Observed: the preview ignores {@code enabled}.
     */
    @Test
    void OBSERVED_theNextFiresPreviewIgnoresEnabled(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-preview", "0 2 * * *", false, List.of());
        ScriptExecutionService.ScriptDetails d = h.service.findById(s.scriptId()).orElseThrow();
        assertFalse(d.script().enabled());
        assertEquals(5, d.nextFiveFires().size());
    }

    /**
     * QUESTION: references are compared as an ordered list, so re-sending the same references in another order records
     * a new version with identical body and set of references. Contract 3.1 / Amendment (b) item 10 say "changing them".
     */
    @Test
    void OBSERVED_reorderedCredentialRefsAppendAVersion(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-order", null, true, List.of("cred-a", "cred-b"));
        Outcome o = h.service.updateSettings(s.scriptId(),
                only(Optional.of(List.of("cred-b", "cred-a")), Optional.empty(), Optional.empty()), "actor-secadmin");
        assertEquals(2, ((Outcome.Ok) o).details().script().currentVersion());
        Outcome same = h.service.updateSettings(s.scriptId(),
                only(Optional.of(List.of("cred-b", "cred-a", "cred-b")), Optional.empty(), Optional.empty()),
                "actor-secadmin");
        assertEquals(2, ((Outcome.Ok) same).details().script().currentVersion(), "a de-duplicated equal list appends none");
    }

    /**
     * QUESTION: {@code run_as} is matched case-sensitively against the three role tokens after stripping; an upper-case
     * spelling is refused (fail closed). The contract says "a role" and names no spelling rule.
     */
    @Test
    void OBSERVED_runAsIsCaseSensitive(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-runas", null, true, List.of());
        Outcome o = h.service.updateSettings(s.scriptId(),
                only(Optional.empty(), Optional.of("ROLE:OPERATOR"), Optional.empty()), "actor-secadmin");
        assertEquals(BAD_RUN_AS, ((Outcome.Refused) o).code());
        Outcome stripped = h.service.updateSettings(s.scriptId(),
                only(Optional.empty(), Optional.of("  role:viewer "), Optional.empty()), "actor-secadmin");
        assertEquals("role:viewer", ((Outcome.Ok) stripped).details().script().runAs());
    }

    /**
     * QUESTION: Amendment 2026-11-18 item 2 says "the version records egress_device_targets"; a settings-only change of
     * egress rewrites the script's targets (what a run records) without appending a version, so the current version's
     * own targets stay as they were at its creation. The run snapshot follows the script, as the service comment says.
     */
    @Test
    void OBSERVED_anEgressOnlyChangeLeavesTheVersionTargetsAndMovesTheRunSnapshot(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-egress", null, true, List.of());
        assertEquals(List.of("dev-01"), s.egressDeviceTargets());
        Outcome o = h.service.updateSettings(s.scriptId(),
                only(Optional.empty(), Optional.empty(), Optional.of(List.of("198.51.100.7:443"))), "actor-secadmin");
        ScriptRecord now = ((Outcome.Ok) o).details().script();
        assertEquals(1, now.currentVersion(), "no version appended");
        assertEquals(List.of("dev-02"), now.egressDeviceTargets());
        assertEquals(List.of("dev-01"), h.repo.versions.get(s.scriptId()).get(0).egressDeviceTargets());
        RunOutcome run = h.service.runNow(s.scriptId(), "actor-operator");
        assertEquals(List.of("dev-02"), ((RunOutcome.RunSubmitted) run).run().egressDeviceTargets());
        assertNotEquals(List.of("dev-01"), ((RunOutcome.RunSubmitted) run).run().egressDeviceTargets());
    }

    /** QUESTION: a blank {@code notify} in a settings change is refused, while a blank one at create means "none". */
    @Test
    void OBSERVED_aBlankNotifyInSettingsIsRefusedButBlankAtCreateIsNone(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        Outcome created = h.service.create(new CreateScriptCommand("pinned-notify", "pinned-notify.sh", null,
                "echo pinned\n".getBytes(StandardCharsets.UTF_8), null, true, 120, List.of(), List.of(), "  ", null),
                "actor-secadmin");
        ScriptRecord s = ((Outcome.Ok) created).details().script();
        assertEquals("none", s.notifyMode());
        Outcome o = h.service.updateSettings(s.scriptId(), new UpdateSettingsCommand(Optional.empty(), false,
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.of("  "), Optional.empty()),
                "actor-secadmin");
        assertEquals(BAD_NOTIFY, ((Outcome.Refused) o).code());
    }

    @Test
    void aRunKeepsItsSnapshotAfterLaterSettingsAndVersionChanges(@TempDir Path tempDir) {
        Harness h = harnessFor(tempDir);
        ScriptRecord s = createScript(h, "pinned-snapshot", null, true, List.of("cred-a"));
        ScriptRunRecord first = ((RunOutcome.RunSubmitted) h.service.runNow(s.scriptId(), "actor-operator")).run();
        h.service.updateSettings(s.scriptId(), new UpdateSettingsCommand(Optional.empty(), false, Optional.empty(),
                Optional.empty(), Optional.of(List.of()), Optional.of(List.of("cred-b", "cred-c")), Optional.empty(),
                Optional.of("role:viewer")), "actor-secadmin");
        ScriptRunRecord second = ((RunOutcome.RunSubmitted) h.service.runNow(s.scriptId(), "actor-operator")).run();
        assertEquals(List.of("cred-a"), h.repo.runs.get(0).credentialRefsUsed());
        assertEquals("role:operator", h.repo.runs.get(0).runAs());
        assertEquals(List.of("192.0.2.10:22"), h.repo.runs.get(0).egressDeclared());
        assertEquals(1, first.version());
        assertEquals(2, second.version());
        assertEquals(List.of("cred-b", "cred-c"), second.credentialRefsUsed());
        assertEquals("role:viewer", second.runAs());
        assertEquals(List.of(), second.egressDeclared());
        if (!(second.version() > first.version())) {
            fail("the second run must run the newer version");
        }
    }

    // ---- in-memory fake of the persistence port (mirrors the JDBC repository's observable semantics) ------------------

    private static final class InMemoryScriptRepository implements ScriptRepository {
        final Map<String, ScriptRecord> scripts = new LinkedHashMap<>();
        final Map<String, List<ScriptVersionRecord>> versions = new LinkedHashMap<>();
        final List<ScriptRunRecord> runs = new ArrayList<>();
        boolean failNextAdmit;

        @Override
        public List<ScriptRecord> findAll() {
            return List.copyOf(scripts.values());
        }

        @Override
        public Optional<ScriptRecord> findById(String scriptId) {
            return Optional.ofNullable(scripts.get(scriptId));
        }

        @Override
        public Optional<ScriptRecord> findByName(String name) {
            return scripts.values().stream().filter(s -> s.name().equals(name)).findFirst();
        }

        @Override
        public List<ScriptVersionRecord> findVersions(String scriptId) {
            List<ScriptVersionRecord> list = new ArrayList<>(versions.getOrDefault(scriptId, List.of()));
            list.sort((a, b) -> Integer.compare(b.version(), a.version()));
            return List.copyOf(list);
        }

        @Override
        public Optional<ScriptVersionRecord> findVersion(String scriptId, int version) {
            return versions.getOrDefault(scriptId, List.of()).stream().filter(v -> v.version() == version).findFirst();
        }

        @Override
        public ScriptRecord create(ScriptRecord script, ScriptVersionRecord initialVersion, String actorFingerprint,
                String actionId) {
            ScriptRecord stored = withStoredMailFlag(script, script.notifyMailOnFailureOnly());
            scripts.put(script.scriptId(), stored);
            versions.put(script.scriptId(), new ArrayList<>(List.of(initialVersion)));
            return stored;
        }

        @Override
        public ScriptRecord appendVersion(String scriptId, ScriptVersionRecord version, String actorFingerprint,
                String actionId) {
            ScriptRecord existing = scripts.get(scriptId);
            versions.computeIfAbsent(scriptId, k -> new ArrayList<>()).add(version);
            ScriptRecord updated = new ScriptRecord(
                    existing.scriptId(), existing.name(), existing.kind(), version.version(), existing.enabled(),
                    existing.schedule(), existing.timeoutSeconds(), existing.egress(), version.egressDeviceTargets(),
                    version.credentialRefs(), existing.notifyMode(), existing.runAs(),
                    existing.createdByActorFingerprint(), existing.createdAt(), version.createdAt(),
                    existing.notifyMailOnFailureOnly());
            scripts.put(scriptId, updated);
            return updated;
        }

        @Override
        public Optional<ScriptRecord> updateSettings(String scriptId, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, String runAs, String actorFingerprint, String actionId) {
            return updateSettings(scriptId, enabled, schedule, timeoutSeconds, egress, egressDeviceTargets,
                    credentialRefs, notifyMode, false, runAs, actorFingerprint, actionId);
        }

        @Override
        public Optional<ScriptRecord> updateSettings(String scriptId, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, boolean notifyMailOnFailureOnly, String runAs, String actorFingerprint,
                String actionId) {
            ScriptRecord existing = scripts.get(scriptId);
            if (existing == null) {
                return Optional.empty();
            }
            ScriptRecord updated = new ScriptRecord(existing.scriptId(), existing.name(), existing.kind(),
                    existing.currentVersion(), enabled, schedule, timeoutSeconds, egress, egressDeviceTargets,
                    credentialRefs, notifyMode, runAs, existing.createdByActorFingerprint(), existing.createdAt(), NOW,
                    notifyMailOnFailureOnly && ("smtp".equals(notifyMode) || "both".equals(notifyMode)));
            scripts.put(scriptId, updated);
            return Optional.of(updated);
        }

        @Override
        public Optional<ScriptRecord> setEnabled(String scriptId, boolean enabled, String actorFingerprint,
                String actionId) {
            ScriptRecord existing = scripts.get(scriptId);
            if (existing == null) {
                return Optional.empty();
            }
            ScriptRecord updated = new ScriptRecord(existing.scriptId(), existing.name(), existing.kind(),
                    existing.currentVersion(), enabled, existing.schedule(), existing.timeoutSeconds(), existing.egress(),
                    existing.egressDeviceTargets(), existing.credentialRefs(), existing.notifyMode(), existing.runAs(),
                    existing.createdByActorFingerprint(), existing.createdAt(), NOW, existing.notifyMailOnFailureOnly());
            scripts.put(scriptId, updated);
            return Optional.of(updated);
        }

        @Override
        public List<String> findEnrolledDeviceIdsByEndpointHosts(List<String> hosts) {
            LinkedHashSet<String> ids = new LinkedHashSet<>();
            for (String host : hosts) {
                String id = ENROLLED.get(host.strip().toLowerCase(Locale.ROOT));
                if (id != null) {
                    ids.add(id);
                }
            }
            return List.copyOf(ids);
        }

        @Override
        public Optional<ScriptRunRecord> admitRun(String jobId, String scriptId, int version, String triggerKind,
                Optional<Instant> scheduledSlot, String runAs, List<String> egressDeclared,
                List<String> egressDeviceTargets, List<String> credentialRefs, Instant requestedAt, String requestedBy,
                String actionId) {
            if (failNextAdmit) {
                failNextAdmit = false;
                return Optional.empty();
            }
            ScriptRunRecord run = new ScriptRunRecord(jobId, scriptId, version, "REQUESTED", Optional.empty(),
                    triggerKind, scheduledSlot, runAs, requestedBy, requestedAt, Optional.empty(), Optional.empty(),
                    Optional.empty(), Optional.empty(), 0, 0, false, false, Optional.empty(), Optional.empty(), null,
                    Optional.empty(), Optional.empty(), Optional.empty(), egressDeclared, egressDeviceTargets,
                    credentialRefs, Optional.empty(), Optional.empty());
            runs.add(run);
            return Optional.of(run);
        }

        @Override
        public List<ScriptRunRecord> findRunsByScriptId(String scriptId, int limit) {
            return runs.stream().filter(r -> r.scriptId().equals(scriptId)).limit(limit).toList();
        }

        private static ScriptRecord withStoredMailFlag(ScriptRecord s, boolean flag) {
            boolean stored = flag && ("smtp".equals(s.notifyMode()) || "both".equals(s.notifyMode()));
            return new ScriptRecord(s.scriptId(), s.name(), s.kind(), s.currentVersion(), s.enabled(), s.schedule(),
                    s.timeoutSeconds(), s.egress(), s.egressDeviceTargets(), s.credentialRefs(), s.notifyMode(), s.runAs(),
                    s.createdByActorFingerprint(), s.createdAt(), s.updatedAt(), stored);
        }
    }
}
