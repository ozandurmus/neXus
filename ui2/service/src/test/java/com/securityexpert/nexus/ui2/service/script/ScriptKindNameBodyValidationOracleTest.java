package com.securityexpert.nexus.ui2.service.script;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import java.util.HashSet;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.CreateScriptCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.NewVersionCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.Outcome;

/**
 * Seeded oracle for script kind, name and body validation ({@code ScriptExecutionService.create} / {@code addVersion}).
 *
 * <p>The reference outcome function below is written from the contract text only
 * ({@code SCRIPT_EXECUTION_CONTRACT.md} section 3.1 kind / name / every save a new version, section 7 the runner image
 * table, Amendment 2026-11-18 (b) item 8 the {@code .ps1} technical refusal, Amendment 2026-11-18 item 3 the
 * {@code .bat}/{@code .cmd} refusal, and {@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md}: only
 * technical impossibility is refused). It never calls into the implementation. Where the contract is silent the
 * reference answers {@code SILENT}: such a case still has its storage invariants checked, but its accept/refuse
 * outcome is only pinned by a named {@code OBSERVED_} test (each of them is a question for the Product Owner).
 *
 * <p>Automated validation only: nothing here is REAL_ENV_VALIDATED.
 */
class ScriptKindNameBodyValidationOracleTest {

    private static final int CAP = 64;
    private static final Instant NOW = Instant.parse("2026-11-29T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final int CREATE_CASES = 3200;
    private static final int ADD_VERSION_CASES = 1800;

    // ---- contract vocabulary (section 7 table; the .bat/.cmd and .ps1 refusals) --------------------------------------

    private static final List<String> KINDS = List.of("sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "ps1", "bin");
    private static final List<String> RUNNABLE = List.of("sh", "bash", "py", "jar", "js", "mjs", "pl", "rb", "bin");
    private static final Set<String> BINARY = Set.of("jar", "bin");

    private static final String UNSUPPORTED = "UNSUPPORTED_SCRIPT_KIND";
    private static final String EXT_MISMATCH = "KIND_EXTENSION_MISMATCH";
    private static final String EMPTY = "EMPTY_SCRIPT_BODY";
    private static final String TOO_LARGE = "SCRIPT_TOO_LARGE";
    private static final String BAD_UTF8 = "INVALID_UTF8";
    private static final String BAD_NAME = "INVALID_SCRIPT_NAME";
    private static final String NAME_EXISTS = "SCRIPT_NAME_EXISTS";
    private static final String KIND_MISMATCH = "KIND_MISMATCH";
    private static final List<String> CREATE_CODES =
            List.of(UNSUPPORTED, EXT_MISMATCH, EMPTY, TOO_LARGE, BAD_UTF8, BAD_NAME, NAME_EXISTS);

    private static final String BAT_REASON_CONTRACT = "cannot run on the Linux runner; use PowerShell (.ps1)";

    // ---- the reference ---------------------------------------------------------------------------------------------

    private enum Type { ACCEPT, REFUSE, SILENT }

    private record Verdict(Type type, String kind, String name, Set<String> codes, Set<String> reasons) {
    }

    /** One scripted input as the operator sends it. */
    private record Input(String file, String name, String kind, byte[] body) {
    }

    private static boolean isBlank(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    private static String trimBlanks(String s) {
        int a = 0;
        int b = s.length();
        while (a < b && isBlank(s.charAt(a))) {
            a++;
        }
        while (b > a && isBlank(s.charAt(b - 1))) {
            b--;
        }
        return s.substring(a, b);
    }

    private static boolean nameGrammar(String n) {
        if (n.isEmpty() || n.length() > 128) {
            return false;
        }
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    /** Strict UTF-8 (shortest form, no surrogates, at most U+10FFFF) and no NUL byte. */
    private static boolean utf8TextOk(byte[] b) {
        int i = 0;
        while (i < b.length) {
            int c = b[i] & 0xFF;
            if (c == 0) {
                return false;
            }
            if (c < 0x80) {
                i++;
                continue;
            }
            int need;
            int cp;
            int min;
            if (c >= 0xC2 && c <= 0xDF) {
                need = 1;
                cp = c & 0x1F;
                min = 0x80;
            } else if (c >= 0xE0 && c <= 0xEF) {
                need = 2;
                cp = c & 0x0F;
                min = 0x800;
            } else if (c >= 0xF0 && c <= 0xF4) {
                need = 3;
                cp = c & 0x07;
                min = 0x10000;
            } else {
                return false;
            }
            if (i + need >= b.length) {
                return false;
            }
            for (int k = 1; k <= need; k++) {
                int cc = b[i + k] & 0xFF;
                if ((cc & 0xC0) != 0x80) {
                    return false;
                }
                cp = (cp << 6) | (cc & 0x3F);
            }
            if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
                return false;
            }
            i += need + 1;
        }
        return true;
    }

    /**
     * @param existingKind {@code null} for a create; the script's kind for an addVersion (a blank explicit kind then
     *                     inherits it, and a resolved kind that differs is a fault)
     */
    private static Verdict reference(Input in, Set<String> takenNames, String existingKind) {
        boolean addVersion = existingKind != null;
        Set<String> codes = new LinkedHashSet<>();
        Set<String> reasons = new HashSet<>();
        boolean silent = false;

        // The file name: path prefixes with '/' and '\' are dropped, the extension is the text after the last dot.
        String base = null;
        String fileExt = null;
        if (in.file() != null && !trimBlanks(in.file()).isEmpty()) {
            String p = trimBlanks(in.file()).replace('\\', '/');
            base = p.substring(p.lastIndexOf('/') + 1);
            int d = base.lastIndexOf('.');
            if (d > 0 && d < base.length() - 1) {
                fileExt = base.substring(d + 1).toLowerCase(Locale.ROOT);
            } else if (d >= 0) {
                silent = true; // leading dot only, or trailing dot: the contract does not say what the extension is
            }
        }

        // An explicit name that itself ends in a kind-like extension: the contract does not say whether it counts.
        String nm = in.name() == null ? null : trimBlanks(in.name());
        if (nm != null && nm.isEmpty()) {
            nm = null;
        }
        if (nm != null) {
            String lower = nm.toLowerCase(Locale.ROOT);
            for (String k : KINDS) {
                silent |= lower.endsWith("." + k);
            }
            silent |= lower.endsWith(".bat") || lower.endsWith(".cmd");
        }

        // The explicit kind (a blank one inherits the script's kind on addVersion).
        boolean explicitGiven = in.kind() != null && !trimBlanks(in.kind()).isEmpty();
        String ek = null;
        if (explicitGiven) {
            String s = trimBlanks(in.kind()).toLowerCase(Locale.ROOT);
            if (s.startsWith(".")) {
                s = s.substring(1);
            }
            if (s.equals("bat") || s.equals("cmd")) {
                codes.add(UNSUPPORTED);
                reasons.add("BAT");
            } else if (KINDS.contains(s)) {
                ek = s;
            } else {
                codes.add(UNSUPPORTED);
                reasons.add("OTHER");
            }
        } else if (addVersion) {
            ek = existingKind;
        }

        String fk = null;
        if (fileExt != null) {
            if (fileExt.equals("bat") || fileExt.equals("cmd")) {
                codes.add(UNSUPPORTED);
                reasons.add("BAT");
            } else if (KINDS.contains(fileExt)) {
                fk = fileExt;
            } else if (ek != null) {
                // an unknown extension next to a valid kind (explicit, or the script's own on addVersion): the kind decides
                // (PO 2026-11-18, only a technical impossibility is refused)
            } else {
                codes.add(UNSUPPORTED);
                reasons.add("OTHER");
            }
        }

        String kind = fk != null ? fk : ek;
        boolean mismatch = fk != null && ek != null && !fk.equals(ek);
        if (mismatch) {
            codes.add(EXT_MISMATCH);
        }
        if (kind == null) {
            if (!codes.contains(UNSUPPORTED)) {
                reasons.add("OTHER");
            }
            codes.add(UNSUPPORTED);
        } else if (kind.equals("ps1") && !mismatch) {
            codes.add(UNSUPPORTED);
            reasons.add("PS1");
        }

        // The body.
        byte[] body = in.body();
        if (body == null || body.length == 0) {
            codes.add(EMPTY);
        } else {
            if (body.length > CAP) {
                codes.add(TOO_LARGE);
            }
            if (kind != null && !BINARY.contains(kind) && !utf8TextOk(body)) {
                codes.add(BAD_UTF8);
            }
        }

        // The name (create only): the explicit one, else the file name without its last extension.
        String resolvedName = null;
        if (!addVersion && !silent) {
            if (nm != null) {
                resolvedName = nm;
            } else if (base != null) {
                resolvedName = fileExt != null ? base.substring(0, base.lastIndexOf('.')) : base;
            }
            if (resolvedName == null || !nameGrammar(resolvedName)) {
                codes.add(BAD_NAME);
            } else if (takenNames.contains(resolvedName)) {
                codes.add(NAME_EXISTS);
            }
        }

        if (addVersion && kind != null && !kind.equals(existingKind)) {
            codes.add(KIND_MISMATCH);
        }

        if (silent) {
            return new Verdict(Type.SILENT, kind, null, codes, reasons);
        }
        if (codes.isEmpty()) {
            return new Verdict(Type.ACCEPT, kind, resolvedName, codes, reasons);
        }
        return new Verdict(Type.REFUSE, kind, null, codes, reasons);
    }

    // ---- the harness -----------------------------------------------------------------------------------------------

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
                    return false;
                }

                @Override
                public Optional<CredentialReferenceRecord> find(String id) {
                    return Optional.empty();
                }
            };
            service = new ScriptExecutionService(repo, creds, null, store, CLOCK, CAP);
        }

        Outcome create(Input in) {
            return service.create(new CreateScriptCommand(in.name(), in.file(), in.kind(), in.body(), null, false, 120,
                    List.of(), List.of(), "none", null), "actor-secadmin");
        }

        Outcome addVersion(String scriptId, Input in) {
            return service.addVersion(scriptId, new NewVersionCommand(in.file(), in.kind(), in.body(), null),
                    "actor-secadmin");
        }

        /** Artefact writes so far: one per acceptance, none per refusal. */
        long artefactFiles() {
            return opened;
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

        int versionRows() {
            return repo.versions.values().stream().mapToInt(List::size).sum();
        }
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

    // ---- the generator ---------------------------------------------------------------------------------------------

    /** The mutable pieces of one operator input. */
    private static final class C {
        String prefix = "";
        String stem;
        String ext;
        String padL = "";
        String padR = "";
        boolean noFile;
        String fileOverride;
        String name;
        String kind;
        byte[] body;

        Input input() {
            String file;
            if (noFile) {
                file = null;
            } else if (fileOverride != null) {
                file = fileOverride;
            } else {
                file = padL + prefix + stem + (ext == null ? "" : "." + ext) + padR;
            }
            return new Input(file, name, kind, body);
        }
    }

    private static final class Gen {
        final Random r;
        int counter;

        Gen(long seed) {
            r = new Random(seed);
        }

        <T> T pick(List<T> l) {
            return l.get(r.nextInt(l.size()));
        }

        String pick(String... l) {
            return l[r.nextInt(l.length)];
        }

        String randomCase(String s) {
            StringBuilder sb = new StringBuilder();
            for (char c : s.toCharArray()) {
                sb.append(r.nextBoolean() ? Character.toUpperCase(c) : Character.toLowerCase(c));
            }
            return sb.toString();
        }

        String freshName() {
            return "n" + (counter++) + pick("", "-x", "_y", ".z", "-2024", ".v2");
        }

        String kindRepr(String k) {
            return switch (r.nextInt(5)) {
                case 0 -> k;
                case 1 -> "." + k;
                case 2 -> k.toUpperCase(Locale.ROOT);
                case 3 -> " " + k + " ";
                default -> randomCase(k);
            };
        }

        String otherKind(String k) {
            String o;
            do {
                o = pick(KINDS);
            } while (o.equals(k));
            return o;
        }

        byte[] validBody(String kind) {
            if (BINARY.contains(kind)) {
                byte[] b = new byte[1 + r.nextInt(CAP)];
                r.nextBytes(b);
                return b;
            }
            return pick("echo ok\n", "x", "#!/bin/sh\nexit 0\n", "caf\u00e9\n", "\u00df", "ok").getBytes(StandardCharsets.UTF_8);
        }

        C base(String kind, boolean addVersion, Set<String> taken) {
            C c = new C();
            c.stem = "s" + (counter++);
            c.body = validBody(kind);
            int mode = r.nextInt(10);
            if (mode < 5) {
                c.ext = randomCase(kind);
            } else if (mode < 7) {
                c.ext = randomCase(kind);
                c.kind = kindRepr(kind);
            } else {
                c.ext = r.nextBoolean() ? null : randomCase(kind);
                c.kind = kindRepr(kind);
                if (c.ext == null && r.nextInt(3) == 0) {
                    c.noFile = true;
                }
            }
            if (!addVersion && (c.noFile || r.nextInt(5) == 0)) {
                c.name = freshName();
            }
            return c;
        }

        void mutate(C c, boolean addVersion, Set<String> taken, List<String> takenList) {
            int m = r.nextInt(addVersion ? 36 : 40);
            switch (m) {
                case 0 -> c.ext = randomCase(otherKind(c.ext == null ? "sh" : c.ext.toLowerCase(Locale.ROOT)));
                case 1 -> c.ext = randomCase(pick("bat", "cmd"));
                case 2 -> c.ext = randomCase("ps1");
                case 3 -> c.ext = pick("txt", "exe", "v2", "shx", "sh2", "jarx", "p");
                case 4 -> c.ext = null;
                case 5 -> c.noFile = true;
                case 6 -> c.fileOverride = pick(".sh", ".py", ".bat", ".cmd", ".ps1", ".jar", ".", "..", "...");
                case 7 -> c.fileOverride = c.stem + ".";
                case 8 -> c.prefix = pick("dir/", "a/b/", "/", "C:\\x\\", "..\\", "..//", "dir\\");
                case 9 -> {
                    c.padL = pick(" ", "\t", "  ");
                    c.padR = pick(" ", "\t", "  ", "");
                }
                case 10 -> c.stem = c.stem + "." + pick("sh", "bat", "py", "cmd", "ps1", "txt");
                case 11 -> c.padR = "/";
                case 12 -> c.kind = null;
                case 13 -> c.kind = kindRepr(pick(KINDS));
                case 14 -> c.kind = pick("bat", "cmd", ".bat", ".CMD", "exe", "txt", ".", "..sh", "ps1", ".ps1", "  ", "",
                        "shell", "dll");
                case 15 -> c.kind = kindRepr(otherKind(c.kind == null ? "sh" : c.kind.strip().toLowerCase(Locale.ROOT)
                        .replaceFirst("^\\.", "")));
                case 16 -> {
                    // switch kind consistently: file extension and explicit kind both name the other kind
                    String o = otherKind(c.ext == null ? "sh" : c.ext.toLowerCase(Locale.ROOT));
                    if (c.ext != null) {
                        c.ext = randomCase(o);
                    }
                    if (c.kind != null || c.ext == null) {
                        c.kind = kindRepr(o);
                    }
                }
                case 17, 18, 19, 20 -> bodyMutation(c);
                case 21, 22, 23, 24 -> bodyMutation(c);
                case 25, 26, 27, 28 -> bodyMutation(c);
                case 29, 30 -> c.stem = "s".repeat(pick(List.of(128, 129, 127)).intValue());
                case 31 -> c.stem = "\u00e9" + c.stem;
                case 32 -> c.stem = c.stem + pick(" x", "/", ":", ";", "\n");
                case 33, 34, 35 -> c.kind = kindRepr(pick(RUNNABLE));
                // create only below
                case 36 -> c.name = pick("", "  ", "\t");
                case 37 -> c.name = pick("x".repeat(128), "x".repeat(129), "z", "a b", "a/b", "a\\b", "\u00e9", "a\nb",
                        "a:b", ".", "..", "...", "-", "_", " " + freshName() + " ");
                case 38 -> c.name = takenList.isEmpty() ? "dup" : takenList.get(r.nextInt(takenList.size()));
                default -> {
                    c.noFile = false;
                    c.fileOverride = null;
                    c.stem = takenList.isEmpty() ? "dup" : takenList.get(r.nextInt(takenList.size()));
                    c.name = null;
                }
            }
        }

        void bodyMutation(C c) {
            switch (r.nextInt(14)) {
                case 0 -> c.body = new byte[0];
                case 1 -> c.body = r.nextInt(4) == 0 ? null : new byte[0];
                case 2 -> c.body = new byte[] {'a'};
                case 3 -> c.body = new byte[] {(byte) pick(List.of(0x80, 0xFF, 0xC3, 0xE2)).intValue()};
                case 4 -> c.body = new byte[] {(byte) 0xC3, 0x28};
                case 5 -> c.body = new byte[] {'o', 'k', (byte) 0xC0, (byte) 0xAF};
                case 6 -> c.body = new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80};
                case 7 -> c.body = new byte[] {'e', 'c', 'h', 'o', 0, 'x'};
                case 8 -> c.body = new byte[] {0};
                case 9 -> {
                    c.body = new byte[CAP];
                    Arrays.fill(c.body, (byte) 'a');
                }
                case 10 -> {
                    c.body = new byte[CAP + 1];
                    Arrays.fill(c.body, (byte) 'a');
                }
                case 11 -> {
                    c.body = new byte[CAP]; // exactly the cap, binary-shaped (valid for jar / bin only)
                    r.nextBytes(c.body);
                }
                case 12 -> c.body = new byte[] {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 'a'};
                default -> {
                    c.body = new byte[CAP + 1 + r.nextInt(8)];
                    r.nextBytes(c.body);
                }
            }
        }

        Input random(Set<String> taken, List<String> takenList, boolean addVersion, String scriptKind) {
            String k = addVersion ? scriptKind : pick(RUNNABLE);
            C c = base(k, addVersion, taken);
            int mutations = switch (r.nextInt(20)) {
                case 0, 1, 2 -> 0;
                case 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 -> 1;
                case 14, 15, 16, 17 -> 2;
                default -> 3;
            };
            for (int i = 0; i < mutations; i++) {
                mutate(c, addVersion, taken, takenList);
            }
            return c.input();
        }
    }

    // ---- the oracle ------------------------------------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(longs = {20261129L, 7340031L, 90210L})
    void createAndAddVersionMatchTheContractReference(long seed, @TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        Gen g = new Gen(seed);
        Set<String> taken = new LinkedHashSet<>();
        List<String> takenList = new ArrayList<>();
        Map<String, ScriptModel> model = new LinkedHashMap<>();
        List<String> scriptIds = new ArrayList<>();

        Map<String, Integer> refusalCodes = new TreeMap<>();
        Map<String, Integer> kindHits = new TreeMap<>();
        int accepted = 0;
        int refused = 0;
        int silent = 0;
        int silentAccepted = 0;

        for (int i = 0; i < CREATE_CASES; i++) {
            Input in = g.random(taken, takenList, false, null);
            Verdict v = reference(in, taken, null);
            int scriptsBefore = h.repo.scripts.size();
            int versionsBefore = h.versionRows();
            long filesBefore = h.artefactFiles();
            String what = describe(in) + " -> " + v;
            Outcome out = h.create(in);

            if (out instanceof Outcome.Ok ok) {
                ScriptRecord rec = ok.details().script();
                assertTrue(v.type() != Type.REFUSE, "accepted but the reference refuses: " + what);
                assertEquals(1, rec.currentVersion(), what);
                assertEquals(scriptsBefore + 1, h.repo.scripts.size(), what);
                assertEquals(versionsBefore + 1, h.versionRows(), what);
                assertEquals(filesBefore + 1, h.artefactFiles(), "an acceptance writes exactly one artefact: " + what);
                assertTrue(nameGrammar(rec.name()), "stored name outside the grammar: " + what);
                assertTrue(RUNNABLE.contains(rec.kind()), "stored kind is not runnable: " + what);
                if (v.type() == Type.ACCEPT) {
                    assertEquals(v.kind(), rec.kind(), what);
                    assertEquals(v.name(), rec.name(), what);
                    kindHits.merge(v.kind(), 1, Integer::sum);
                    accepted++;
                } else {
                    silentAccepted++;
                }
                List<ScriptVersionRecord> versions = h.repo.findVersions(rec.scriptId());
                assertEquals(1, versions.size(), what);
                assertEquals(1, versions.get(0).version(), what);
                assertEquals(sha256Hex(in.body()), versions.get(0).sha256(), what);
                assertEquals(in.body().length, versions.get(0).sizeBytes(), what);
                assertEquals(rec, h.repo.findById(rec.scriptId()).orElseThrow(), what);
                taken.add(rec.name());
                takenList.add(rec.name());
                ScriptModel sm = new ScriptModel(rec.kind());
                sm.hashes.add(sha256Hex(in.body()));
                sm.sizes.add((long) in.body().length);
                model.put(rec.scriptId(), sm);
                scriptIds.add(rec.scriptId());
            } else {
                Outcome.Refused refusal = (Outcome.Refused) out;
                assertTrue(v.type() != Type.ACCEPT, "refused but the reference accepts: " + what + " got " + refusal);
                assertEquals(scriptsBefore, h.repo.scripts.size(), "a refusal stores no script: " + what);
                assertEquals(versionsBefore, h.versionRows(), "a refusal stores no version: " + what);
                assertEquals(filesBefore, h.artefactFiles(), "a refusal writes no artefact: " + what);
                assertTrue(refusal.status() >= 400 && refusal.status() < 500, what);
                if (v.type() == Type.REFUSE) {
                    assertTrue(v.codes().contains(refusal.code()),
                            "refusal code " + refusal.code() + " is not one of the reference faults: " + what);
                    if (v.codes().size() == 1) {
                        assertEquals(v.codes().iterator().next(), refusal.code(), what);
                    }
                    checkReason(v, refusal, what);
                    refusalCodes.merge(refusal.code(), 1, Integer::sum);
                    if (v.kind() != null) {
                        kindHits.merge(v.kind(), 1, Integer::sum);
                    }
                    refused++;
                }
            }
            if (v.type() == Type.SILENT) {
                silent++;
            }
        }

        // addVersion
        int addCases = 0;
        int addAccepted = 0;
        for (int i = 0; i < ADD_VERSION_CASES; i++) {
            String scriptId = scriptIds.get(g.r.nextInt(scriptIds.size()));
            ScriptModel sm = model.get(scriptId);
            Input in = g.random(taken, takenList, true, sm.kind);
            Verdict v = reference(in, taken, sm.kind);
            String what = "addVersion(" + sm.kind + ") " + describe(in) + " -> " + v;
            int versionsBefore = h.versionRows();
            long filesBefore = h.artefactFiles();
            ScriptRecord before = h.repo.findById(scriptId).orElseThrow();
            Outcome out = h.addVersion(scriptId, in);
            addCases++;
            if (out instanceof Outcome.Ok ok) {
                assertTrue(v.type() != Type.REFUSE, "accepted but the reference refuses: " + what);
                ScriptRecord rec = ok.details().script();
                assertEquals(sm.hashes.size() + 1, rec.currentVersion(), "version +1: " + what);
                assertEquals(sm.kind, rec.kind(), what);
                assertEquals(before.name(), rec.name(), what);
                assertEquals(versionsBefore + 1, h.versionRows(), what);
                assertEquals(filesBefore + 1, h.artefactFiles(), what);
                sm.hashes.add(sha256Hex(in.body()));
                sm.sizes.add((long) in.body().length);
                if (v.type() == Type.ACCEPT) {
                    assertEquals(sm.kind, v.kind(), what);
                    addAccepted++;
                }
            } else {
                Outcome.Refused refusal = (Outcome.Refused) out;
                assertTrue(v.type() != Type.ACCEPT, "refused but the reference accepts: " + what + " got " + refusal);
                assertEquals(versionsBefore, h.versionRows(), "a refusal stores no version: " + what);
                assertEquals(filesBefore, h.artefactFiles(), "a refusal writes no artefact: " + what);
                assertEquals(before, h.repo.findById(scriptId).orElseThrow(), "a refusal leaves the script as it was: " + what);
                if (v.type() == Type.REFUSE) {
                    assertTrue(v.codes().contains(refusal.code()),
                            "refusal code " + refusal.code() + " is not one of the reference faults: " + what);
                    if (v.codes().size() == 1) {
                        assertEquals(v.codes().iterator().next(), refusal.code(), what);
                    }
                    checkReason(v, refusal, what);
                    refusalCodes.merge(refusal.code(), 1, Integer::sum);
                }
            }
            // Versions are monotonic 1..n, and every earlier version keeps its bytes' hash and size.
            List<ScriptVersionRecord> rows = new ArrayList<>(h.repo.findVersions(scriptId));
            rows.sort((a, b) -> Integer.compare(a.version(), b.version()));
            assertEquals(sm.hashes.size(), rows.size(), what);
            for (int n = 0; n < rows.size(); n++) {
                assertEquals(n + 1, rows.get(n).version(), what);
                assertEquals(sm.hashes.get(n), rows.get(n).sha256(), "version " + (n + 1) + " hash changed: " + what);
                assertEquals(sm.sizes.get(n), rows.get(n).sizeBytes(), what);
            }
            assertEquals(sm.hashes.size(), h.repo.findById(scriptId).orElseThrow().currentVersion(), what);
        }

        assertEquals(h.artefactFiles(), h.artefactFilesOnDisk(), "every artefact opened is on disk and none else");
        String summary = "seed " + seed + ": create cases=" + CREATE_CASES + " accepted=" + accepted + " refused=" + refused
                + " silent=" + silent + " (accepted " + silentAccepted + ") codes=" + refusalCodes + " kinds=" + kindHits
                + " addVersion cases=" + addCases + " accepted=" + addAccepted;
        System.out.println("[ScriptKindNameBodyValidationOracle] " + summary);

        // Non-vacuity floors.
        assertTrue(CREATE_CASES >= 3000, summary);
        assertTrue(accepted >= 300, summary);
        assertTrue(refused >= 300, summary);
        for (String code : CREATE_CODES) {
            assertTrue(refusalCodes.getOrDefault(code, 0) >= 20, code + " produced too rarely: " + summary);
        }
        for (String k : KINDS) {
            assertTrue(kindHits.getOrDefault(k, 0) >= 20, "kind " + k + " covered too rarely: " + summary);
        }
        assertTrue(addCases >= 100, summary);
        assertTrue(refusalCodes.getOrDefault(KIND_MISMATCH, 0) >= 30, "KIND_MISMATCH too rare: " + summary);
        assertTrue(addAccepted >= 30, summary);
        assertTrue(silent * 5 < CREATE_CASES, "too many contract-silent cases, the oracle would be vacuous: " + summary);
    }

    /** The .bat/.cmd and .ps1 reasons are the contract's, and a lone cause carries exactly its own reason. */
    private static void checkReason(Verdict v, Outcome.Refused refusal, String what) {
        if (v.codes().equals(Set.of(UNSUPPORTED)) && v.reasons().equals(Set.of("BAT"))) {
            assertEquals(BAT_REASON_CONTRACT, refusal.message(), what);
        }
        if (v.codes().equals(Set.of(UNSUPPORTED)) && v.reasons().equals(Set.of("PS1"))) {
            assertTrue(refusal.message().contains("PowerShell 7") && refusal.message().contains("not installed"), what);
            assertFalse(refusal.message().contains("Linux runner"), what);
        }
    }

    private static String describe(Input in) {
        return "file=" + show(in.file()) + " name=" + show(in.name()) + " kind=" + show(in.kind()) + " body="
                + (in.body() == null ? "null" : hexLike(in.body()));
    }

    private static String show(String s) {
        return s == null ? "null" : "'" + s.replace("\n", "\\n").replace("\t", "\\t") + "'";
    }

    private static String hexLike(byte[] b) {
        StringBuilder sb = new StringBuilder("[" + b.length + "b ");
        for (int i = 0; i < Math.min(b.length, 8); i++) {
            sb.append(String.format("%02x", b[i]));
        }
        return sb.append(']').toString();
    }

    private static final class ScriptModel {
        final String kind;
        final List<String> hashes = new ArrayList<>();
        final List<Long> sizes = new ArrayList<>();

        ScriptModel(String kind) {
            this.kind = kind;
        }
    }

    // ---- fixed pins from the contract text (not random) --------------------------------------------------------------

    private static final byte[] OK_TEXT = "echo ok\n".getBytes(StandardCharsets.UTF_8);

    private static Outcome.Refused refused(Outcome o) {
        assertTrue(o instanceof Outcome.Refused, "expected a refusal, got " + o);
        return (Outcome.Refused) o;
    }

    private static ScriptRecord accepted(Outcome o) {
        assertTrue(o instanceof Outcome.Ok, "expected acceptance, got " + o);
        return ((Outcome.Ok) o).details().script();
    }

    @Test
    void batAndCmdAreRefusedWithTheContractReasonAndPs1WithItsTechnicalReason(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        for (String f : List.of("run.bat", "RUN.CMD", "dir\\a.Bat", "a.sh.bat", " x.cmd ")) {
            Outcome.Refused r = refused(h.create(new Input(f, null, null, OK_TEXT)));
            assertEquals("UNSUPPORTED_SCRIPT_KIND", r.code(), f);
            assertEquals(BAT_REASON_CONTRACT, r.message(), f);
        }
        for (String k : List.of("bat", ".cmd", "BAT")) {
            Outcome.Refused r = refused(h.create(new Input("ok.sh", null, k, OK_TEXT)));
            assertEquals("UNSUPPORTED_SCRIPT_KIND", r.code(), k);
            assertEquals(BAT_REASON_CONTRACT, r.message(), k);
        }
        Outcome.Refused ps1 = refused(h.create(new Input("w.ps1", null, null, OK_TEXT)));
        assertEquals("UNSUPPORTED_SCRIPT_KIND", ps1.code());
        assertTrue(ps1.message().contains("PowerShell 7"));
        assertTrue(ps1.message().contains("not installed"));
        refused(h.create(new Input(null, "w", "ps1", OK_TEXT)));
        assertEquals(0, h.repo.scripts.size());
        assertEquals(0, h.versionRows());
        assertEquals(0, h.artefactFiles());
    }

    @Test
    void doubleExtensionTakesTheLastOneAndNameKeepsTheEarlierOnes(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        ScriptRecord a = accepted(h.create(new Input("a.bat.sh", null, null, OK_TEXT)));
        assertEquals("sh", a.kind());
        assertEquals("a.bat", a.name());
        ScriptRecord b = accepted(h.create(new Input("dir/sub\\b.tar.PY", null, null, OK_TEXT)));
        assertEquals("py", b.kind());
        assertEquals("b.tar", b.name());
        assertEquals("UNSUPPORTED_SCRIPT_KIND", refused(h.create(new Input("c.sh.txt", null, null, OK_TEXT))).code());
    }

    @Test
    void addVersionKindRulesAndMonotonicVersions(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        ScriptRecord s = accepted(h.create(new Input("job.sh", null, null, OK_TEXT)));
        byte[] v2 = "echo two\n".getBytes(StandardCharsets.UTF_8);
        // a blank explicit kind inherits the script's kind
        ScriptRecord s2 = accepted(h.addVersion(s.scriptId(), new Input(null, null, "  ", v2)));
        assertEquals(2, s2.currentVersion());
        assertEquals("sh", s2.kind());
        // explicit different kind: KIND_MISMATCH; a refusal does not consume a number
        assertEquals("KIND_MISMATCH", refused(h.addVersion(s.scriptId(), new Input(null, null, ".py", v2))).code());
        // a file name whose extension names another kind is refused (with or without an explicit kind)
        refused(h.addVersion(s.scriptId(), new Input("other.py", null, null, v2)));
        assertEquals("KIND_EXTENSION_MISMATCH",
                refused(h.addVersion(s.scriptId(), new Input("other.py", null, "sh", v2))).code());
        ScriptRecord s3 = accepted(h.addVersion(s.scriptId(), new Input("whatever.SH", null, "SH", v2)));
        assertEquals(3, s3.currentVersion());
        assertEquals(3, h.repo.findVersions(s.scriptId()).size());
        assertEquals(sha256Hex(OK_TEXT), h.repo.findVersion(s.scriptId(), 1).orElseThrow().sha256());
        assertEquals(sha256Hex(v2), h.repo.findVersion(s.scriptId(), 3).orElseThrow().sha256());
    }

    @Test
    void sizeCapIsInclusiveAndAppliesToBinaryKindsToo(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        byte[] cap = new byte[CAP];
        Arrays.fill(cap, (byte) 0xFF); // not UTF-8: fine for a binary kind
        byte[] over = new byte[CAP + 1];
        Arrays.fill(over, (byte) 0xFF);
        accepted(h.create(new Input("a.jar", null, null, cap)));
        accepted(h.create(new Input("a2.bin", null, null, cap)));
        assertEquals("SCRIPT_TOO_LARGE", refused(h.create(new Input("b.jar", null, null, over))).code());
        // one byte over the cap for a text kind: the size is a fault whatever else applies
        byte[] textOver = new byte[CAP + 1];
        Arrays.fill(textOver, (byte) 'a');
        assertEquals("SCRIPT_TOO_LARGE", refused(h.create(new Input("b.sh", null, null, textOver))).code());
        assertEquals("INVALID_UTF8", refused(h.create(new Input("c.sh", null, null, cap))).code());
        assertEquals("EMPTY_SCRIPT_BODY", refused(h.create(new Input("d.jar", null, null, new byte[0]))).code());
        accepted(h.create(new Input("e.jar", null, null, new byte[] {0})));
        assertEquals("INVALID_UTF8", refused(h.create(new Input("e.sh", null, null, new byte[] {0}))).code());
    }

    // ---- OBSERVED_ pins: the contract is silent; each is a question for the Product Owner ------------------------------

    /** PO question: is a leading-dot-only file name (".sh") a dotfile without an extension (code) or an "sh" file? */
    @Test
    void OBSERVED_leadingDotOnlyFileNameHasNoExtensionAndKeepsTheDotAsName(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        assertEquals("UNSUPPORTED_SCRIPT_KIND", refused(h.create(new Input(".sh", null, null, OK_TEXT))).code());
        ScriptRecord r = accepted(h.create(new Input(".sh", null, "sh", OK_TEXT)));
        assertEquals(".sh", r.name()); // OBSERVED: name ".sh", kind from the explicit kind only
        // a leading-dot .bat is still refused as a batch file
        assertEquals(BAT_REASON_CONTRACT, refused(h.create(new Input(".bat", null, "sh", OK_TEXT))).message());
    }

    /** PO question: does a trailing dot ("a.") mean "no extension, name a" (code) or "name a."? */
    @Test
    void OBSERVED_trailingDotFileNameDropsTheDotFromTheName(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        assertEquals("a", accepted(h.create(new Input("a.", null, "sh", OK_TEXT))).name());
        assertEquals("b.", accepted(h.create(new Input("b..", null, "sh", OK_TEXT))).name());
    }

    /** S-07 (reading sheet 2026-11-29), built: an unknown extension next to a valid explicit kind is accepted, the kind decides. */
    @Test
    void unknownFileExtensionWithAValidExplicitKindIsAccepted(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        ScriptRecord s = accepted(h.create(new Input("run.v2", null, "sh", OK_TEXT)));
        assertEquals("run", s.name());
        assertEquals("sh", s.kind());
        assertEquals(1, h.repo.scripts.size());
        assertEquals(1, h.versionRows());
        assertEquals(1, h.artefactFiles());
        assertEquals(1, h.repo.findVersions(s.scriptId()).size());
        assertEquals(sha256Hex(OK_TEXT), h.repo.findVersions(s.scriptId()).get(0).sha256());
    }

    @Test
    void unknownFileExtensionWithoutAKindIsRefusedWithAHelpfulMessage(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        Outcome.Refused r = refused(h.create(new Input("run.v2", null, null, OK_TEXT)));
        assertEquals("UNSUPPORTED_SCRIPT_KIND", r.code());
        assertTrue(r.message().startsWith("Unknown file extension '.v2'; choose a script kind (supported: "), r.message());
        assertTrue(r.message().contains("sh") && r.message().contains("py") && !r.message().contains("ps1"), r.message());
        assertEquals(0, h.repo.scripts.size());
        assertEquals(0, h.versionRows());
        assertEquals(0, h.artefactFiles());
    }

    @Test
    void unknownFileExtensionNextToANameSuffixOrAKindFollowsTheKindRules(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        assertEquals("py", accepted(h.create(new Input("run.v2", "x.py", "py", OK_TEXT))).kind());
        assertEquals("KIND_EXTENSION_MISMATCH",
                refused(h.create(new Input("run.v3", "y.py", "sh", OK_TEXT))).code());
        // a name suffix alone is a resolvable kind
        assertEquals("py", accepted(h.create(new Input("run.v4", "z.py", null, OK_TEXT))).kind());
        assertEquals(2, h.repo.scripts.size());
    }

    @Test
    void batCmdAndPs1KeepTheirRefusalsNextToAnExplicitKind(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        Outcome.Refused bat = refused(h.create(new Input("run.bat", null, "sh", OK_TEXT)));
        assertEquals("UNSUPPORTED_SCRIPT_KIND", bat.code());
        assertEquals(BAT_REASON_CONTRACT, bat.message());
        Outcome.Refused cmd = refused(h.create(new Input("run.cmd", null, "sh", OK_TEXT)));
        assertEquals(BAT_REASON_CONTRACT, cmd.message());
        Outcome.Refused ps1 = refused(h.create(new Input("x.ps1", null, null, OK_TEXT)));
        assertEquals("UNSUPPORTED_SCRIPT_KIND", ps1.code());
        assertTrue(ps1.message().contains("PowerShell 7"), ps1.message());
        assertEquals(0, h.repo.scripts.size());
    }

    @Test
    void unknownFileExtensionOnANewVersionAndOnABinaryKind(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        ScriptRecord s = accepted(h.create(new Input("a.sh", null, null, OK_TEXT)));
        byte[] v2 = "echo two\n".getBytes(StandardCharsets.UTF_8);
        accepted(h.addVersion(s.scriptId(), new Input("v2.txt", null, null, v2)));
        assertEquals(2, h.repo.findVersions(s.scriptId()).size());
        // a version file of another kind named by the operator is still a KIND_MISMATCH
        assertEquals("KIND_MISMATCH", refused(h.addVersion(s.scriptId(), new Input("v3.txt", null, "py", v2))).code());
        // a binary kind takes arbitrary bytes under an unknown extension; a text kind still needs UTF-8
        byte[] binary = new byte[] {(byte) 0xCA, (byte) 0xFE, 0, (byte) 0xFF};
        assertEquals("jar", accepted(h.create(new Input("tool.v2", null, "jar", binary))).kind());
        assertEquals("INVALID_UTF8", refused(h.create(new Input("other.v2", null, "sh", binary))).code());
    }

    /** PO question: should the explicit script NAME ever pick or contradict the kind? Today a kind-like name suffix does. */
    @Test
    void OBSERVED_explicitNameSuffixTakesPartInKindResolution(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        // name "backup.py" with explicit kind sh and no file: refused as an extension mismatch
        assertEquals("KIND_EXTENSION_MISMATCH", refused(h.create(new Input(null, "backup.py", "sh", OK_TEXT))).code());
        // name "tool.py" alone: the kind is read from the name
        assertEquals("py", accepted(h.create(new Input(null, "tool.py", null, OK_TEXT))).kind());
        // a name ending .cmd next to a valid sh file: refused with the batch-file reason although the body would run
        assertEquals(BAT_REASON_CONTRACT, refused(h.create(new Input("x.sh", "x.cmd", null, OK_TEXT))).message());
        // the file extension wins over a kind-like name suffix
        assertEquals("sh", accepted(h.create(new Input("w.sh", "w.py", null, OK_TEXT))).kind());
    }

    /** PO question: names made only of dots satisfy the stated grammar; nothing in the code uses a name as a path. */
    @Test
    void OBSERVED_nameMadeOfDotsOnlyIsAccepted(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        assertEquals("..", accepted(h.create(new Input("x.sh", "..", null, OK_TEXT))).name());
        assertEquals(".", accepted(h.create(new Input("y.sh", ".", null, OK_TEXT))).name());
        assertEquals("...", accepted(h.create(new Input("dir/....sh", null, null, OK_TEXT))).name());
    }

    /** PO question: order of refusals when several apply (kind, then body empty, size, UTF-8, then name, then exists). */
    @Test
    void OBSERVED_refusalPrecedenceKindBodyThenName(@TempDir Path tempDir) {
        Harness h = new Harness(tempDir);
        byte[] bad = new byte[] {(byte) 0xFF};
        byte[] big = new byte[CAP + 1];
        accepted(h.create(new Input("taken.sh", null, null, OK_TEXT)));
        // kind beats an empty body
        assertEquals("UNSUPPORTED_SCRIPT_KIND", refused(h.create(new Input("x.ps1", null, null, new byte[0]))).code());
        assertEquals("KIND_EXTENSION_MISMATCH", refused(h.create(new Input("x.sh", null, "py", new byte[0]))).code());
        // empty beats size and UTF-8 (nothing to compare) and the name
        assertEquals("EMPTY_SCRIPT_BODY", refused(h.create(new Input("a b.sh", null, null, new byte[0]))).code());
        // size beats UTF-8 beats name beats exists
        assertEquals("SCRIPT_TOO_LARGE", refused(h.create(new Input("x.sh", null, null, big))).code());
        assertEquals("INVALID_UTF8", refused(h.create(new Input("a b.sh", null, null, bad))).code());
        assertEquals("INVALID_SCRIPT_NAME", refused(h.create(new Input("a b.sh", null, null, OK_TEXT))).code());
        assertEquals("SCRIPT_NAME_EXISTS", refused(h.create(new Input("taken.sh", null, null, OK_TEXT))).code());
        // addVersion: kind mismatch is decided after the body checks
        ScriptRecord s = accepted(h.create(new Input("again.sh", null, null, OK_TEXT)));
        assertEquals("EMPTY_SCRIPT_BODY", refused(h.addVersion(s.scriptId(), new Input(null, null, "py", new byte[0]))).code());
        assertEquals("KIND_MISMATCH", refused(h.addVersion(s.scriptId(), new Input(null, null, "py", OK_TEXT))).code());
    }

    // ---- in-memory fakes (copied from ScriptExecutionServiceTest so that suite stays untouched) ---------------------------

    private static final class InMemoryScriptRepository implements ScriptRepository {
        final Map<String, ScriptRecord> scripts = new LinkedHashMap<>();
        final Map<String, List<ScriptVersionRecord>> versions = new LinkedHashMap<>();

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
            scripts.put(script.scriptId(), script);
            versions.put(script.scriptId(), new ArrayList<>(List.of(initialVersion)));
            return script;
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
                    existing.createdByActorFingerprint(), existing.createdAt(), version.createdAt());
            scripts.put(scriptId, updated);
            return updated;
        }

        @Override
        public Optional<ScriptRecord> updateSettings(String scriptId, boolean enabled, Optional<String> schedule,
                int timeoutSeconds, List<String> egress, List<String> egressDeviceTargets, List<String> credentialRefs,
                String notifyMode, String runAs, String actorFingerprint, String actionId) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<ScriptRecord> setEnabled(String scriptId, boolean enabled, String actorFingerprint,
                String actionId) {
            throw new UnsupportedOperationException();
        }
    }
}
