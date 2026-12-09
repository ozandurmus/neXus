package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.CellInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.ZoneInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixServiceTest.Memory;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * Seeded SEQUENCE oracle for the zone matrix draft edit operations (ZONE_MATRIX_CONTRACT.md, FROZEN revision 2:
 * 3.4 "References", ZM-23, 3.5, ZM-41, 6.1 and the draft/revision rule that every edit carries the revision the editor
 * saw and the first edit of a new draft carries none). Publishing has its own oracle (ZoneMatrixPublishGateOracleTest).
 *
 * <p>Random sequences of 10..40 operations go through the public API of {@link ZoneMatrixService}; every step is
 * compared against {@link Model}, a small independent model written from the contract text. The model never calls the
 * implementation to decide an outcome: it predicts accept or refuse (with the set of codes that may explain a refusal,
 * because the contract does not rank two simultaneous defects) and the stored draft content, revision, history rows and
 * content hash. Where the contract is silent the model follows what the code does and the same fact is pinned in a
 * dedicated {@code OBSERVED_} test whose comment names the open question for the Product Owner.</p>
 */
class ZoneMatrixDraftEditSequenceOracleTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-14T09:00:00Z"), ZoneOffset.UTC);
    private static final String NOW = "2026-11-14T09:00:00Z";
    private static final long[] SEEDS = {20261129L, 7919L, 424242L};
    private static final int SEQUENCES_PER_SEED = 320;
    private static final String U = "UNASSIGNED";
    private static final Set<String> COMPLIANCE = Set.of("compliance-1", "compliance-2");
    private static final String ROOT = "root-local";
    private static final List<String> ROLES = List.of("INTERNET_UNTRUSTED", "DMZ", "USER", "APPLICATION", "DATABASE",
            "MANAGEMENT", "PARTNER", "NON_PRODUCTION");
    private static final List<String> STATEMENTS = List.of("DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY");
    private static final List<String> SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final List<String> VALID_ENTRIES = List.of("tcp/443", "tcp/8000-8099", "udp/53", "icmp/8", "icmp/8/0",
            "icmp6/128", "ipproto/50", "app:pan:ssl");
    private static final List<String> INVALID_ENTRIES = List.of("TCP/443", "tcp/0443", "tcp/443-443", "tcp/70000", "tcp/",
            "foo", "", "set:bad name", "icmp/256", "ipproto/256", "app:pan:", "tcp/80-70");
    private static final List<String> SET_NAMES = List.of("web", "dns", "DB-Set", "a.b_c", "x1", "mail", "Core", "ntp");
    private static final List<String> BLOCK_POOL = blockPool();

    private static List<String> blockPool() {
        List<String> out = new ArrayList<>();
        for (String net : List.of("192.0.2.", "198.51.100.", "203.0.113."))
            for (int i = 0; i < 16; i++) out.add(net + (i * 16) + "/28");
        for (int i = 1; i <= 8; i++) out.add("2001:db8:" + Integer.toHexString(i) + "::/48");
        return List.copyOf(out);
    }

    // ================================================================ the three seeded runs and the floors

    private enum Kind {
        CREATE_ZONE, UPDATE_ZONE, DELETE_ZONE, SET_CELL, CLEAR_CELL, SET_DEFAULT, SAVE_SET, DELETE_SET, IMPORT_TEMPLATE,
        CONFIRM, DISCARD
    }

    private static final class Tally {
        int sequences, steps, staleRefusals, missingRevisionRefusals, resets, keeps, emptied, inUse, replaces,
                defaultAllowAnyRefusals, cascadedCells;
        final Map<Kind, int[]> byKind = new EnumMap<>(Kind.class);
        final Map<String, Integer> refusalCodes = new TreeMap<>();

        Tally() { for (Kind k : Kind.values()) byKind.put(k, new int[2]); }

        void add(Tally o) {
            sequences += o.sequences; steps += o.steps; staleRefusals += o.staleRefusals;
            missingRevisionRefusals += o.missingRevisionRefusals; resets += o.resets; keeps += o.keeps; emptied += o.emptied;
            inUse += o.inUse; replaces += o.replaces; defaultAllowAnyRefusals += o.defaultAllowAnyRefusals;
            cascadedCells += o.cascadedCells;
            for (Kind k : Kind.values()) { byKind.get(k)[0] += o.byKind.get(k)[0]; byKind.get(k)[1] += o.byKind.get(k)[1]; }
            o.refusalCodes.forEach((c, n) -> refusalCodes.merge(c, n, Integer::sum));
        }
    }

    private static final Map<Long, Tally> RESULTS = new HashMap<>();

    private static synchronized Tally results(long seed) {
        return RESULTS.computeIfAbsent(seed, s -> {
            Tally tally = new Tally();
            Random master = new Random(s);
            for (int i = 0; i < SEQUENCES_PER_SEED; i++) {
                Run run = new Run(new Random(master.nextLong()), tally, "seed=" + s + " sequence=" + i);
                run.sequence(10 + run.rnd.nextInt(31));
                tally.sequences++;
            }
            return tally;
        });
    }

    @Test void seed1RunsEverySequenceAgainstTheModel() { assertSeed(SEEDS[0]); }

    @Test void seed2RunsEverySequenceAgainstTheModel() { assertSeed(SEEDS[1]); }

    @Test void seed3RunsEverySequenceAgainstTheModel() { assertSeed(SEEDS[2]); }

    private static void assertSeed(long seed) {
        Tally t = results(seed);
        assertTrue(t.sequences >= 300, "sequences per seed: " + t.sequences);
        assertTrue(t.steps >= 300 * 10, "steps: " + t.steps);
    }

    /** The non-vacuity floors over the whole run (all three seeds). */
    @Test void theFloorsHoldOverTheWholeRun() {
        Tally all = new Tally();
        for (long seed : SEEDS) all.add(results(seed));
        List<String> missed = new ArrayList<>();
        for (Kind k : Kind.values()) {
            if (all.byKind.get(k)[0] < 50) missed.add(k + " accepted " + all.byKind.get(k)[0] + " times, floor 50");
            if (all.byKind.get(k)[1] < 20) missed.add(k + " refused " + all.byKind.get(k)[1] + " times, floor 20");
        }
        floor(missed, "stale-revision refusals", all.staleRefusals, 100);
        floor(missed, "missing-revision refusals", all.missingRevisionRefusals, 20);
        floor(missed, "CONFIRMED to PROPOSED resets", all.resets, 30);
        floor(missed, "kept confirmations", all.keeps, 30);
        floor(missed, "SERVICE_SET_IN_USE refusals", all.inUse, 20);
        floor(missed, "TEMPLATE_REPLACES_CELLS refusals", all.replaces, 20);
        floor(missed, "ALLOW_ANY default refusals", all.defaultAllowAnyRefusals, 20);
        floor(missed, "confirmed cells emptied by a blank reference", all.emptied, 10);
        floor(missed, "cells dropped with a deleted zone", all.cascadedCells, 20);
        for (String code : List.of("REQUEST_CHANGED", "INVALID_ZONE_NAME", "ZONE_NAME_DUPLICATE", "INVALID_BLOCKS",
                "ZONE_BLOCK_DUPLICATE", "ZONE_NOT_FOUND", "CELL_NOT_FOUND", "CELL_ZONE_NOT_FOUND", "INVALID_DEFAULT",
                "SERVICE_SET_NOT_FOUND", "SERVICE_SET_IN_USE", "TEMPLATE_REPLACES_CELLS", "COMPLIANCE_ROLE_REQUIRED",
                "REFERENCE_EMPTY", "ALREADY_CONFIRMED", "NO_DRAFT", "INVALID_SERVICES", "SERVICES_NOT_ALLOWED"))
            floor(missed, code + " refusals", all.refusalCodes.getOrDefault(code, 0), 20);
        assertTrue(missed.isEmpty(), missed + " tally=" + all.byKind.entrySet().stream()
                .map(e -> e.getKey() + Arrays.toString(e.getValue())).toList() + " codes=" + all.refusalCodes);
    }

    private static void floor(List<String> missed, String what, int actual, int floor) {
        if (actual < floor) missed.add(what + " " + actual + ", floor " + floor);
    }

    // ================================================================ the reference model

    private record MZone(String alias, String id, String name, String description, String role, TreeSet<String> blocks) {}

    private record MCell(String statement, TreeSet<String> services, String severity, String rationale, String reference,
            String status, String confirmedBy) {
        MCell withStatus(String s, String by) { return new MCell(statement, services, severity, rationale, reference, s, by); }
    }

    private record Rev(Long value, boolean good) {}

    /** What the contract says a draft holds: zones, explicit cells, service sets, the version default. */
    private static final class Model {
        boolean draft;
        long rev;
        final Map<String, MZone> zones = new LinkedHashMap<>();
        final TreeMap<String, MCell> cells = new TreeMap<>();
        final TreeMap<String, TreeSet<String>> sets = new TreeMap<>();
        String defaultStatement = "DENY_ALL", defaultSeverity = "MEDIUM";
        boolean templateOrigin;

        void clear() {
            draft = false; rev = 0; zones.clear(); cells.clear(); sets.clear();
            defaultStatement = "DENY_ALL"; defaultSeverity = "MEDIUM"; templateOrigin = false;
        }

        List<String> endpoints() {
            List<String> out = new ArrayList<>(zones.keySet());
            out.add(U);
            return out;
        }

        TreeSet<String> expand(Set<String> services) {
            TreeSet<String> out = new TreeSet<>();
            for (String s : services) {
                if (s.startsWith("set:")) { TreeSet<String> set = sets.get(s.substring(4)); if (set != null) out.addAll(set); }
                else out.add(s);
            }
            return out;
        }

        String tuple(MCell c) { return c.statement() + "|" + expand(c.services()) + "|" + c.severity() + "|" + c.reference(); }

        String canon() {
            StringBuilder sb = new StringBuilder();
            sb.append("D:").append(defaultStatement).append('/').append(defaultSeverity).append(";T:").append(templateOrigin);
            TreeMap<String, String> z = new TreeMap<>();
            for (MZone m : zones.values()) z.put(m.alias(), zoneLine(m.alias(), m.name(), m.description(), m.role(), m.blocks()));
            sb.append("\nZ:").append(z.values());
            TreeMap<String, String> c = new TreeMap<>();
            cells.forEach((k, v) -> c.put(k, cellLine(k, v.statement(), v.services(), v.severity(), v.rationale(), v.reference(),
                    v.status(), v.confirmedBy(), "CONFIRMED".equals(v.status()) ? NOW : null)));
            sb.append("\nC:").append(c.values());
            sb.append("\nS:").append(sets);
            return sb.toString();
        }
    }

    private static String zoneLine(String alias, String name, String desc, String role, Set<String> blocks) {
        return alias + "|" + name + "|" + desc + "|" + role + "|" + new TreeSet<>(blocks);
    }

    private static String cellLine(String key, String stmt, Set<String> services, String severity, String rationale, String ref,
            String status, String by, String at) {
        return key + "|" + stmt + "|" + new TreeSet<>(services) + "|" + severity + "|" + rationale + "|" + ref + "|" + status + "|"
                + by + "|" + at;
    }

    // ---- independent reference rules (contract text, not the implementation)

    /** 3.1: a zone name is 1-64 characters, no control characters; UNASSIGNED is the built-in pseudo-zone (3.3). */
    private static boolean validName(String n) {
        return n != null && !n.isBlank() && n.length() <= 64 && n.equals(n.strip())
                && n.chars().noneMatch(Character::isISOControl) && !n.equalsIgnoreCase(U);
    }

    private static boolean in(List<String> values, String value) { return value != null && values.contains(value); }

    private static boolean validSetName(String n) { return n != null && n.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"); }

    /**
     * The role pairs of 6.1, read separately from the implementation. "Strict" is the narrow reading of ambiguous
     * phrases ("any role" excludes INTERNET_UNTRUSTED, "production roles" are the five named), "loose" the wide one; a
     * seeded pair must exist when the strict reading has a row, may exist when the loose reading has one, and takes the
     * statement and severity of one of the rows that match under the loose reading.
     */
    private static List<String> templateRows(String s, String d, boolean su, boolean du, boolean loose) {
        List<String> rows = new ArrayList<>();
        if (su && du) { rows.add("DENY_ALL/MEDIUM"); return rows; }
        boolean sNet = s.equals("INTERNET_UNTRUSTED"), dNet = d.equals("INTERNET_UNTRUSTED");
        Set<String> prod = new HashSet<>(List.of("DMZ", "USER", "APPLICATION", "DATABASE", "MANAGEMENT"));
        if (loose) { prod.addAll(List.of("PARTNER", "INTERNET_UNTRUSTED")); }
        if (sNet && d.equals("DMZ")) rows.add("ALLOW_LISTED/HIGH");
        if (sNet && !dNet && !d.equals("DMZ")) rows.add("DENY_ALL/CRITICAL");
        if (s.equals("DMZ") && d.equals("APPLICATION")) rows.add("ALLOW_LISTED/HIGH");
        if (s.equals("DMZ") && d.equals("DATABASE")) rows.add("DENY_ALL/CRITICAL");
        if (s.equals("USER") && d.equals("DATABASE")) rows.add("DENY_ALL/CRITICAL");
        if (s.equals("USER") && d.equals("MANAGEMENT")) rows.add("DENY_ALL/HIGH");
        if (s.equals("USER") && d.equals("APPLICATION")) rows.add("ALLOW_LISTED/MEDIUM");
        if (s.equals("APPLICATION") && d.equals("DATABASE")) rows.add("ALLOW_LISTED/HIGH");
        if (s.equals("MANAGEMENT") && (!dNet || loose)) rows.add("ALLOW_LISTED/MEDIUM");
        if (d.equals("MANAGEMENT") && !s.equals("MANAGEMENT") && (!sNet || loose)) rows.add("DENY_ALL/HIGH");
        if (s.equals("PARTNER") && !d.equals("DMZ") && (!dNet || loose)) rows.add("DENY_ALL/CRITICAL");
        if (s.equals("NON_PRODUCTION") && !d.equals("NON_PRODUCTION") && prod.contains(d)) rows.add("DENY_ALL/HIGH");
        if (d.equals("NON_PRODUCTION") && !s.equals("NON_PRODUCTION") && prod.contains(s)) rows.add("DENY_ALL/HIGH");
        if (s.equals(d) && !su && !du) rows.add("ALLOW_ANY/LOW");
        if (!sNet && dNet) rows.add("ALLOW_LISTED/MEDIUM");
        return rows;
    }

    private static String sha256Hex(String text) {
        try {
            return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private static ZoneMatrixService.Principals principals() {
        return new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return COMPLIANCE.contains(actor); }
            @Override public boolean isRoot(String actor) { return ROOT.equals(actor); }
        };
    }

    // ================================================================ one sequence

    private static final class Run {
        final Random rnd;
        final Tally tally;
        final String ctx;
        final Memory store = new Memory();
        final ZoneMatrixService service = new ZoneMatrixService(store, principals(), MAPPER, CLOCK);
        final Model model = new Model();
        final Map<String, String> aliasById = new HashMap<>();
        final Map<String, String> idByAlias = new HashMap<>();
        final List<String> draftIds = new ArrayList<>();
        final Map<String, List<String>> expectedKinds = new HashMap<>();
        final Map<String, String> canonToSha = new HashMap<>(), shaToCanon = new HashMap<>();
        final Map<String, List<String[]>> seenHashes = new HashMap<>();
        int zoneCounter, nameCounter, textCounter, acceptedConfirmations;
        String currentDraftId;

        Run(Random rnd, Tally tally, String ctx) { this.rnd = rnd; this.tally = tally; this.ctx = ctx; }

        // ---- small helpers

        <T> T pick(List<T> l) { return l.get(rnd.nextInt(l.size())); }
        boolean chance(int pct) { return rnd.nextInt(100) < pct; }
        String actor() { return pick(List.of("security-1", "security-2", "compliance-1", "compliance-2")); }
        String id(String alias) { return alias.equals(U) ? U : idByAlias.get(alias); }
        String alias(String id) { return id.equals(U) ? U : aliasById.getOrDefault(id, "?" + id); }

        String recase(String s) {
            StringBuilder sb = new StringBuilder();
            for (char c : s.toCharArray()) sb.append(chance(50) ? Character.toUpperCase(c) : Character.toLowerCase(c));
            return sb.toString();
        }

        AssertionError fail(String what, String message) { return new AssertionError(ctx + " step=" + tally.steps + " op=" + what + ": " + message); }

        // ---- the sequence

        void sequence(int operations) {
            for (int i = 0; i < operations; i++) { step(); tally.steps++; }
            finish();
        }

        Kind pickKind() {
            int[] w = new int[Kind.values().length];
            Arrays.setAll(w, i -> switch (Kind.values()[i]) {
                case CREATE_ZONE -> model.zones.size() < 2 ? 34 : model.zones.size() >= 7 ? 2 : 13;
                case UPDATE_ZONE -> 8;
                case DELETE_ZONE -> model.zones.size() > 5 ? 9 : 5;
                case SET_CELL -> 24;
                case CLEAR_CELL -> 6;
                case SET_DEFAULT -> 6;
                case SAVE_SET -> model.sets.size() < 2 ? 18 : 10;
                case DELETE_SET -> 7;
                case IMPORT_TEMPLATE -> model.zones.size() >= 6 ? 3 : 5;
                case CONFIRM -> 15;
                case DISCARD -> 4;
            });
            int total = Arrays.stream(w).sum(), roll = rnd.nextInt(total);
            for (int i = 0; i < w.length; i++) { roll -= w[i]; if (roll < 0) return Kind.values()[i]; }
            throw new IllegalStateException();
        }

        Rev pickRev() {
            int roll = rnd.nextInt(100);
            if (model.draft) {
                if (roll < 74) return new Rev(model.rev, true);
                if (roll < 85) return new Rev(null, false);
                long[] options = {model.rev - 1, model.rev + 1, model.rev + 2, 1};
                return new Rev(options[rnd.nextInt(options.length)], false);
            }
            if (roll < 88) return new Rev(null, true);
            return new Rev((long) (1 + rnd.nextInt(4)), false);
        }

        void step() {
            switch (pickKind()) {
                case CREATE_ZONE -> createZone();
                case UPDATE_ZONE -> updateZone();
                case DELETE_ZONE -> deleteZone();
                case SET_CELL -> setCell();
                case CLEAR_CELL -> clearCell();
                case SET_DEFAULT -> setDefault();
                case SAVE_SET -> saveSet();
                case DELETE_SET -> deleteSet();
                case IMPORT_TEMPLATE -> importTemplate();
                case CONFIRM -> confirm();
                case DISCARD -> discard();
            }
        }

        // ---- zones

        private static final class ZoneSpec {
            ZoneInput input;
            final Set<String> codes = new TreeSet<>();
            String name, description, role;
            final TreeSet<String> blocks = new TreeSet<>();
        }

        ZoneSpec zoneSpec(MZone self) {
            ZoneSpec spec = new ZoneSpec();
            Set<String> otherNames = new HashSet<>(), otherBlocks = new HashSet<>();
            for (MZone z : model.zones.values()) if (z != self) { otherNames.add(z.name().toLowerCase(Locale.ROOT)); otherBlocks.addAll(z.blocks()); }
            // name
            String name;
            int roll = rnd.nextInt(100);
            if (self != null && roll < 22) name = chance(50) ? self.name() : recase(self.name());
            else if (roll < 30 && !otherNames.isEmpty()) name = recase(pick(new ArrayList<>(model.zones.values())).name());
            else if (roll < 33) name = pick(Arrays.asList("", "   ", " lead", "trail ", "tab\there", null));
            else if (roll < 36) name = pick(List.of(U, "Unassigned", "unassigned"));
            else if (roll < 38) name = "N".repeat(65);
            else if (roll < 42) name = ("FW-" + (++nameCounter) + "-").concat("Z".repeat(64)).substring(0, 64);
            else name = recase("Zone-" + (++nameCounter));
            spec.name = name;
            if (!validName(name)) spec.codes.add("INVALID_ZONE_NAME");
            else if (otherNames.contains(name.toLowerCase(Locale.ROOT))) spec.codes.add("ZONE_NAME_DUPLICATE");
            // description
            String desc = null;
            roll = rnd.nextInt(100);
            if (roll < 4) { desc = "a\tb"; spec.codes.add("INVALID_DESCRIPTION"); }
            else if (roll < 7) { desc = "d".repeat(501); spec.codes.add("INVALID_DESCRIPTION"); }
            else if (roll < 17) desc = "line one\nline two";
            else if (roll < 50) desc = "synthetic zone " + (++textCounter);
            spec.description = desc == null ? "" : desc;
            // role
            String role = null;
            roll = rnd.nextInt(100);
            if (roll < 4) { role = pick(List.of("BOGUS", "dmz")); spec.codes.add("INVALID_ROLE"); }
            else if (roll < 8) role = chance(50) ? "" : "  ";
            else if (roll < 55) role = pick(ROLES);
            spec.role = role == null || role.isBlank() ? null : role;
            // blocks
            List<String> free = new ArrayList<>(BLOCK_POOL);
            free.removeAll(otherBlocks);
            for (MZone z : model.zones.values()) if (z != self) free.removeAll(z.blocks());
            Collections.shuffle(free, rnd);
            List<String> texts = new ArrayList<>();
            int count = Math.min(free.size(), rnd.nextInt(4));
            for (int i = 0; i < count; i++) {
                String block = free.get(i);
                spec.blocks.add(block);
                texts.add(chance(5) ? "  " + block + " " : block);
            }
            roll = rnd.nextInt(100);
            if (roll < 8 && !otherBlocks.isEmpty()) {
                texts.add(pick(new ArrayList<>(new TreeSet<>(otherBlocks))));
                spec.codes.add("ZONE_BLOCK_DUPLICATE");
            } else if (roll < 16) {
                texts.add(pick(List.of("192.0.2.7/24", "bad", "2001:db8::1/48", "192.0.2.0/33", "", "192.0.2.0", "192.0.2.0/24/1")));
                spec.codes.add("INVALID_BLOCKS");
            }
            Collections.shuffle(texts, rnd);
            spec.input = new ZoneInput(name, desc, role, texts);
            return spec;
        }

        void createZone() {
            Rev rev = pickRev();
            String actor = actor();
            ZoneSpec spec = zoneSpec(null);
            String what = "createZone(" + spec.name + ")";
            exec(Kind.CREATE_ZONE, what, actor, rev, spec.codes, () -> service.createZone(actor, rev.value(), spec.input), "ZONE_CREATE",
                    result -> {
                        String id = (String) result.get("zone_id");
                        assertNotNull(id, ctx);
                        String alias = "z" + (++zoneCounter);
                        aliasById.put(id, alias); idByAlias.put(alias, id);
                        model.zones.put(alias, new MZone(alias, id, spec.name, spec.description, spec.role, spec.blocks));
                    });
        }

        void updateZone() {
            Rev rev = pickRev();
            String actor = actor();
            MZone target = model.zones.isEmpty() || chance(12) ? null : pick(new ArrayList<>(model.zones.values()));
            ZoneSpec spec = zoneSpec(target);
            String zoneId = target == null ? UUID.randomUUID().toString() : target.id();
            Set<String> codes = target == null ? Set.of("ZONE_NOT_FOUND") : spec.codes;
            exec(Kind.UPDATE_ZONE, "updateZone(" + (target == null ? "unknown" : target.alias()) + ")", actor, rev, codes,
                    () -> service.updateZone(actor, rev.value(), zoneId, spec.input), "ZONE_UPDATE", result -> {
                        assertEquals(zoneId, result.get("zone_id"), ctx);
                        // a rename keeps the zone id, hence its cells and confirmations; a change of role sets that zone's CONFIRMED
                        // references back to PROPOSED (3.4 "References", reading sheet Z-02)
                        int expectedReset = 0;
                        if (!Objects.equals(target.role(), spec.role)) {
                            for (var e : model.cells.entrySet()) {
                                String k = e.getKey();
                                boolean touches = k.startsWith(target.alias() + "->") || k.endsWith("->" + target.alias());
                                if (touches && e.getValue().status().equals("CONFIRMED")) {
                                    e.setValue(e.getValue().withStatus("PROPOSED", null));
                                    tally.resets++;
                                    expectedReset++;
                                }
                            }
                        }
                        assertEquals(expectedReset, ((Number) result.get("references_reset")).intValue(), ctx);
                        model.zones.put(target.alias(), new MZone(target.alias(), target.id(), spec.name, spec.description, spec.role, spec.blocks));
                    });
        }

        void deleteZone() {
            Rev rev = pickRev();
            String actor = actor();
            MZone target = model.zones.isEmpty() || chance(12) ? null : pick(new ArrayList<>(model.zones.values()));
            String zoneId = target == null ? UUID.randomUUID().toString() : target.id();
            exec(Kind.DELETE_ZONE, "deleteZone(" + (target == null ? "unknown" : target.alias()) + ")", actor, rev,
                    target == null ? Set.of("ZONE_NOT_FOUND") : Set.of(), () -> service.deleteZone(actor, rev.value(), zoneId), "ZONE_DELETE",
                    result -> {
                        assertEquals(zoneId, result.get("zone_id"), ctx);
                        model.zones.remove(target.alias());
                        // Contract 3.1: deleting a zone drops its explicit cells without refusal and reports the counts.
                        int dropped = 0, droppedConfirmed = 0;
                        var it = model.cells.entrySet().iterator();
                        while (it.hasNext()) {
                            var e = it.next();
                            String k = e.getKey();
                            if (k.startsWith(target.alias() + "->") || k.endsWith("->" + target.alias())) {
                                dropped++;
                                if ("CONFIRMED".equals(e.getValue().status())) droppedConfirmed++;
                                it.remove();
                            }
                        }
                        assertEquals(dropped, result.get("dropped_cells"), ctx);
                        assertEquals(droppedConfirmed, result.get("dropped_confirmed_cells"), ctx);
                        tally.cascadedCells += dropped;
                    });
        }

        // ---- cells

        /** A random service list: valid canonical entries, now and then a set reference, a ghost set or a refused entry. */
        List<String> services(Set<String> chosen, Set<String> codes) {
            List<String> in = new ArrayList<>();
            int n = rnd.nextInt(4);
            for (int i = 0; i < n; i++) {
                String e = pick(VALID_ENTRIES);
                chosen.add(e);
                in.add(chance(5) ? " " + e + " " : e);
            }
            if (!model.sets.isEmpty() && chance(75)) {
                String ref = "set:" + pick(new ArrayList<>(model.sets.keySet()));
                chosen.add(ref);
                in.add(ref);
            }
            if (chance(4)) { in.add("set:ghost"); chosen.add("set:ghost"); }
            if (chance(5)) { in.add(pick(INVALID_ENTRIES)); codes.add("INVALID_SERVICES"); }
            Collections.shuffle(in, rnd);
            return in;
        }

        void setCell() {
            Rev rev = pickRev();
            String actor = actor();
            Set<String> codes = new TreeSet<>();
            List<String> eps = model.endpoints();
            String baseKey = null, source, destination;
            if (!model.cells.isEmpty() && chance(58)) {
                List<String> keys = new ArrayList<>(model.cells.keySet());
                List<String> confirmed = keys.stream().filter(k -> model.cells.get(k).status().equals("CONFIRMED")).toList();
                baseKey = !confirmed.isEmpty() && chance(60) ? pick(confirmed) : pick(keys);
                source = baseKey.substring(0, baseKey.indexOf("->")); destination = baseKey.substring(baseKey.indexOf("->") + 2);
            } else { source = pick(eps); destination = pick(eps); }
            final MCell base = baseKey == null ? null : model.cells.get(baseKey);
            final MCell old = model.cells.get(source + "->" + destination);

            String statement, severity, rationale, reference;
            Set<String> chosen = new TreeSet<>();
            List<String> servicesIn = new ArrayList<>();
            if (base != null) {
                statement = base.statement(); severity = base.severity(); rationale = base.rationale(); reference = base.reference();
                chosen.addAll(base.services()); servicesIn.addAll(base.services());
                int v = rnd.nextInt(100);
                if (v < 40) { /* the very same cell */ }
                else if (v < 46) { Collections.reverse(servicesIn); servicesIn.addAll(base.services()); }   // same set, other order, duplicates
                else if (v < 52) rationale = rationale == null ? "synthetic rationale " + (++textCounter) : chance(50) ? null : rationale + " v2";
                else if (v < 60) { statement = pick(STATEMENTS.stream().filter(s -> !s.equals(base.statement())).toList()); chosen.clear(); servicesIn.clear(); }
                else if (v < 68) { chosen.clear(); servicesIn = services(chosen, codes); statement = "ALLOW_LISTED"; }
                else if (v < 78) severity = pick(SEVERITIES.stream().filter(s -> !s.equals(base.severity())).toList());
                else if (v < 92) reference = reference.isEmpty() ? "REF-SYN-" + (1 + rnd.nextInt(2)) : reference + "-b";
                else reference = pick(Arrays.asList("", "   ", null));
            } else {
                statement = pick(List.of("ALLOW_LISTED", "ALLOW_LISTED", "DENY_ALL", "DENY_ALL", "ALLOW_ANY"));
                severity = pick(SEVERITIES);
                rationale = chance(25) ? "synthetic rationale " + (++textCounter) : pick(Arrays.asList(null, "", "  "));
                reference = chance(60) ? "REF-SYN-" + (1 + rnd.nextInt(2)) : pick(Arrays.asList(null, "", "   "));
                if (statement.equals("ALLOW_LISTED")) servicesIn = services(chosen, codes);
            }
            // value defects
            String srcIn = id(source), dstIn = id(destination);
            int d = rnd.nextInt(100);
            if (d < 3) { srcIn = null; codes.add("INVALID_CELL"); }
            else if (d < 7) { dstIn = UUID.randomUUID().toString(); codes.add("CELL_ZONE_NOT_FOUND"); }
            else if (d < 11) { statement = pick(Arrays.asList("PERMIT", null, "allow_listed")); codes.add("INVALID_STATEMENT"); }
            else if (d < 15) { severity = pick(Arrays.asList("SEVERE", null, "low")); codes.add("INVALID_SEVERITY"); }
            else if (d < 18) { rationale = "bad\u0001note"; codes.add("INVALID_RATIONALE"); }
            else if (d < 20) { rationale = "r".repeat(2001); codes.add("INVALID_RATIONALE"); }
            else if (d < 23) { reference = "bad\u0001ref"; codes.add("INVALID_REFERENCE"); }
            else if (d < 27 && in(STATEMENTS, statement) && !statement.equals("ALLOW_LISTED")) { servicesIn.add("tcp/22"); chosen.add("tcp/22"); }
            // services only belong to an ALLOW_LISTED cell (4.1); a set reference must name a set of this draft (4.2)
            if (in(STATEMENTS, statement) && !statement.equals("ALLOW_LISTED") && !chosen.isEmpty()) codes.add("SERVICES_NOT_ALLOWED");
            for (String e : chosen) if (e.startsWith("set:") && !model.sets.containsKey(e.substring(4))) codes.add("SERVICE_SET_NOT_FOUND");

            // the model's verdict on what is stored when the edit is accepted
            String refText = reference == null ? "" : reference.strip();
            String ratText = rationale == null || rationale.isBlank() ? null : rationale.strip();
            TreeSet<String> stored = new TreeSet<>();
            for (String e : chosen) stored.add(e);
            MCell next = new MCell(statement, stored, severity, ratText, refText, "PROPOSED", null);
            boolean keep = old != null && old.status().equals("CONFIRMED") && old.statement().equals(statement)
                    && old.services().equals(stored) && old.severity().equals(severity) && old.reference().equals(refText);
            MCell outcome = refText.isEmpty() ? next.withStatus("EMPTY", null) : keep ? next.withStatus("CONFIRMED", old.confirmedBy()) : next;
            String srcCall = srcIn, dstCall = dstIn, stmtCall = statement, sevCall = severity, ratCall = rationale, refCall = reference;
            List<String> servicesCall = servicesIn;
            String key = source + "->" + destination;
            exec(Kind.SET_CELL, "setCell(" + key + ", " + statement + ")", actor, rev, codes,
                    () -> service.setCell(actor, rev.value(), new CellInput(srcCall, dstCall, stmtCall, servicesCall, sevCall, ratCall, refCall)),
                    "CELL_SET", result -> {
                        if (old != null && old.status().equals("CONFIRMED")) {
                            if (outcome.status().equals("CONFIRMED")) tally.keeps++;
                            else if (outcome.status().equals("PROPOSED")) tally.resets++;
                            else tally.emptied++;
                        }
                        model.cells.put(key, outcome);
                    });
        }

        void clearCell() {
            Rev rev = pickRev();
            String actor = actor();
            String source, destination;
            if (!model.cells.isEmpty() && chance(72)) {
                String key = pick(new ArrayList<>(model.cells.keySet()));
                source = key.substring(0, key.indexOf("->")); destination = key.substring(key.indexOf("->") + 2);
            } else if (chance(80)) { source = pick(model.endpoints()); destination = pick(model.endpoints()); }
            else { source = UUID.randomUUID().toString(); destination = U; }
            String key = source + "->" + destination;
            boolean exists = model.cells.containsKey(key);
            String src = source.equals(U) || idByAlias.containsKey(source) ? id(source) : source;
            String dst = id(destination);
            exec(Kind.CLEAR_CELL, "clearCell(" + key + ")", actor, rev, exists ? Set.of() : Set.of("CELL_NOT_FOUND"),
                    () -> service.clearCell(actor, rev.value(), src, dst), "CELL_CLEAR", result -> model.cells.remove(key));
        }

        void setDefault() {
            Rev rev = pickRev();
            String actor = actor();
            Set<String> codes = new TreeSet<>();
            String statement = pick(Arrays.asList("DENY_ALL", "ALLOW_LISTED", "DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY", "ALLOW_ANY", "PERMIT", null, "allow_listed"));
            String severity = chance(90) ? pick(SEVERITIES) : pick(Arrays.asList("SEVERE", null, "low"));
            if (!"DENY_ALL".equals(statement) && !"ALLOW_LISTED".equals(statement)) codes.add("INVALID_DEFAULT");
            if (!in(SEVERITIES, severity)) codes.add("INVALID_SEVERITY");
            exec(Kind.SET_DEFAULT, "setDefault(" + statement + ", " + severity + ")", actor, rev, codes,
                    () -> service.setDefault(actor, rev.value(), statement, severity), "DEFAULT_SET", result -> {
                        model.defaultStatement = statement; model.defaultSeverity = severity;
                    });
            if ("ALLOW_ANY".equals(statement)) tally.defaultAllowAnyRefusals++;
        }

        // ---- service sets

        void saveSet() {
            Rev rev = pickRev();
            String actor = actor();
            Set<String> codes = new TreeSet<>();
            String name;
            int roll = rnd.nextInt(100);
            if (!model.sets.isEmpty() && roll < 52) name = pick(new ArrayList<>(model.sets.keySet()));
            else if (!model.sets.isEmpty() && roll < 60) name = recase(pick(new ArrayList<>(model.sets.keySet())));
            else if (roll < 66) name = pick(Arrays.asList("", "bad name", "-x", "x".repeat(65), null));
            else name = pick(SET_NAMES);
            if (!validSetName(name)) codes.add("INVALID_SERVICE_SET");
            else {
                for (String existing : model.sets.keySet())
                    if (existing.equalsIgnoreCase(name) && !existing.equals(name)) codes.add("SERVICE_SET_DUPLICATE");
            }
            List<String> in = new ArrayList<>();
            TreeSet<String> entries = new TreeSet<>();
            TreeSet<String> existingEntries = name != null ? model.sets.get(name) : null;
            if (existingEntries != null && chance(35)) { in.addAll(existingEntries); Collections.reverse(in); in.addAll(existingEntries); entries.addAll(existingEntries); }
            else {
                int n = chance(6) ? 0 : 1 + rnd.nextInt(3);
                for (int i = 0; i < n; i++) { String e = pick(VALID_ENTRIES); in.add(e); entries.add(e); }
                if (n == 0) codes.add("INVALID_SERVICE_SET");
            }
            if (chance(5)) { in.add(pick(INVALID_ENTRIES)); codes.add("INVALID_SERVICES"); }
            else if (chance(4)) { in.add("set:web"); entries.add("set:web"); codes.add("INVALID_SERVICE_SET"); }
            Collections.shuffle(in, rnd);
            String finalName = name;
            exec(Kind.SAVE_SET, "saveServiceSet(" + name + ")", actor, rev, codes, () -> service.saveServiceSet(actor, rev.value(), finalName, in),
                    "SERVICE_SET_SAVE", result -> {
                        boolean changed = existingEntries != null && !existingEntries.equals(entries);
                        model.sets.put(finalName, entries);
                        if (changed) {
                            for (var e : model.cells.entrySet()) {
                                MCell c = e.getValue();
                                if (c.services().contains("set:" + finalName) && c.status().equals("CONFIRMED")) {
                                    e.setValue(c.withStatus("PROPOSED", null));
                                    tally.resets++;
                                }
                            }
                        }
                    });
        }

        void deleteSet() {
            Rev rev = pickRev();
            String actor = actor();
            Set<String> codes = new TreeSet<>();
            String name;
            List<String> used = model.sets.keySet().stream().filter(n -> model.cells.values().stream().anyMatch(c -> c.services().contains("set:" + n))).toList();
            int roll = rnd.nextInt(100);
            if (!used.isEmpty() && roll < 75) name = pick(used);
            else if (!model.sets.isEmpty() && roll < 85) name = pick(new ArrayList<>(model.sets.keySet()));
            else if (!model.sets.isEmpty() && roll < 92) name = recase(pick(new ArrayList<>(model.sets.keySet())));
            else name = pick(Arrays.asList("ghost", "", null));
            if (name == null || !model.sets.containsKey(name)) codes.add("SERVICE_SET_NOT_FOUND");
            else if (used.contains(name)) codes.add("SERVICE_SET_IN_USE");
            String finalName = name;
            exec(Kind.DELETE_SET, "deleteServiceSet(" + name + ")", actor, rev, codes, () -> service.deleteServiceSet(actor, rev.value(), finalName),
                    "SERVICE_SET_DELETE", result -> model.sets.remove(finalName));
        }

        // ---- template

        void importTemplate() {
            Rev rev = pickRev();
            String actor = actor();
            boolean replace = chance(45);
            Set<String> codes = !model.cells.isEmpty() && !replace ? Set.of("TEMPLATE_REPLACES_CELLS") : Set.of();
            exec(Kind.IMPORT_TEMPLATE, "importTemplate(replace=" + replace + ")", actor, rev, codes,
                    () -> service.importTemplate(actor, rev.value(), replace), "TEMPLATE_IMPORT", result -> adoptTemplate());
        }

        /** Checks the seeded cells against the 6.1 reference, then lets the model hold them. */
        void adoptTemplate() {
            JsonNode root = storedRoot();
            JsonNode matrix = root.path("matrix");
            assertTrue(matrix.path("template_origin").isObject(), ctx + ": the import records its template origin");
            Map<String, MCell> seeded = new TreeMap<>();
            for (JsonNode c : matrix.path("cells")) {
                String key = alias(c.path("source").asText()) + "->" + alias(c.path("destination").asText());
                assertEquals("EMPTY", c.path("reference_status").asText(), ctx + ": " + key);
                assertEquals("", c.path("regulation_reference").asText(), ctx + ": " + key);
                assertTrue(c.path("confirmed_by").isNull() && c.path("confirmed_at").isNull(), ctx + ": " + key);
                assertTrue(c.path("rationale").isNull() && c.path("services").size() == 0, ctx + ": " + key);
                seeded.put(key, new MCell(c.path("statement").asText(), new TreeSet<>(), c.path("severity").asText(), null, "", "EMPTY", null));
            }
            for (String s : model.endpoints())
                for (String d : model.endpoints()) {
                    boolean su = s.equals(U), du = d.equals(U);
                    String sr = su ? "INTERNET_UNTRUSTED" : model.zones.get(s).role(), dr = du ? "INTERNET_UNTRUSTED" : model.zones.get(d).role();
                    String key = s + "->" + d;
                    if (sr == null || dr == null) { assertFalse(seeded.containsKey(key), ctx + ": a zone without a role stays on the default: " + key); continue; }
                    List<String> strict = templateRows(sr, dr, su, du, false), loose = templateRows(sr, dr, su, du, true);
                    MCell cell = seeded.get(key);
                    if (!strict.isEmpty()) assertNotNull(cell, ctx + ": the template has a row for " + key + " " + sr + "->" + dr);
                    if (loose.isEmpty()) assertNull(cell, ctx + ": no template row for " + key + " " + sr + "->" + dr);
                    if (cell != null) assertTrue(loose.contains(cell.statement() + "/" + cell.severity()),
                            ctx + ": " + key + " " + sr + "->" + dr + " seeded " + cell.statement() + "/" + cell.severity() + " rows " + loose);
                    if (cell != null && su && du) assertEquals("DENY_ALL", cell.statement(), ctx + ": UNASSIGNED to UNASSIGNED is never the diagonal ALLOW_ANY");
                }
            model.cells.clear();
            model.cells.putAll(seeded);
            model.templateOrigin = true;
            // contract silent (OBSERVED_): the import also sets the version default to the template's "any other pair" row
            model.defaultStatement = "DENY_ALL"; model.defaultSeverity = "MEDIUM";
        }

        // ---- reference confirmation

        void confirm() {
            Rev rev = pickRev();
            Set<String> codes = new TreeSet<>();
            String actor;
            boolean replayViewer = false;
            int roll = rnd.nextInt(100);
            if (roll < 72) actor = pick(List.of("compliance-1", "compliance-2"));
            else if (roll < 84) actor = pick(List.of("security-1", "security-2"));
            else if (roll < 92) actor = ROOT;
            else { actor = "compliance-1"; replayViewer = true; }
            boolean allowed = COMPLIANCE.contains(actor) && !replayViewer;
            if (!allowed) codes.add("COMPLIANCE_ROLE_REQUIRED");
            String source, destination;
            if (!model.cells.isEmpty() && chance(80)) {
                List<String> keys = new ArrayList<>(model.cells.keySet());
                List<String> proposed = keys.stream().filter(k -> model.cells.get(k).status().equals("PROPOSED")).toList();
                String key = !proposed.isEmpty() && chance(65) ? pick(proposed) : pick(keys);
                source = key.substring(0, key.indexOf("->")); destination = key.substring(key.indexOf("->") + 2);
            } else { source = pick(model.endpoints()); destination = pick(model.endpoints()); }
            String key = source + "->" + destination;
            MCell cell = model.cells.get(key);
            String srcIn = id(source), dstIn = id(destination), hash;
            boolean hashMatches;
            int h = rnd.nextInt(100);
            List<String[]> seen = seenHashes.getOrDefault(key, List.of());
            if (cell != null && model.draft && h < 62) {
                hash = currentHash(source, destination);
                hashMatches = true;
                seenHashes.computeIfAbsent(key, k -> new ArrayList<>()).add(new String[]{hash, model.tuple(cell)});
            } else if (cell != null && !seen.isEmpty() && h < 82) {
                String[] old = pick(seen);
                hash = old[0];
                hashMatches = old[1].equals(model.tuple(cell));
            } else { hash = sha256Hex("not a cell " + rnd.nextInt()); hashMatches = false; }
            int d = rnd.nextInt(100);
            if (d < 2) { srcIn = null; codes.add("INVALID_CONFIRMATION"); }
            else if (d < 4) { hash = null; codes.add("INVALID_CONFIRMATION"); }
            else if (d < 7) { dstIn = UUID.randomUUID().toString(); cell = null; }
            if (allowed && !codes.contains("INVALID_CONFIRMATION")) {
                if (cell == null) codes.add("CELL_NOT_FOUND");
                else if (!hashMatches) codes.add("REQUEST_CHANGED");   // the hash is read before the status
                else if (cell.status().equals("EMPTY")) codes.add("REFERENCE_EMPTY");
                else if (cell.status().equals("CONFIRMED")) codes.add("ALREADY_CONFIRMED");
                if (cell != null && !hashMatches && cell.status().equals("EMPTY")) codes.add("REFERENCE_EMPTY");
                if (cell != null && !hashMatches && cell.status().equals("CONFIRMED")) codes.add("ALREADY_CONFIRMED");
            }
            String srcCall = srcIn, dstCall = dstIn, hashCall = hash, actorCall = actor;
            boolean rv = replayViewer;
            exec(Kind.CONFIRM, "confirmReference(" + actor + (rv ? ", replayViewer" : "") + ", " + key + ")", actor, rev, codes,
                    () -> service.confirmReference(actorCall, rv, rev.value(), srcCall, dstCall, hashCall), "REFERENCE_CONFIRM", result -> {
                        MCell c = model.cells.get(key);
                        model.cells.put(key, c.withStatus("CONFIRMED", actorCall));
                        acceptedConfirmations++;
                        String[] row = store.confirmations.get(store.confirmations.size() - 1);
                        assertEquals(List.of(currentDraftId, Long.toString(model.rev), id(source), id(destination), hashCall, actorCall),
                                Arrays.asList(row), ctx + ": the confirmation row");
                    });
        }

        String currentHash(String source, String destination) {
            ZoneMatrixContent content = ZoneMatrixContent.parse(store.draft().orElseThrow().content(), MAPPER);
            return content.cellSha256(content.matrix().cell(id(source), id(destination)).orElseThrow());
        }

        // ---- discard

        void discard() {
            String actor = actor();
            Rev rev = pickRev();
            long revision = rev.value() == null ? model.rev + 7 : rev.value();
            boolean good = model.draft && revision == model.rev;
            Set<String> codes = !model.draft ? Set.of("NO_DRAFT") : good ? Set.of() : Set.of("REQUEST_CHANGED");
            Rev seen = new Rev(revision, good);
            Snap before = snap();
            String what = "discardDraft(" + revision + ")";
            Map<String, Object> result = null;
            Refused refused = null;
            try { result = service.discardDraft(actor, revision); }
            catch (Refused e) { refused = e; }
            catch (RuntimeException e) { throw fail(what, "unexpected " + e); }
            tally.byKind.get(Kind.DISCARD)[refused == null ? 0 : 1]++;
            if (codes.isEmpty()) {
                if (refused != null) throw fail(what, "refused " + refused.code + " but a correct revision discards");
                assertEquals(currentDraftId, result.get("discarded"), ctx);
                expectedKinds.get(currentDraftId).add("DRAFT_DISCARD");
                assertTrue(store.draft().isEmpty(), ctx + ": no draft is left");
                assertEquals("DISCARDED", store.rows.get(currentDraftId).state(), ctx);
                assertEquals(before.revisions + 1, store.revisions.size(), ctx + ": the history keeps every row and adds the discard");
                assertEquals(before.confirmations, store.confirmations.size(), ctx);
                String[] last = store.revisions.get(store.revisions.size() - 1);
                assertEquals(List.of(currentDraftId, actor, "DRAFT_DISCARD", Long.toString(model.rev + 1)), Arrays.asList(last), ctx);
                assertEquals(before.rows.stream().filter(r -> !r.startsWith(currentDraftId)).toList(),
                        snap().rows.stream().filter(r -> !r.startsWith(currentDraftId)).toList(), ctx + ": other versions untouched");
                model.clear();
                currentDraftId = null;
            } else {
                refused(what, refused, codes, Set.of(), seen, before);
            }
            checkStoreAgainstModel(what);
        }

        // ---- the common edit step

        record Snap(List<String> rows, int revisions, int confirmations, int access) {}

        Snap snap() {
            return new Snap(store.rows.values().stream().map(v -> v.versionId() + "|" + v.state() + "|" + v.revision() + "|" + v.contentSha256()
                    + "|" + v.content()).toList(), store.revisions.size(), store.confirmations.size(), store.access.size());
        }

        void exec(Kind kind, String what, String actor, Rev rev, Set<String> defectCodes, Supplier<Map<String, Object>> call, String changeKind,
                Consumer<Map<String, Object>> apply) {
            Set<String> allowed = new TreeSet<>(defectCodes);
            if (!rev.good()) allowed.add("REQUEST_CHANGED");
            Snap before = snap();
            Map<String, Object> result = null;
            Refused refused = null;
            try { result = call.get(); }
            catch (Refused e) { refused = e; }
            catch (RuntimeException e) { throw fail(what, "unexpected " + e); }
            tally.byKind.get(kind)[refused == null ? 0 : 1]++;
            if (allowed.isEmpty()) {
                if (refused != null) throw fail(what, "refused " + refused.code + " " + refused.details + " but the model accepts");
                accepted(what, actor, changeKind, result, apply);
            } else {
                if (refused == null) throw fail(what, "accepted but the model refuses " + allowed);
                refused(what, refused, allowed, defectCodes, rev, before);
            }
            checkStoreAgainstModel(what);
        }

        void refused(String what, Refused refused, Set<String> allowed, Set<String> defects, Rev rev, Snap before) {
            if (!allowed.contains(refused.code)) throw fail(what, "refused with " + refused.code + ", the model allows " + allowed);
            tally.refusalCodes.merge(refused.code, 1, Integer::sum);
            if (refused.code.equals("REQUEST_CHANGED") && !rev.good() && !defects.contains("REQUEST_CHANGED")) {
                if (rev.value() == null) tally.missingRevisionRefusals++; else tally.staleRefusals++;
            }
            if (refused.code.equals("SERVICE_SET_IN_USE")) tally.inUse++;
            if (refused.code.equals("TEMPLATE_REPLACES_CELLS")) tally.replaces++;
            assertEquals(before, snap(), ctx + " " + what + ": a refused edit changes nothing (revision, content, hash, history, confirmations)");
            assertEquals(model.draft, store.draft().isPresent(), ctx + " " + what + ": a refused first edit leaves no draft behind");
            assertFalse(refused.getMessage() == null, ctx);
        }

        void accepted(String what, String actor, String changeKind, Map<String, Object> result, Consumer<Map<String, Object>> apply) {
            boolean first = !model.draft;
            long expected = first ? 2 : model.rev + 1;
            assertEquals(expected, ((Number) result.get("revision")).longValue(), ctx + " " + what + ": +1 per accepted edit, the first draft edit is revision 2");
            String draftId = (String) result.get("version_id");
            if (first) {
                assertFalse(draftIds.contains(draftId), ctx + ": a new draft is a new version");
                draftIds.add(draftId);
                expectedKinds.put(draftId, new ArrayList<>(List.of("DRAFT_CREATE")));
                currentDraftId = draftId;
                model.draft = true;
            } else assertEquals(currentDraftId, draftId, ctx + " " + what);
            expectedKinds.get(draftId).add(changeKind);
            model.rev = expected;
            apply.accept(result);
            var v = store.draft().orElseThrow(() -> fail(what, "no stored draft after an accepted edit"));
            assertEquals(draftId, v.versionId(), ctx);
            assertEquals(expected, v.revision(), ctx);
            assertEquals(result.get("content_sha256"), v.contentSha256(), ctx + " " + what + ": the edit returns the hash of the stored draft");
            assertEquals(sha256Hex(v.content()), v.contentSha256(), ctx + " " + what + ": the hash is the SHA-256 of the stored canonical content");
            String[] last = store.revisions.get(store.revisions.size() - 1);
            assertEquals(List.of(draftId, actor, changeKind, Long.toString(expected)), Arrays.asList(last), ctx + " " + what + ": the history row");
            if (first) {
                String[] created = store.revisions.get(store.revisions.size() - 2);
                assertEquals(List.of(draftId, actor, "DRAFT_CREATE", "1"), Arrays.asList(created), ctx + " " + what + ": the creation row");
            }
            assertEquals(acceptedConfirmations, store.confirmations.size(), ctx);
        }

        JsonNode storedRoot() {
            try { return MAPPER.readTree(store.draft().orElseThrow().content()); }
            catch (java.io.IOException e) { throw new IllegalStateException(e); }
        }

        /** After every step: draft presence and revision, and for a draft the stored content equals the model. */
        void checkStoreAgainstModel(String what) {
            assertEquals(model.draft, store.draft().isPresent(), ctx + " " + what + ": draft presence");
            assertTrue(store.rows.values().stream().filter(v -> v.state().equals("DRAFT")).count() <= 1, ctx + ": at most one DRAFT");
            if (!model.draft) return;
            var v = store.draft().orElseThrow();
            assertEquals(model.rev, v.revision(), ctx + " " + what + ": revision");
            String canon = storedCanon(storedRoot(), what);
            assertEquals(model.canon(), canon, ctx + " " + what + ": stored draft content");
            String modelCanon = model.canon();
            String knownSha = canonToSha.putIfAbsent(modelCanon, v.contentSha256());
            if (knownSha != null) assertEquals(knownSha, v.contentSha256(), ctx + " " + what + ": equal content, equal hash");
            String knownCanon = shaToCanon.putIfAbsent(v.contentSha256(), modelCanon);
            if (knownCanon != null) assertEquals(knownCanon, modelCanon, ctx + " " + what + ": equal hash, equal content");
        }

        String storedCanon(JsonNode root, String what) {
            assertEquals(2, root.path("schema").asInt(), ctx);
            JsonNode m = root.path("matrix");
            String defaultStatement = m.path("default_statement").asText();
            assertTrue(defaultStatement.equals("DENY_ALL") || defaultStatement.equals("ALLOW_LISTED"),
                    ctx + " " + what + ": the stored default is never ALLOW_ANY (ZM-41): " + defaultStatement);
            TreeMap<String, String> zones = new TreeMap<>();
            String previousId = "";
            for (JsonNode z : root.path("zones")) {
                String zid = z.path("id").asText();
                assertTrue(zid.compareTo(previousId) > 0, ctx + ": zones are sorted by id");
                previousId = zid;
                Set<String> blocks = new TreeSet<>();
                z.path("blocks").forEach(b -> blocks.add(b.asText()));
                zones.put(alias(zid), zoneLine(alias(zid), z.path("name").asText(), z.path("description").asText(), z.path("role").isNull() ? null : z.path("role").asText(), blocks));
            }
            TreeMap<String, String> cells = new TreeMap<>();
            String prevSource = "", prevDestination = "";
            for (JsonNode c : m.path("cells")) {
                String s = c.path("source").asText(), d = c.path("destination").asText();
                assertTrue(s.compareTo(prevSource) > 0 || s.equals(prevSource) && d.compareTo(prevDestination) > 0, ctx + ": cells are sorted by pair");
                prevSource = s; prevDestination = d;
                String key = alias(s) + "->" + alias(d);
                List<String> services = new ArrayList<>();
                c.path("services").forEach(e -> services.add(e.asText()));
                assertEquals(new ArrayList<>(new TreeSet<>(services)), services, ctx + ": services are sorted and distinct");
                String status = c.path("reference_status").asText();
                String at = c.path("confirmed_at").isNull() ? null : c.path("confirmed_at").asText();
                assertEquals("CONFIRMED".equals(status), at != null, ctx + " " + key + ": confirmedAt exists only on a confirmed cell");
                assertEquals("CONFIRMED".equals(status), !c.path("confirmed_by").isNull(), ctx + " " + key + ": confirmedBy exists only on a confirmed cell");
                if (status.equals("EMPTY")) assertEquals("", c.path("regulation_reference").asText(), ctx);
                cells.put(key, cellLine(key, c.path("statement").asText(), new TreeSet<>(services), c.path("severity").asText(),
                        c.path("rationale").isNull() ? null : c.path("rationale").asText(), c.path("regulation_reference").asText(), status,
                        c.path("confirmed_by").isNull() ? null : c.path("confirmed_by").asText(), at));
            }
            TreeMap<String, TreeSet<String>> sets = new TreeMap<>();
            for (JsonNode s : m.path("service_sets")) {
                TreeSet<String> entries = new TreeSet<>();
                s.path("entries").forEach(e -> entries.add(e.asText()));
                sets.put(s.path("name").asText(), entries);
            }
            return "D:" + defaultStatement + "/" + m.path("default_severity").asText() + ";T:" + m.path("template_origin").isObject()
                    + "\nZ:" + zones.values() + "\nC:" + cells.values() + "\nS:" + sets;
        }

        /** End of a sequence: the whole history of every draft, discarded ones included, is intact and gapless. */
        void finish() {
            assertEquals(draftIds.size(), store.rows.size(), ctx + ": one version row per draft ever created");
            for (String id : draftIds) {
                assertEquals(expectedKinds.get(id), store.kinds(id), ctx + ": the revision kinds of " + id);
                List<String> numbers = store.revisions.stream().filter(r -> r[0].equals(id)).map(r -> r[3]).toList();
                List<String> expected = new ArrayList<>();
                for (int i = 1; i <= numbers.size(); i++) expected.add(Integer.toString(i));
                assertEquals(expected, numbers, ctx + ": revision numbers are gapless");
                String state = store.rows.get(id).state();
                assertEquals(id.equals(currentDraftId) ? "DRAFT" : "DISCARDED", state, ctx);
            }
            assertEquals(acceptedConfirmations, store.confirmations.size(), ctx + ": one confirmation row per accepted confirmation");
            assertTrue(store.active().isEmpty(), ctx + ": this oracle never publishes");
        }
    }

    // ================================================================ scripted pins

    private final Memory store = new Memory();
    private final ZoneMatrixService service = new ZoneMatrixService(store, principals(), MAPPER, CLOCK);
    private long revision;

    private String zone(String name, String role, String... blocks) {
        var result = service.createZone("security-1", revision == 0 ? null : revision, new ZoneInput(name, "synthetic", role, List.of(blocks)));
        revision = ((Number) result.get("revision")).longValue();
        return (String) result.get("zone_id");
    }

    private ZoneMatrixContent content() { return ZoneMatrixContent.parse(store.draft().orElseThrow().content(), MAPPER); }

    private void cell(String s, String d, String statement, List<String> services, String severity, String rationale, String reference) {
        var result = service.setCell("security-1", revision, new CellInput(s, d, statement, services, severity, rationale, reference));
        revision = ((Number) result.get("revision")).longValue();
    }

    private void confirm(String s, String d) {
        var c = content();
        var result = service.confirmReference("compliance-1", false, revision, s, d, c.cellSha256(c.matrix().cell(s, d).orElseThrow()));
        revision = ((Number) result.get("revision")).longValue();
    }

    private String confirmedCellInTwoZones(String[] ids) {
        ids[0] = zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        ids[1] = zone("Z-DB", "DATABASE", "198.51.100.16/28");
        cell(ids[0], ids[1], "ALLOW_LISTED", List.of("tcp/5432"), "HIGH", null, "REF-SYN-1");
        confirm(ids[0], ids[1]);
        assertEquals("CONFIRMED", content().matrix().cell(ids[0], ids[1]).orElseThrow().referenceStatus());
        return ids[0] + "->" + ids[1];
    }

    @Test void zm23TransitionsOfOneCellStepByStep() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        // unchanged re-set keeps the confirmation, whatever the order or repetition of services
        cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432", "tcp/5432"), "HIGH", null, " REF-SYN-1 ");
        var kept = content().matrix().cell(z[0], z[1]).orElseThrow();
        assertEquals("CONFIRMED", kept.referenceStatus());
        assertEquals("compliance-1", kept.confirmedBy());
        assertEquals(NOW, kept.confirmedAt());
        for (int variant = 0; variant < 3; variant++) {
            confirmIfNeeded(z);
            switch (variant) {
                case 0 -> cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432", "udp/53"), "HIGH", null, "REF-SYN-1");
                case 1 -> cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432"), "CRITICAL", null, "REF-SYN-1");
                default -> cell(z[0], z[1], "DENY_ALL", List.of(), "CRITICAL", null, "REF-SYN-1");
            }
            var reset = content().matrix().cell(z[0], z[1]).orElseThrow();
            assertEquals("PROPOSED", reset.referenceStatus(), "variant " + variant);
            assertNull(reset.confirmedBy());
            assertNull(reset.confirmedAt());
        }
        // a blank reference makes the cell EMPTY, and an EMPTY cell is never confirmable
        confirmIfNeeded(z);
        cell(z[0], z[1], "DENY_ALL", List.of(), "CRITICAL", null, "  ");
        assertEquals("EMPTY", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
        var c = content();
        String sha = c.cellSha256(c.matrix().cell(z[0], z[1]).orElseThrow());
        assertEquals("REFERENCE_EMPTY", assertThrows(Refused.class, () -> service.confirmReference("compliance-1", false, revision, z[0], z[1], sha)).code);
    }

    private void confirmIfNeeded(String[] z) {
        if (!content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus().equals("CONFIRMED")) {
            var c = content().matrix().cell(z[0], z[1]).orElseThrow();
            if (c.referenceStatus().equals("EMPTY")) cell(z[0], z[1], c.statement(), c.services(), c.severity(), null, "REF-SYN-1");
            confirm(z[0], z[1]);
        }
    }

    @Test void theVersionDefaultIsNeverAllowAnyAndARefusedEditChangesNothing() {
        zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        var before = store.draft().orElseThrow();
        int rows = store.revisions.size();
        assertEquals("INVALID_DEFAULT", assertThrows(Refused.class, () -> service.setDefault("security-1", revision, "ALLOW_ANY", "MEDIUM")).code);
        assertEquals(before, store.draft().orElseThrow());
        assertEquals(rows, store.revisions.size());
        service.setDefault("security-1", revision, "ALLOW_LISTED", "LOW");
        assertEquals("ALLOW_LISTED", content().matrix().defaultStatement());
    }

    @Test void aServiceSetCannotBeDeletedWhileACellUsesItAndRenamingNeedsTheCellToLeaveIt() {
        String[] z = new String[2];
        z[0] = zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        z[1] = zone("Z-DB", "DATABASE", "198.51.100.16/28");
        revision = ((Number) service.saveServiceSet("security-1", revision, "db", List.of("tcp/5432")).get("revision")).longValue();
        cell(z[0], z[1], "ALLOW_LISTED", List.of("set:db"), "HIGH", null, "REF-SYN-1");
        confirm(z[0], z[1]);
        assertEquals("SERVICE_SET_IN_USE", assertThrows(Refused.class, () -> service.deleteServiceSet("security-1", revision, "db")).code);
        // the "renamed" set does not exist yet: the cell cannot point at it
        assertEquals("SERVICE_SET_NOT_FOUND", assertThrows(Refused.class, () -> service.setCell("security-1", revision,
                new CellInput(z[0], z[1], "ALLOW_LISTED", List.of("set:db2"), "HIGH", null, "REF-SYN-1"))).code);
        revision = ((Number) service.saveServiceSet("security-1", revision, "db2", List.of("tcp/5432")).get("revision")).longValue();
        assertEquals("CONFIRMED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus(), "a new unused set changes no cell");
        cell(z[0], z[1], "ALLOW_LISTED", List.of("set:db2"), "HIGH", null, "REF-SYN-1");
        assertEquals("PROPOSED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus(), "the services text changed");
        revision = ((Number) service.deleteServiceSet("security-1", revision, "db").get("revision")).longValue();
        assertTrue(content().matrix().set("db").isEmpty());
        // re-saving the same entries in another order is no change to a confirmed cell that uses the set
        confirm(z[0], z[1]);
        revision = ((Number) service.saveServiceSet("security-1", revision, "db2", List.of("tcp/5432", "tcp/5432")).get("revision")).longValue();
        assertEquals("CONFIRMED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
        revision = ((Number) service.saveServiceSet("security-1", revision, "db2", List.of("tcp/5433")).get("revision")).longValue();
        assertEquals("PROPOSED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
    }

    @Test void discardingKeepsTheHistoryAndTheNextEditStartsAFreshDraft() {
        zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        String first = store.draftId();
        service.discardDraft("security-1", revision);
        assertEquals(List.of("DRAFT_CREATE", "ZONE_CREATE", "DRAFT_DISCARD"), store.kinds(first));
        assertTrue(store.draft().isEmpty());
        assertEquals("NO_DRAFT", assertThrows(Refused.class, () -> service.discardDraft("security-1", revision)).code);
        revision = 0;
        zone("Z-DB", "DATABASE", "198.51.100.16/28");
        assertEquals(2, store.draft().orElseThrow().revision());
        assertEquals(1, content().zones().size(), "nothing of the discarded draft carries over");
        assertEquals(List.of("DRAFT_CREATE", "ZONE_CREATE", "DRAFT_DISCARD"), store.kinds(first), "the discarded draft's rows stay");
    }

    // ---- OBSERVED_: the contract is silent, these pin what the code does (each is a question for the Product Owner)

    /** Contract 3.1: deleting a zone drops its explicit cells without refusal (revision history 3.5 keeps the prior content) and reports dropped_cells and dropped_confirmed_cells. */
    @Test void deletingAZoneDropsItsCellsWithoutRefusalAndReportsConfirmedCounts() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        Map<String, Object> answer = service.deleteZone("security-1", revision, z[0]);
        revision = ((Number) answer.get("revision")).longValue();
        assertEquals(1, answer.get("dropped_cells"));
        assertEquals(1, answer.get("dropped_confirmed_cells"));
        assertTrue(content().matrix().cells().isEmpty());
        assertEquals(1, content().zones().size());
    }

    /** Section 3.4 "References": a rename keeps the zone id, hence its cells and their confirmations (reading sheet Z-02). */
    @Test void renamingAZoneKeepsItsConfirmedCells() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        var result = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-APP-RENAMED", "synthetic", "APPLICATION", List.of("198.51.100.0/28")));
        revision = ((Number) result.get("revision")).longValue();
        assertEquals(0, result.get("references_reset"));
        var cell = content().matrix().cell(z[0], z[1]).orElseThrow();
        assertEquals("CONFIRMED", cell.referenceStatus());
        assertEquals("compliance-1", cell.confirmedBy());
        assertEquals(NOW, cell.confirmedAt());
        assertEquals("ALLOW_LISTED", cell.statement());
    }

    /**
     * Section 3.4 "References" (reading sheet Z-02, orchestrator decision 2026-11-30 22:10, option A of Q11): a change of a
     * zone's role sets that zone's CONFIRMED references back to PROPOSED, as source and as destination; other zones'
     * confirmations stay; the edit is accepted and says how many were reset.
     */
    @Test void aRoleChangeSetsThatZonesConfirmedReferencesBackToProposed() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        String user = zone("Z-USER", "USER", "198.51.100.32/28");
        cell(user, z[0], "ALLOW_LISTED", List.of("tcp/443"), "LOW", null, "REF-SYN-2");
        confirm(user, z[0]);
        String c = zone("Z-OTHER-A", "PARTNER", "198.51.100.48/28");
        String d = zone("Z-OTHER-B", "MANAGEMENT", "198.51.100.64/28");
        cell(c, d, "ALLOW_LISTED", List.of("tcp/22"), "MEDIUM", null, "REF-SYN-3");
        confirm(c, d);
        var result = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-APP", "synthetic", "DMZ", List.of("198.51.100.0/28")));
        revision = ((Number) result.get("revision")).longValue();
        assertEquals(2, result.get("references_reset"));
        for (var pair : List.of(List.of(z[0], z[1]), List.of(user, z[0]))) {
            var cell = content().matrix().cell(pair.get(0), pair.get(1)).orElseThrow();
            assertEquals("PROPOSED", cell.referenceStatus());
            assertNull(cell.confirmedBy());
            assertNull(cell.confirmedAt());
        }
        assertEquals("CONFIRMED", content().matrix().cell(c, d).orElseThrow().referenceStatus());
        assertEquals("compliance-1", content().matrix().cell(c, d).orElseThrow().confirmedBy());
        assertEquals("DMZ", content().zones().stream().filter(x -> x.id().equals(z[0])).findFirst().orElseThrow().role());
        assertEquals(List.of("DRAFT_CREATE", "ZONE_CREATE", "ZONE_CREATE", "CELL_SET", "REFERENCE_CONFIRM", "ZONE_CREATE", "CELL_SET",
                "REFERENCE_CONFIRM", "ZONE_CREATE", "ZONE_CREATE", "CELL_SET", "REFERENCE_CONFIRM", "ZONE_UPDATE"),
                store.kinds(store.draft().orElseThrow().versionId()));
        // the draft stays a well-formed version: it validates and hashes
        content().validate();
        assertEquals(64, content().sha256().length());
    }

    /**
     * Reading sheet Z-22: a lone UTF-16 surrogate cannot be written as UTF-8 (the hash would see a question mark), so the edit
     * boundary refuses it as a zone name and as a service-set name; a valid surrogate pair is accepted as a zone name; a
     * stored version that already holds one is not rewritten.
     */
    @Test void theEditBoundaryRefusesALoneSurrogateInAName() {
        for (String name : List.of("x\uD800y", "x\uDC00y", "x\uD800", "\uDC00\uD800")) {
            assertEquals("INVALID_ZONE_NAME", assertThrows(Refused.class,
                    () -> service.createZone("security-1", null, new ZoneInput(name, "", null, List.of()))).code, name);
            assertEquals("INVALID_SERVICE_SET", assertThrows(Refused.class,
                    () -> service.saveServiceSet("security-1", null, name, List.of("tcp/443"))).code, name);
        }
        assertTrue(store.draft().isEmpty(), "a refused first edit creates no draft");
        String letter = new String(Character.toChars(0x1D4D0)); // a supplementary-plane letter, built at runtime
        String id = zone("Z-" + letter, null, "198.51.100.0/28");
        assertEquals("Z-" + letter, content().zones().get(0).name());
        assertEquals("INVALID_ZONE_NAME", assertThrows(Refused.class,
                () -> service.updateZone("security-1", revision, id, new ZoneInput("x\uD800y", "", null, List.of("198.51.100.0/28")))).code);
        // the stored-content rules are unchanged: such a version still validates when read
        new ZoneMatrixContent(List.of(new ZoneMatrixContent.Zone(id, "x\uD800y", "", null, List.of()))).validate();
    }

    /** A missing role counts as a role value: null to a role and a role to null reset, null to null does not. */
    @Test void aRoleChangeFromAndToNoneResetsAndNoneToNoneDoesNot() {
        String[] z = new String[2];
        z[0] = zone("Z-A", null, "198.51.100.0/28");
        z[1] = zone("Z-B", "DATABASE", "198.51.100.16/28");
        cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432"), "HIGH", null, "REF-SYN-1");
        confirm(z[0], z[1]);
        var same = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-A", "synthetic", "  ", List.of("198.51.100.0/28")));
        revision = ((Number) same.get("revision")).longValue();
        assertEquals(0, same.get("references_reset"));
        assertEquals("CONFIRMED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
        var toRole = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-A", "synthetic", "USER", List.of("198.51.100.0/28")));
        revision = ((Number) toRole.get("revision")).longValue();
        assertEquals(1, toRole.get("references_reset"));
        assertEquals("PROPOSED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
        confirm(z[0], z[1]);
        var toNone = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-A", "synthetic", null, List.of("198.51.100.0/28")));
        revision = ((Number) toNone.get("revision")).longValue();
        assertEquals(1, toNone.get("references_reset"));
        var cell = content().matrix().cell(z[0], z[1]).orElseThrow();
        assertEquals("PROPOSED", cell.referenceStatus());
        assertNull(cell.confirmedBy());
        // PROPOSED and EMPTY cells are untouched by a further role change
        var again = service.updateZone("security-1", revision, z[0], new ZoneInput("Z-A", "synthetic", "DMZ", List.of("198.51.100.0/28")));
        assertEquals(0, again.get("references_reset"));
    }

    /** PO question: ZM-23 names statement, services and severity; 6.1 says "a change to the cell". Is a rationale-only change meant to keep a CONFIRMED reference? Today it keeps it. */
    @Test void OBSERVED_aRationaleOnlyChangeKeepsTheConfirmation() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432"), "HIGH", "a new synthetic note", "REF-SYN-1");
        var cell = content().matrix().cell(z[0], z[1]).orElseThrow();
        assertEquals("CONFIRMED", cell.referenceStatus());
        assertEquals("a new synthetic note", cell.rationale());
        assertEquals("compliance-1", cell.confirmedBy());
    }

    /** PO question: 3.4 lists only statement, services and severity; the code also resets on a change of the reference text (fail-closed, the cell hash covers it). Confirm that is intended. */
    @Test void OBSERVED_aReferenceTextChangeResetsTheConfirmation() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        cell(z[0], z[1], "ALLOW_LISTED", List.of("tcp/5432"), "HIGH", null, "REF-SYN-2");
        var cell = content().matrix().cell(z[0], z[1]).orElseThrow();
        assertEquals("PROPOSED", cell.referenceStatus());
        assertNull(cell.confirmedBy());
    }

    /** PO question: should a version-default change count as a change to confirmed cells that merely follow it? Cells are explicit, so today it touches none. */
    @Test void OBSERVED_aDefaultChangeLeavesConfirmedCellsConfirmed() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        revision = ((Number) service.setDefault("security-1", revision, "ALLOW_LISTED", "LOW").get("revision")).longValue();
        assertEquals("CONFIRMED", content().matrix().cell(z[0], z[1]).orElseThrow().referenceStatus());
    }

    /** PO question: when a request is both stale and invalid, which refusal wins? Today input parsed before the edit (service entries, cell ends, confirmer role) beats REQUEST_CHANGED; input checked inside the edit loses to it. */
    @Test void OBSERVED_validationBeforeTheEditBeatsAStaleRevisionButValidationInsideLosesToIt() {
        String[] z = new String[2];
        confirmedCellInTwoZones(z);
        long stale = revision - 1;
        assertEquals("INVALID_SERVICES", assertThrows(Refused.class, () -> service.setCell("security-1", stale,
                new CellInput(z[0], z[1], "ALLOW_LISTED", List.of("TCP/1"), "HIGH", null, ""))).code);
        assertEquals("REQUEST_CHANGED", assertThrows(Refused.class, () -> service.createZone("security-1", stale,
                new ZoneInput("Z-X", null, null, List.of("bad")))).code);
        assertEquals("COMPLIANCE_ROLE_REQUIRED", assertThrows(Refused.class, () -> service.confirmReference("security-1", false, stale, z[0], z[1], "0".repeat(64))).code);
    }

    /** PO question: the contract says unique and 1-64 characters with no control characters; the code also refuses outer whitespace and compares names ignoring case (lower-casing with the root locale). Confirm both. */
    @Test void OBSERVED_zoneNamesRefuseOuterSpacesAndAreUniqueIgnoringCase() {
        zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        assertEquals("INVALID_ZONE_NAME", assertThrows(Refused.class, () -> service.createZone("security-1", revision, new ZoneInput(" Z-X", null, null, List.of()))).code);
        assertEquals("ZONE_NAME_DUPLICATE", assertThrows(Refused.class, () -> service.createZone("security-1", revision, new ZoneInput("z-app", null, null, List.of()))).code);
    }

    /** PO question: service set names are unique ignoring case, but lookup (delete, cell references) is case-exact. A set saved as "Web" next to "web" is refused; deleting "WEB" is "not found". Intended? */
    @Test void OBSERVED_serviceSetNamesAreUniqueIgnoringCaseButLookedUpExactly() {
        zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        revision = ((Number) service.saveServiceSet("security-1", revision, "web", List.of("tcp/443")).get("revision")).longValue();
        assertEquals("SERVICE_SET_DUPLICATE", assertThrows(Refused.class, () -> service.saveServiceSet("security-1", revision, "Web", List.of("tcp/443"))).code);
        assertEquals("SERVICE_SET_NOT_FOUND", assertThrows(Refused.class, () -> service.deleteServiceSet("security-1", revision, "WEB")).code);
    }

    /** PO question: 6.1 says the import seeds cells, but the template's "any other pair" row is also the version default. Today an import (replace=true) overwrites the editor's default with DENY_ALL/MEDIUM, which can only tighten the statement. Intended? */
    @Test void OBSERVED_aTemplateImportResetsTheVersionDefault() {
        zone("Z-APP", "APPLICATION", "198.51.100.0/28");
        revision = ((Number) service.setDefault("security-1", revision, "ALLOW_LISTED", "LOW").get("revision")).longValue();
        revision = ((Number) service.importTemplate("security-1", revision, true).get("revision")).longValue();
        assertEquals("DENY_ALL", content().matrix().defaultStatement());
        assertEquals("MEDIUM", content().matrix().defaultSeverity());
    }
}
