package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Seeded exhaustive oracle for the segmentation template (ZONE_MATRIX_CONTRACT.md section 6.1, FROZEN 2026-11-13,
 * revision 2; section 3.3 for UNASSIGNED). The expectation below is written by hand from the contract's 16-row table and
 * from the precedence reading in the {@link ZoneMatrixTemplate} class javadoc; it never reads
 * {@link ZoneMatrixTemplate#ROWS} (that would test the code against itself).
 *
 * <p>Reading used for every pair: a row naming two exact roles wins; otherwise, of the matching general rows, the
 * strictest statement wins (DENY_ALL, then ALLOW_LISTED, then ALLOW_ANY) and, between equal statements, the higher
 * severity; a pair no row matches gets no cell and follows the version default (DENY_ALL / MEDIUM); a zone without a
 * role matches no row. "Internal role" is every role but INTERNET_UNTRUSTED; "any role" includes INTERNET_UNTRUSTED;
 * UNASSIGNED plays INTERNET_UNTRUSTED except {@code UNASSIGNED -> UNASSIGNED}, which is its own DENY_ALL / MEDIUM row
 * and never takes the diagonal.</p>
 *
 * <p>Synthetic zone names and documentation ranges only. A failure message names the seed, the content number and the
 * role pair, never a free-text value.</p>
 */
class ZoneMatrixTemplateOracleTest {
    private static final String UNASSIGNED = ZoneMatrixContent.UNASSIGNED;
    private static final String NONE = "NONE"; // a zone without a role (oracle key only)
    private static final List<String> ROLES = List.of("INTERNET_UNTRUSTED", "DMZ", "USER", "APPLICATION", "DATABASE",
            "MANAGEMENT", "PARTNER", "NON_PRODUCTION");

    private static final Map<String, String> STATEMENT = Map.of("DA", "DENY_ALL", "AL", "ALLOW_LISTED", "AA", "ALLOW_ANY");
    private static final Map<String, String> SEVERITY = Map.of("L", "LOW", "M", "MEDIUM", "H", "HIGH", "C", "CRITICAL");

    /** Expected outcome of one pair: statement and severity ({@code null} = no cell, the version default applies). */
    private record Exp(String statement, String severity) {
        @Override public String toString() { return statement + "/" + severity; }
    }

    private static Exp exp(String code) {
        if (code.equals("-")) return null;
        String[] part = code.split("/");
        return new Exp(STATEMENT.get(part[0]), SEVERITY.get(part[1]));
    }

    /**
     * Hand-derived expectation, one line per source role, columns in {@link #ROLES} order:
     * INTERNET_UNTRUSTED, DMZ, USER, APPLICATION, DATABASE, MANAGEMENT, PARTNER, NON_PRODUCTION.
     * Codes: DA = DENY_ALL, AL = ALLOW_LISTED, AA = ALLOW_ANY; L, M, H, C = LOW, MEDIUM, HIGH, CRITICAL; "-" = no cell.
     */
    private static final String[][] TABLE = {
            /* INTERNET_UNTRUSTED */ {"AA/L", "AL/H", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C"},
            /* DMZ                */ {"AL/M", "AA/L", "-", "AL/H", "DA/C", "DA/H", "-", "DA/H"},
            /* USER               */ {"AL/M", "-", "AA/L", "AL/M", "DA/C", "DA/H", "-", "DA/H"},
            /* APPLICATION        */ {"AL/M", "-", "-", "AA/L", "AL/H", "DA/H", "-", "DA/H"},
            /* DATABASE           */ {"AL/M", "-", "-", "-", "AA/L", "DA/H", "-", "DA/H"},
            /* MANAGEMENT         */ {"AL/M", "AL/M", "AL/M", "AL/M", "AL/M", "AL/M", "AL/M", "DA/H"},
            /* PARTNER            */ {"DA/C", "-", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C"},
            /* NON_PRODUCTION     */ {"AL/M", "DA/H", "DA/H", "DA/H", "DA/H", "DA/H", "-", "AA/L"}};

    /** {@code UNASSIGNED -> role}: the INTERNET_UNTRUSTED row, except the diagonal (never for UNASSIGNED, 3.3). */
    private static final String[] FROM_UNASSIGNED = {"-", "AL/H", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C", "DA/C"};
    /** {@code role -> UNASSIGNED}: the "-> INTERNET_UNTRUSTED" column, except the diagonal. */
    private static final String[] TO_UNASSIGNED = {"-", "AL/M", "AL/M", "AL/M", "AL/M", "AL/M", "DA/C", "AL/M"};

    /** Why a pair is not a plain single-row match (one line per pair; the oracle asserts nothing about the text). */
    private static final Map<String, String> REASONS = Map.ofEntries(
            Map.entry("INTERNET_UNTRUSTED>INTERNET_UNTRUSTED", "only the diagonal row matches ('internal role -> INTERNET_UNTRUSTED' excludes the source INTERNET_UNTRUSTED)"),
            Map.entry("INTERNET_UNTRUSTED>MANAGEMENT", "'any internal role' and 'any role -> MANAGEMENT' both DENY_ALL; the higher severity (CRITICAL over HIGH) decides"),
            Map.entry("MANAGEMENT>MANAGEMENT", "'MANAGEMENT -> any role' (ALLOW_LISTED) and the diagonal (ALLOW_ANY) match; the stricter ALLOW_LISTED wins; 'any role -> MANAGEMENT except MANAGEMENT' excludes it"),
            Map.entry("MANAGEMENT>INTERNET_UNTRUSTED", "'MANAGEMENT -> any role' and 'internal role -> INTERNET_UNTRUSTED' both ALLOW_LISTED / MEDIUM"),
            Map.entry("MANAGEMENT>NON_PRODUCTION", "'MANAGEMENT -> any role' (ALLOW_LISTED) and 'production roles -> NON_PRODUCTION' (DENY_ALL) match; the stricter DENY_ALL wins (MANAGEMENT counted as a production role, see OBSERVED_)"),
            Map.entry("NON_PRODUCTION>MANAGEMENT", "'NON_PRODUCTION -> production roles' and 'any role -> MANAGEMENT' both DENY_ALL / HIGH (MANAGEMENT counted as a production role)"),
            Map.entry("PARTNER>INTERNET_UNTRUSTED", "'PARTNER -> any role except DMZ' (DENY_ALL / CRITICAL) beats 'internal role -> INTERNET_UNTRUSTED' (ALLOW_LISTED)"),
            Map.entry("PARTNER>MANAGEMENT", "'PARTNER -> any role except DMZ' (CRITICAL) and 'any role -> MANAGEMENT' (HIGH) both DENY_ALL; the higher severity decides"),
            Map.entry("PARTNER>PARTNER", "'PARTNER -> any role except DMZ' (DENY_ALL) beats the diagonal (ALLOW_ANY): PARTNER is DENY_ALL on the diagonal"),
            Map.entry("PARTNER>DMZ", "'PARTNER -> any role except DMZ' excludes DMZ and no other row matches: no cell, the version default"),
            Map.entry("NON_PRODUCTION>INTERNET_UNTRUSTED", "'internal role -> INTERNET_UNTRUSTED' only (NON_PRODUCTION is not a production role)"),
            Map.entry("NON_PRODUCTION>PARTNER", "no row names PARTNER as a destination of NON_PRODUCTION: no cell"),
            Map.entry("USER>MANAGEMENT", "exact row 'USER -> MANAGEMENT' wins over the general 'any role -> MANAGEMENT' row (same outcome)"),
            Map.entry("USER>APPLICATION", "exact row wins; no general row matches"),
            Map.entry("DMZ>MANAGEMENT", "'any role -> MANAGEMENT except MANAGEMENT' only"));

    private static final Map<String, Exp> ROLE_TABLE = new LinkedHashMap<>();
    private static final Map<String, Exp> FROM_U = new LinkedHashMap<>(), TO_U = new LinkedHashMap<>();

    static {
        assertEquals(ROLES.size(), TABLE.length);
        for (int i = 0; i < ROLES.size(); i++) {
            assertEquals(ROLES.size(), TABLE[i].length);
            for (int j = 0; j < ROLES.size(); j++) ROLE_TABLE.put(ROLES.get(i) + ">" + ROLES.get(j), exp(TABLE[i][j]));
            FROM_U.put(ROLES.get(i), exp(FROM_UNASSIGNED[i]));
            TO_U.put(ROLES.get(i), exp(TO_UNASSIGNED[i]));
        }
    }

    /** Oracle lookup. Keys: a role name, {@link #UNASSIGNED} or {@link #NONE}. */
    private static Exp expected(String source, String destination) {
        if (source.equals(NONE) || destination.equals(NONE)) return null;
        if (source.equals(UNASSIGNED) && destination.equals(UNASSIGNED)) return new Exp("DENY_ALL", "MEDIUM");
        if (source.equals(UNASSIGNED)) return FROM_U.get(destination);
        if (destination.equals(UNASSIGNED)) return TO_U.get(source);
        return ROLE_TABLE.get(source + ">" + destination);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // An independent statement of the GENERAL rows (as role sets) and of the EXACT pairs, for the property checks.
    // ---------------------------------------------------------------------------------------------------------------

    private record General(String text, Set<String> sources, Set<String> destinations, boolean diagonal, String statement,
            String severity) {}

    private static final Set<String> INTERNAL = Set.of("DMZ", "USER", "APPLICATION", "DATABASE", "MANAGEMENT", "PARTNER", "NON_PRODUCTION");
    private static final Set<String> ALL_ROLES = Set.copyOf(ROLES);
    private static final Set<String> PRODUCTION = Set.of("DMZ", "USER", "APPLICATION", "DATABASE", "MANAGEMENT");

    private static Set<String> minus(Set<String> set, String... roles) {
        Set<String> out = new HashSet<>(set);
        out.removeAll(Arrays.asList(roles));
        return out;
    }

    private static final List<General> GENERAL = List.of(
            new General("I -> internal except DMZ", Set.of("INTERNET_UNTRUSTED"), minus(INTERNAL, "DMZ"), false, "DENY_ALL", "CRITICAL"),
            new General("MANAGEMENT -> any role", Set.of("MANAGEMENT"), ALL_ROLES, false, "ALLOW_LISTED", "MEDIUM"),
            new General("any role -> MANAGEMENT except MANAGEMENT", minus(ALL_ROLES, "MANAGEMENT"), Set.of("MANAGEMENT"), false, "DENY_ALL", "HIGH"),
            new General("PARTNER -> any role except DMZ", Set.of("PARTNER"), minus(ALL_ROLES, "DMZ"), false, "DENY_ALL", "CRITICAL"),
            new General("NON_PRODUCTION -> production", Set.of("NON_PRODUCTION"), PRODUCTION, false, "DENY_ALL", "HIGH"),
            new General("production -> NON_PRODUCTION", PRODUCTION, Set.of("NON_PRODUCTION"), false, "DENY_ALL", "HIGH"),
            new General("same role -> same role", ALL_ROLES, ALL_ROLES, true, "ALLOW_ANY", "LOW"),
            new General("internal -> INTERNET_UNTRUSTED", INTERNAL, Set.of("INTERNET_UNTRUSTED"), false, "ALLOW_LISTED", "MEDIUM"));

    /** The seven exact rows of the table, by role pair. */
    private static final Set<String> EXACT = Set.of("INTERNET_UNTRUSTED>DMZ", "DMZ>APPLICATION", "DMZ>DATABASE",
            "USER>DATABASE", "USER>MANAGEMENT", "USER>APPLICATION", "APPLICATION>DATABASE");

    /** General rows matching a pair of ROLE endpoints (UNASSIGNED already mapped to INTERNET_UNTRUSTED; {@code assigned}
     * false when either endpoint is UNASSIGNED, which keeps the diagonal off). */
    private static List<General> matching(String source, String destination, boolean assigned) {
        List<General> out = new ArrayList<>();
        for (General g : GENERAL) {
            boolean match = g.diagonal() ? assigned && source.equals(destination)
                    : g.sources().contains(source) && g.destinations().contains(destination);
            if (match) out.add(g);
        }
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Builders: synthetic zones in documentation ranges; the failure context.
    // ---------------------------------------------------------------------------------------------------------------

    private static String uuid(Random random) { return new UUID(random.nextLong(), random.nextLong()).toString(); }

    private static ZoneMatrixContent.Zone zone(String id, String name, String role, int ordinal) {
        // 198.51.100.0/24 split into /28 blocks (16 zones); the 192.0.2.0/24 documentation range for ordinals 16..31
        String block = ordinal < 16 ? "198.51.100." + (ordinal * 16) + "/28" : "192.0.2." + ((ordinal - 16) * 16) + "/28";
        return new ZoneMatrixContent.Zone(id, name, "", role, List.of(ZoneBlock.parse(block)));
    }

    private static String roleOf(ZoneMatrixContent content, String endpoint) {
        if (endpoint.equals(UNASSIGNED)) return UNASSIGNED;
        String role = content.zone(endpoint).orElseThrow().role();
        return role == null ? NONE : role;
    }

    /** What a failure message may carry: the seed, the content number and the role pair; never a zone name. */
    private record Ctx(long seed, int content, String source, String destination) {
        String msg(String what) { return "seed=" + seed + " content=" + content + " pair=" + source + "->" + destination + " " + what; }
    }

    private static void assertCell(Exp expected, ZoneMatrixContent.Cell cell, Ctx ctx) {
        if (expected == null) {
            assertTrue(cell == null, ctx.msg("expected no cell (version default)"));
            return;
        }
        assertNotNull(cell, ctx.msg("expected a cell " + expected));
        assertEquals(expected.statement(), cell.statement(), ctx.msg("statement"));
        assertEquals(expected.severity(), cell.severity(), ctx.msg("severity"));
        assertEquals(List.of(), cell.services(), ctx.msg("services"));
        assertEquals("EMPTY", cell.referenceStatus(), ctx.msg("reference status"));
        assertEquals("", cell.regulationReference(), ctx.msg("regulation reference"));
        assertTrue(cell.confirmedBy() == null && cell.confirmedAt() == null, ctx.msg("confirmation fields"));
    }

    private static Map<String, ZoneMatrixContent.Cell> byPair(ZoneMatrixContent.Matrix matrix) {
        Map<String, ZoneMatrixContent.Cell> out = new LinkedHashMap<>();
        for (var cell : matrix.cells())
            assertTrue(out.put(cell.source() + ">" + cell.destination(), cell) == null, "two cells for one ordered pair");
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Part 4 (table-size guard) first: a new contract row cannot be added without updating this oracle.
    // ---------------------------------------------------------------------------------------------------------------

    @Test void tableSizeGuardPinsTheContractShape() {
        assertEquals(new HashSet<>(ROLES), ZoneMatrixContent.ROLES, "the eight roles of 6.1; a ninth role needs new oracle rows");
        assertEquals(64, ROLE_TABLE.size(), "8 x 8 ordered role pairs");
        assertEquals(8, FROM_U.size());
        assertEquals(8, TO_U.size());
        // UNASSIGNED cases: 8 as source + 8 as destination + UNASSIGNED -> UNASSIGNED
        assertEquals(17, FROM_U.size() + TO_U.size() + 1);
        // role-less cases: a role-less zone as source against 8 roles + UNASSIGNED + role-less, and as destination against 8 roles + UNASSIGNED
        assertEquals(19, 2 * (ROLES.size() + 1) + 1, "role-less cases: 2 x (8 roles + UNASSIGNED) + role-less -> role-less");
        assertEquals(15, ZoneMatrixTemplate.ROWS.size(), "the 6.1 table has 15 rows besides 'UNASSIGNED -> UNASSIGNED' and 'any other pair'");
        assertEquals(7, ZoneMatrixTemplate.ROWS.stream().filter(ZoneMatrixTemplate.Row::exact).count(), "seven exact rows");
        assertEquals(7, EXACT.size());
        assertEquals(8, GENERAL.size(), "eight general rows (the diagonal is one of them)");
        assertEquals(13, ROLE_TABLE.values().stream().filter(Objects::isNull).count(), "role pairs left on the version default");
        // every exact pair of the oracle is a hand-written outcome, and every reason names an existing pair
        for (String exact : EXACT) assertNotNull(ROLE_TABLE.get(exact), exact);
        for (String reason : REASONS.keySet()) assertTrue(ROLE_TABLE.containsKey(reason), reason);
    }

    /** The independent general-row / exact-row statement agrees with the hand table for every role pair. */
    @Test void theHandTableAgreesWithTheIndependentRowStatement() {
        for (String s : ROLES)
            for (String d : ROLES) {
                Exp want = ROLE_TABLE.get(s + ">" + d);
                Exp byRows = byRows(s, d, true);
                assertEquals(want, byRows, s + ">" + d + " hand table vs row statement");
            }
        for (String r : ROLES) {
            assertEquals(FROM_U.get(r), byRows("INTERNET_UNTRUSTED", r, false), "UNASSIGNED>" + r);
            assertEquals(TO_U.get(r), byRows(r, "INTERNET_UNTRUSTED", false), r + ">UNASSIGNED");
        }
    }

    /** Exact rows win; otherwise the strictest matching general row, the higher severity between equal statements. */
    private static Exp byRows(String s, String d, boolean assigned) {
        Exp exact = switch (s + ">" + d) {
            case "INTERNET_UNTRUSTED>DMZ" -> new Exp("ALLOW_LISTED", "HIGH");
            case "DMZ>APPLICATION" -> new Exp("ALLOW_LISTED", "HIGH");
            case "DMZ>DATABASE", "USER>DATABASE" -> new Exp("DENY_ALL", "CRITICAL");
            case "USER>MANAGEMENT" -> new Exp("DENY_ALL", "HIGH");
            case "USER>APPLICATION" -> new Exp("ALLOW_LISTED", "MEDIUM");
            case "APPLICATION>DATABASE" -> new Exp("ALLOW_LISTED", "HIGH");
            default -> null;
        };
        if (exact != null) return exact;
        Exp best = null;
        for (General g : matching(s, d, assigned)) {
            Exp e = new Exp(g.statement(), g.severity());
            if (best == null || order(e) < order(best)) best = e;
        }
        return best;
    }

    /** Smaller = stricter statement, then higher severity. */
    private static int order(Exp e) {
        return ZoneMatrixContent.STATEMENTS.indexOf(e.statement()) * 10 - ZoneMatrixContent.SEVERITIES.indexOf(e.severity());
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Part 1: the table, pair by pair.
    // ---------------------------------------------------------------------------------------------------------------

    @Test void everyOrderedRolePairMatchesTheHandTable() {
        int number = 0;
        for (String s : ROLES)
            for (String d : ROLES) {
                number++;
                Ctx ctx = new Ctx(0, number, s, d);
                Exp want = ROLE_TABLE.get(s + ">" + d);
                if (s.equals(d)) {
                    // the same zone twice (the diagonal of one zone) ...
                    var one = new ZoneMatrixContent(List.of(zone("00000000-0000-4000-8000-000000000001", "FW-ZONE-A", s, 0)));
                    check(one, "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000001", want, ctx);
                    // ... and two zones of one role
                    var two = new ZoneMatrixContent(List.of(
                            zone("00000000-0000-4000-8000-000000000001", "FW-ZONE-A", s, 0),
                            zone("00000000-0000-4000-8000-000000000002", "FW-ZONE-B", s, 1)));
                    check(two, "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", want, ctx);
                    check(two, "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000001", want, ctx);
                } else {
                    var content = new ZoneMatrixContent(List.of(
                            zone("00000000-0000-4000-8000-000000000001", "FW-ZONE-A", s, 0),
                            zone("00000000-0000-4000-8000-000000000002", "FW-ZONE-B", d, 1)));
                    check(content, "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", want, ctx);
                }
            }
        assertEquals(64, number);
    }

    private static void check(ZoneMatrixContent content, String source, String destination, Exp want, Ctx ctx) {
        var decided = ZoneMatrixTemplate.decide(content, source, destination);
        if (want == null) assertTrue(decided.isEmpty(), ctx.msg("decide: expected the version default"));
        else {
            assertTrue(decided.isPresent(), ctx.msg("decide: expected " + want));
            assertEquals(want.statement(), decided.get().statement(), ctx.msg("decide statement"));
            assertEquals(want.severity(), decided.get().severity(), ctx.msg("decide severity"));
        }
        assertCell(want, byPair(ZoneMatrixTemplate.seed(content)).get(source + ">" + destination), ctx);
    }

    @Test void unassignedPlaysInternetUntrustedExceptOnTheDiagonal() {
        int number = 0;
        for (String role : ROLES) {
            number++;
            String id = "00000000-0000-4000-8000-000000000001";
            var content = new ZoneMatrixContent(List.of(zone(id, "FW-ZONE-A", role, 0)));
            check(content, UNASSIGNED, id, FROM_U.get(role), new Ctx(0, number, UNASSIGNED, role));
            check(content, id, UNASSIGNED, TO_U.get(role), new Ctx(0, number, role, UNASSIGNED));
        }
        var content = new ZoneMatrixContent(List.of());
        check(content, UNASSIGNED, UNASSIGNED, new Exp("DENY_ALL", "MEDIUM"), new Ctx(0, 0, UNASSIGNED, UNASSIGNED));
        // an INTERNET_UNTRUSTED zone and UNASSIGNED never take the diagonal in either direction
        assertNull(FROM_U.get("INTERNET_UNTRUSTED"));
        assertNull(TO_U.get("INTERNET_UNTRUSTED"));
    }

    @Test void aZoneWithoutARoleMatchesNoRowAndGetsNoCell() {
        String plain = "00000000-0000-4000-8000-0000000000aa", plain2 = "00000000-0000-4000-8000-0000000000ab";
        int number = 0;
        for (String other : ROLES) {
            number++;
            String id = "00000000-0000-4000-8000-000000000001";
            var content = new ZoneMatrixContent(List.of(zone(id, "FW-ZONE-A", other, 0), zone(plain, "FW-PLAIN", null, 1)));
            check(content, plain, id, null, new Ctx(0, number, NONE, other));
            check(content, id, plain, null, new Ctx(0, number, other, NONE));
        }
        var content = new ZoneMatrixContent(List.of(zone(plain, "FW-PLAIN", null, 0), zone(plain2, "FW-PLAIN-2", null, 1)));
        check(content, plain, UNASSIGNED, null, new Ctx(0, 0, NONE, UNASSIGNED));
        check(content, UNASSIGNED, plain, null, new Ctx(0, 0, UNASSIGNED, NONE));
        check(content, plain, plain, null, new Ctx(0, 0, NONE, NONE));
        check(content, plain, plain2, null, new Ctx(0, 0, NONE, NONE));
        check(content, plain2, plain, null, new Ctx(0, 0, NONE, NONE));
    }

    /** One content holding every role twice, a role-less zone and UNASSIGNED: seed gives exactly the hand table's cells. */
    @Test void aFullContentSeedsExactlyTheExpectedCellSet() {
        List<ZoneMatrixContent.Zone> zones = new ArrayList<>();
        Map<String, String> roleByZone = new LinkedHashMap<>();
        int n = 0;
        for (String role : ROLES)
            for (int k = 0; k < 2; k++) {
                String id = String.format("00000000-0000-4000-8000-%012x", ++n);
                zones.add(zone(id, "FW-ZONE-" + n, role, n));
                roleByZone.put(id, role);
            }
        String plain = String.format("00000000-0000-4000-8000-%012x", ++n);
        zones.add(zone(plain, "FW-PLAIN", null, n));
        roleByZone.put(plain, NONE);
        var content = new ZoneMatrixContent(zones);
        Map<String, ZoneMatrixContent.Cell> cells = byPair(ZoneMatrixTemplate.seed(content));
        int expectedCells = 0;
        List<String> endpoints = new ArrayList<>(roleByZone.keySet());
        endpoints.add(UNASSIGNED);
        for (String s : endpoints)
            for (String d : endpoints) {
                Exp want = expected(s.equals(UNASSIGNED) ? UNASSIGNED : roleByZone.get(s), d.equals(UNASSIGNED) ? UNASSIGNED : roleByZone.get(d));
                Ctx ctx = new Ctx(0, 0, s.equals(UNASSIGNED) ? s : roleByZone.get(s), d.equals(UNASSIGNED) ? d : roleByZone.get(d));
                assertCell(want, cells.get(s + ">" + d), ctx);
                if (want != null) expectedCells++;
            }
        assertEquals(expectedCells, cells.size(), "no cell beyond the expected ones");
    }

    /**
     * Not a disagreement with the code but a gap in the contract: section 6.1 uses "production roles" without listing
     * them. The class javadoc counts MANAGEMENT as one, so MANAGEMENT -> NON_PRODUCTION is DENY_ALL / HIGH (stricter than
     * the 'MANAGEMENT -> any role' ALLOW_LISTED row). Pinned as observed; a question for the Product Owner.
     */
    @Test void OBSERVED_managementCountsAsAProductionRoleForNonProduction() {
        var content = new ZoneMatrixContent(List.of(
                zone("00000000-0000-4000-8000-000000000001", "FW-MGMT", "MANAGEMENT", 0),
                zone("00000000-0000-4000-8000-000000000002", "FW-TEST", "NON_PRODUCTION", 1)));
        var decided = ZoneMatrixTemplate.decide(content, "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002");
        assertEquals("DENY_ALL", decided.orElseThrow().statement());
        assertEquals("HIGH", decided.orElseThrow().severity());
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Part 2: properties over seeded random contents.
    // ---------------------------------------------------------------------------------------------------------------

    private static final long[] SEEDS = {20261129L, 7L, 424242L};
    private static final int CONTENTS_PER_SEED = 500;

    /** A generated content: the role of every zone (null = none) and some pre-existing cells (tags; -1 = UNASSIGNED). */
    private record Spec(List<String> roles, List<int[]> priorCells) {}

    private static Spec spec(Random random) {
        int zones = 1 + random.nextInt(12);
        List<String> roles = new ArrayList<>();
        for (int i = 0; i < zones; i++) {
            int pick = random.nextInt(ROLES.size() + 1);
            roles.add(pick == ROLES.size() ? null : ROLES.get(pick));
        }
        List<int[]> cells = new ArrayList<>();
        if (random.nextBoolean()) {
            int count = 1 + random.nextInt(6);
            for (int i = 0; i < count; i++) cells.add(new int[] {random.nextInt(zones + 1) - 1, random.nextInt(zones + 1) - 1, random.nextInt(3)});
        }
        return new Spec(roles, cells);
    }

    /** Builds the content from the spec; {@code order} is the position of tag i in the list, {@code ids}/{@code names} per tag. */
    private static ZoneMatrixContent build(Spec spec, List<String> ids, List<String> names, List<Integer> order) {
        List<ZoneMatrixContent.Zone> zones = new ArrayList<>();
        for (int position : order) zones.add(zone(ids.get(position), names.get(position), spec.roles().get(position), position));
        String[] statements = {"DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY"};
        Map<String, ZoneMatrixContent.Cell> prior = new LinkedHashMap<>();
        for (int[] c : spec.priorCells()) {
            String s = c[0] < 0 ? UNASSIGNED : ids.get(c[0]), d = c[1] < 0 ? UNASSIGNED : ids.get(c[1]);
            prior.put(s + ">" + d, new ZoneMatrixContent.Cell(s, d, statements[c[2]], List.of(), "LOW", "prior", "ref", "CONFIRMED", "actor-1", "2026-11-13T09:00:00Z"));
        }
        var matrix = new ZoneMatrixContent.Matrix("DENY_ALL", "MEDIUM", null, List.of(new ZoneMatrixContent.ServiceSet("web", List.of("tcp/443"))),
                new ArrayList<>(prior.values()));
        return new ZoneMatrixContent(zones, matrix);
    }

    private static List<String> freshIds(Random random, int count) {
        List<String> ids = new ArrayList<>();
        while (ids.size() < count) {
            String id = uuid(random);
            if (!ids.contains(id)) ids.add(id);
        }
        return ids;
    }

    private static List<String> names(String prefix, int count) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < count; i++) out.add(prefix + i);
        return out;
    }

    private static List<Integer> inOrder(int count) {
        List<Integer> out = new ArrayList<>();
        for (int i = 0; i < count; i++) out.add(i);
        return out;
    }

    /** The cells as tag-keyed strings, so two contents with different ids and names can be compared. */
    private static Set<String> tagged(ZoneMatrixContent.Matrix matrix, List<String> ids) {
        Set<String> out = new TreeSet<>();
        for (var cell : matrix.cells()) {
            String s = cell.source().equals(UNASSIGNED) ? "U" : String.valueOf(ids.indexOf(cell.source()));
            String d = cell.destination().equals(UNASSIGNED) ? "U" : String.valueOf(ids.indexOf(cell.destination()));
            out.add(s + ">" + d + "|" + cell.statement() + "|" + cell.severity() + "|" + cell.services() + "|" + cell.referenceStatus()
                    + "|" + cell.regulationReference() + "|" + cell.confirmedBy() + "|" + cell.confirmedAt() + "|" + cell.rationale());
        }
        return out;
    }

    private static final class Floors {
        int contents, endpointPairs, cellsChecked, noCell, withPrior, withRoleLess, withSameRole, withOnlyUnassignedAndOne;
        final Set<String> rolePairsSeen = new TreeSet<>();
        final Map<String, Integer> outcomes = new TreeMap<>();
    }

    @Test void seededRandomContentsFollowTheTableAndTheProperties() {
        for (long seed : SEEDS) {
            Random random = new Random(seed);
            Floors floors = new Floors();
            for (int number = 1; number <= CONTENTS_PER_SEED; number++) {
                Spec spec = spec(random);
                int count = spec.roles().size();
                List<String> ids = freshIds(random, count);
                List<Integer> order = inOrder(count);
                Collections.shuffle(order, random);
                var content = build(spec, ids, names("FW-ZONE-", count), order);
                content.validate(); // the generated content is a valid version content (names, ids, blocks, prior cells)
                floors.contents++;
                if (!spec.priorCells().isEmpty()) floors.withPrior++;
                if (spec.roles().contains(null)) floors.withRoleLess++;
                if (spec.roles().stream().filter(Objects::nonNull).distinct().count() < spec.roles().stream().filter(Objects::nonNull).count()) floors.withSameRole++;
                var seeded = ZoneMatrixTemplate.seed(content);
                Map<String, ZoneMatrixContent.Cell> cells = byPair(seeded); // at most one cell per ordered pair
                assertTrue(seeded.equals(ZoneMatrixTemplate.seed(content)), new Ctx(seed, number, "-", "-").msg("seed is deterministic"));
                content.withMatrix(seeded).validate(); // the seeded matrix is itself a valid matrix

                // shape (part 3 on every content): default, origin, references, service sets kept, nothing outside the endpoints
                Ctx shape = new Ctx(seed, number, "-", "-");
                assertEquals("DENY_ALL", seeded.defaultStatement(), shape.msg("default statement"));
                assertEquals("MEDIUM", seeded.defaultSeverity(), shape.msg("default severity"));
                assertTrue(new ZoneMatrixContent.TemplateOrigin(ZoneMatrixTemplate.NAME, ZoneMatrixTemplate.REVISION).equals(seeded.templateOrigin()), shape.msg("origin"));
                assertTrue(content.matrix().serviceSets().equals(seeded.serviceSets()), shape.msg("service sets kept"));
                Set<String> endpoints = new HashSet<>(content.endpoints());
                for (var cell : seeded.cells()) {
                    assertTrue(endpoints.contains(cell.source()) && endpoints.contains(cell.destination()), shape.msg("cell endpoint outside the content"));
                    assertEquals("EMPTY", cell.referenceStatus(), shape.msg("reference status"));
                }

                int emitted = 0;
                for (String s : content.endpoints())
                    for (String d : content.endpoints()) {
                        String sr = roleOf(content, s), dr = roleOf(content, d);
                        Ctx ctx = new Ctx(seed, number, sr, dr);
                        floors.endpointPairs++;
                        floors.rolePairsSeen.add(sr + ">" + dr);
                        Exp want = expected(sr, dr);
                        var cell = cells.get(s + ">" + d);
                        assertCell(want, cell, ctx);
                        if (want == null) floors.noCell++;
                        else { floors.cellsChecked++; emitted++; floors.outcomes.merge(want.toString(), 1, Integer::sum); }
                        // a pair with a role-less zone never gets a cell
                        if (sr.equals(NONE) || dr.equals(NONE)) assertNull(cell, ctx.msg("role-less zone got a cell"));
                        // UNASSIGNED never takes the diagonal; UNASSIGNED -> UNASSIGNED is DENY_ALL / MEDIUM
                        if (s.equals(UNASSIGNED) || d.equals(UNASSIGNED)) {
                            if (cell != null) assertNotEquals("ALLOW_ANY", cell.statement(), ctx.msg("UNASSIGNED took the diagonal"));
                        }
                        // the same zone with itself: the diagonal, stated explicitly per role
                        if (s.equals(d) && !s.equals(UNASSIGNED) && !sr.equals(NONE)) assertDiagonal(sr, cell, ctx);
                        // no looser than every matching general row; exact rows win; a cell exists iff some row matches
                        if (!sr.equals(NONE) && !dr.equals(NONE) && !(s.equals(UNASSIGNED) && d.equals(UNASSIGNED))) {
                            boolean assigned = !s.equals(UNASSIGNED) && !d.equals(UNASSIGNED);
                            String gs = s.equals(UNASSIGNED) ? "INTERNET_UNTRUSTED" : sr, gd = d.equals(UNASSIGNED) ? "INTERNET_UNTRUSTED" : dr;
                            List<General> general = matching(gs, gd, assigned);
                            boolean exact = EXACT.contains(gs + ">" + gd);
                            assertEquals(!general.isEmpty() || exact, cell != null, ctx.msg("a cell exists exactly where a row matches"));
                            if (cell != null && !exact)
                                for (General g : general) {
                                    int cs = ZoneMatrixContent.STATEMENTS.indexOf(cell.statement()), gs2 = ZoneMatrixContent.STATEMENTS.indexOf(g.statement());
                                    assertTrue(cs <= gs2, ctx.msg("cell " + cell.statement() + " is looser than matching row " + g.statement()));
                                    if (cs == gs2)
                                        assertTrue(ZoneMatrixContent.SEVERITIES.indexOf(cell.severity()) >= ZoneMatrixContent.SEVERITIES.indexOf(g.severity()),
                                                ctx.msg("equal statements: lower severity " + cell.severity() + " than matching row " + g.severity()));
                                }
                        }
                    }
                assertEquals(emitted, cells.size(), shape.msg("cells beyond the expected ones"));
                assertEquals("DENY_ALL", cells.get(UNASSIGNED + ">" + UNASSIGNED).statement(), shape.msg("UNASSIGNED -> UNASSIGNED"));
                assertEquals("MEDIUM", cells.get(UNASSIGNED + ">" + UNASSIGNED).severity(), shape.msg("UNASSIGNED -> UNASSIGNED"));

                // the pre-existing cells (including UNASSIGNED cells) never leak into the seed
                var withoutPrior = build(new Spec(spec.roles(), List.of()), ids, names("FW-ZONE-", count), order);
                assertTrue(tagged(ZoneMatrixTemplate.seed(withoutPrior), ids).equals(tagged(seeded, ids)), shape.msg("prior cells leaked into the seed"));

                // invariant under zone order and under renaming (new ids, new names, another order)
                List<String> otherIds = freshIds(random, count);
                List<Integer> otherOrder = inOrder(count);
                Collections.shuffle(otherOrder, random);
                var renamed = build(spec, otherIds, names("FW-OTHER-", count), otherOrder);
                assertTrue(tagged(seeded, ids).equals(tagged(ZoneMatrixTemplate.seed(renamed), otherIds)), shape.msg("cells changed under reorder / rename"));

                // adding an unrelated zone never changes the cells of the existing pairs
                if (count < 13) {
                    List<String> moreRoles = new ArrayList<>(spec.roles());
                    int pick = random.nextInt(ROLES.size() + 1);
                    moreRoles.add(pick == ROLES.size() ? null : ROLES.get(pick));
                    List<String> moreIds = new ArrayList<>(ids);
                    moreIds.add(uuid(random));
                    List<String> moreNames = names("FW-ZONE-", count + 1);
                    var bigger = build(new Spec(moreRoles, spec.priorCells()), moreIds, moreNames, inOrder(count + 1));
                    Set<String> before = tagged(seeded, ids);
                    Set<String> after = new TreeSet<>();
                    String added = String.valueOf(count);
                    for (String line : tagged(ZoneMatrixTemplate.seed(bigger), moreIds)) {
                        String pair = line.substring(0, line.indexOf('|'));
                        String[] ends = pair.split(">");
                        if (!ends[0].equals(added) && !ends[1].equals(added)) after.add(line);
                    }
                    assertTrue(before.equals(after), shape.msg("adding a zone changed the cells of the existing pairs"));
                }
            }
            // non-vacuity: the generator really produced what the properties talk about
            assertEquals(CONTENTS_PER_SEED, floors.contents);
            assertTrue(floors.withPrior >= 100, "seed " + seed + ": contents with prior cells " + floors.withPrior);
            assertTrue(floors.withRoleLess >= 100, "seed " + seed + ": contents with a role-less zone " + floors.withRoleLess);
            assertTrue(floors.withSameRole >= 100, "seed " + seed + ": contents with two zones of one role " + floors.withSameRole);
            assertTrue(floors.cellsChecked >= 1_000, "seed " + seed + ": cells checked " + floors.cellsChecked);
            assertTrue(floors.noCell >= 500, "seed " + seed + ": no-cell pairs checked " + floors.noCell);
            for (String s : ROLES)
                for (String d : ROLES) assertTrue(floors.rolePairsSeen.contains(s + ">" + d), "seed " + seed + ": role pair never generated " + s + ">" + d);
            for (String role : ROLES) {
                assertTrue(floors.rolePairsSeen.contains(UNASSIGNED + ">" + role), "seed " + seed + ": UNASSIGNED>" + role);
                assertTrue(floors.rolePairsSeen.contains(role + ">" + UNASSIGNED), "seed " + seed + ": " + role + ">UNASSIGNED");
                assertTrue(floors.rolePairsSeen.contains(NONE + ">" + role) && floors.rolePairsSeen.contains(role + ">" + NONE), "seed " + seed + ": role-less pairs with " + role);
            }
            assertTrue(floors.rolePairsSeen.contains(NONE + ">" + NONE), "role-less to role-less");
            assertTrue(floors.rolePairsSeen.contains(NONE + ">" + UNASSIGNED) && floors.rolePairsSeen.contains(UNASSIGNED + ">" + NONE));
            for (String outcome : List.of("DENY_ALL/CRITICAL", "DENY_ALL/HIGH", "DENY_ALL/MEDIUM", "ALLOW_LISTED/HIGH", "ALLOW_LISTED/MEDIUM", "ALLOW_ANY/LOW"))
                assertTrue(floors.outcomes.getOrDefault(outcome, 0) >= 50, "seed " + seed + ": outcome " + outcome + " " + floors.outcomes);
        }
    }

    /** The diagonal of one assigned zone with itself, per role, from the table text. */
    private static void assertDiagonal(String role, ZoneMatrixContent.Cell cell, Ctx ctx) {
        switch (role) {
            // 'PARTNER -> any role except DMZ' (DENY_ALL, CRITICAL) is stricter than the diagonal ALLOW_ANY.
            case "PARTNER" -> { assertEquals("DENY_ALL", cell.statement(), ctx.msg("PARTNER diagonal")); assertEquals("CRITICAL", cell.severity(), ctx.msg("PARTNER diagonal")); }
            // 'MANAGEMENT -> any role' (ALLOW_LISTED, MEDIUM) is stricter than the diagonal ALLOW_ANY.
            case "MANAGEMENT" -> { assertEquals("ALLOW_LISTED", cell.statement(), ctx.msg("MANAGEMENT diagonal")); assertEquals("MEDIUM", cell.severity(), ctx.msg("MANAGEMENT diagonal")); }
            // no stricter general row matches the other six: the diagonal ALLOW_ANY / LOW stands
            default -> { assertEquals("ALLOW_ANY", cell.statement(), ctx.msg("diagonal")); assertEquals("LOW", cell.severity(), ctx.msg("diagonal")); }
        }
    }

    /** ALLOW_ANY / LOW is emitted exactly where the diagonal is the only matching row. */
    @Test void allowAnyAppearsOnlyOnTheDiagonalWhereNoStricterRowMatches() {
        for (String role : ROLES) {
            boolean stricter = matching(role, role, true).stream().anyMatch(g -> !g.diagonal());
            Exp want = ROLE_TABLE.get(role + ">" + role);
            assertEquals(!stricter, want.statement().equals("ALLOW_ANY"), role);
        }
        for (var entry : ROLE_TABLE.entrySet()) {
            String[] pair = entry.getKey().split(">");
            if (entry.getValue() != null && entry.getValue().statement().equals("ALLOW_ANY")) assertEquals(pair[0], pair[1], entry.getKey() + ": ALLOW_ANY off the diagonal");
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Part 3: determinism and shape, and the failure message.
    // ---------------------------------------------------------------------------------------------------------------

    @Test void seedingTheSameContentTwiceGivesEqualOutputAndTheVersionDefaultIsDenyAllMedium() {
        var zones = new ArrayList<ZoneMatrixContent.Zone>();
        for (int i = 0; i < ROLES.size(); i++) zones.add(zone(String.format("00000000-0000-4000-8000-%012x", i + 1), "FW-ZONE-" + i, ROLES.get(i), i));
        var content = new ZoneMatrixContent(zones);
        var first = ZoneMatrixTemplate.seed(content);
        assertEquals(first, ZoneMatrixTemplate.seed(content));
        assertEquals("DENY_ALL", first.defaultStatement());
        assertEquals("MEDIUM", first.defaultSeverity());
        assertEquals("DENY_ALL", ZoneMatrixContent.Matrix.initial().defaultStatement());
        assertEquals(new ZoneMatrixContent.TemplateOrigin(ZoneMatrixTemplate.NAME, ZoneMatrixTemplate.REVISION), first.templateOrigin());
        assertEquals("2026-11-13.2", ZoneMatrixTemplate.REVISION, "a revision bump must come with a new oracle table");
        // the seed leaves the input untouched
        assertEquals(ZoneMatrixContent.Matrix.initial(), content.matrix());
        // an empty content seeds only UNASSIGNED -> UNASSIGNED
        var empty = ZoneMatrixTemplate.seed(ZoneMatrixContent.empty());
        assertEquals(1, empty.cells().size());
        assertEquals("DENY_ALL", empty.cells().get(0).statement());
        assertEquals("MEDIUM", empty.cells().get(0).severity());
    }

    @Test void aFailureMessageNamesSeedContentAndRolePairAndNeverAFreeTextValue() {
        String secretName = "FW-FREE-TEXT-ZONE-NAME-7f3a";
        var content = new ZoneMatrixContent(List.of(
                zone("00000000-0000-4000-8000-000000000001", secretName, "DATABASE", 0),
                zone("00000000-0000-4000-8000-000000000002", secretName + "-2", "USER", 1)));
        Ctx ctx = new Ctx(424242L, 17, "DATABASE", "USER");
        // a deliberately wrong expectation (DATABASE -> USER has no cell)
        AssertionError error = assertThrows(AssertionError.class, () -> check(content,
                "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", new Exp("DENY_ALL", "HIGH"), ctx));
        assertTrue(error.getMessage().contains("seed=424242"), error.getMessage());
        assertTrue(error.getMessage().contains("content=17"), error.getMessage());
        assertTrue(error.getMessage().contains("pair=DATABASE->USER"), error.getMessage());
        assertFalse(error.getMessage().contains(secretName), error.getMessage());
        assertFalse(error.getMessage().contains("00000000-0000-4000"), "no zone id either");
        // and a wrong expectation of the other kind: a cell where none was expected
        var apps = new ZoneMatrixContent(List.of(
                zone("00000000-0000-4000-8000-000000000001", secretName, "USER", 0),
                zone("00000000-0000-4000-8000-000000000002", secretName + "-2", "APPLICATION", 1)));
        AssertionError other = assertThrows(AssertionError.class, () -> check(apps,
                "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", null, new Ctx(1, 2, "USER", "APPLICATION")));
        assertTrue(other.getMessage().contains("seed=1") && other.getMessage().contains("content=2") && other.getMessage().contains("pair=USER->APPLICATION"), other.getMessage());
        assertFalse(other.getMessage().contains(secretName), other.getMessage());
    }
}
