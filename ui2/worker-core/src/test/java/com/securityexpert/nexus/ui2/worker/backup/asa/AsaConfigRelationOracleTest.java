package com.securityexpert.nexus.ui2.worker.backup.asa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.securityexpert.nexus.ui2.worker.backup.asa.AsaConfigRelation.Result;

/**
 * A seeded generative oracle for {@link AsaConfigRelation#compare}, written from the class javadoc contract and from
 * {@code docs/design/OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md} (how the relation feeds a policy-install
 * state: a false MATCH hides unsaved changes), not from the implementation. Automated validation only: the mask token is still
 * an assumption that the Product Owner's live counts-only run (run sheet section 4) has to confirm.
 *
 * <p>Each case builds a synthetic base configuration (20 to 400 lines, unique lines, RFC 5737 addresses, FW-TANGO names, secrets
 * generated at run time), renders a running text (secrets in clear) and a startup text (secrets replaced by the mask, own header
 * lines), applies mutations whose effect is known by construction, and compares the relation with the independently computed
 * expectation. The model counts a mutation like this: one inserted or deleted line is one difference; an edited line is a deleted
 * plus an inserted line; a secret-bearing line that is untouched is one equal-by-mask pair; a moved line costs two differences
 * (a move across secret-bearing lines may cost more, because every secret line is unequal as raw text; that is bounded, and it
 * stays a MISMATCH). Failure messages carry only the seed, the case kind and the case number, never a line of text.</p>
 */
class AsaConfigRelationOracleTest {

    private static final String M = AsaConfigRelation.MASK;
    private static final int CASES_PER_KIND = 40;
    private static final String ALNUM = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    // ------------------------------------------------------------------ the generator ------------------------------

    /** One configuration line; {@code mid} is the secret (running), the mask (startup) or empty (plain line). */
    record Row(int id, String pre, String mid, String post, boolean secret) {
        String text() {
            return pre + mid + post;
        }

        Row withMid(String m) {
            return new Row(id, pre, m, post, secret);
        }
    }

    record Base(List<Row> running, List<Row> startup, int secrets) { }

    static String secretValue(Random rnd, boolean withSpace) {
        int len = 5 + rnd.nextInt(8);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) {
            sb.append(ALNUM.charAt(rnd.nextInt(ALNUM.length())));
        }
        if (withSpace) {
            sb.setCharAt(1 + rnd.nextInt(len - 2), ' ');
        }
        return sb.toString();
    }

    /** Builds a base configuration; every plain line except the "!" separators is unique. */
    static final class Gen {
        final Random rnd;
        final boolean separators;
        final List<Row> run = new ArrayList<>();
        final List<Row> start = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        int id = 1;
        int uniq = 0;
        int cryptoN = 0;
        int secrets = 0;
        boolean enableUsed;
        boolean passwdUsed;
        boolean failoverUsed;
        boolean communityUsed;

        Gen(Random rnd, boolean separators) {
            this.rnd = rnd;
            this.separators = separators;
        }

        void plain(String text) {
            String t = text;
            if (!t.equals("!") && !seen.add(t)) {
                t = t + "-d" + (++uniq);
                seen.add(t);
            }
            Row r = new Row(id++, t, "", "", false);
            run.add(r);
            start.add(r);
        }

        void secret(String pre, String post) {
            run.add(new Row(id, pre, secretValue(rnd, rnd.nextInt(4) == 0), post, true));
            start.add(new Row(id, pre, M, post, true));
            id++;
            secrets++;
        }

        void users(int n) {
            for (int i = 0; i < n; i++) {
                secret("username FW-TANGO-" + (++uniq) + "-adm password ", " privilege " + (1 + rnd.nextInt(15)));
            }
        }

        void iface() {
            int u = ++uniq;
            plain("interface GigabitEthernet0/" + u);
            plain(" nameif if" + u);
            plain(" security-level " + rnd.nextInt(100));
            plain(" ip address 192.0.2." + (1 + rnd.nextInt(250)) + " 255.255.255.0 tag" + u);
        }

        void object() {
            int u = ++uniq;
            plain("object network FW-TANGO-obj" + u);
            plain(rnd.nextBoolean() ? " host 192.0.2." + (1 + rnd.nextInt(250)) + " n" + u
                    : " subnet 198.51.100.0 255.255.255.0 n" + u);
        }

        void group() {
            int u = ++uniq;
            plain("object-group network GRP-" + u);
            int n = 1 + rnd.nextInt(5);
            for (int i = 0; i < n; i++) {
                plain(" network-object object FW-TANGO-obj" + (++uniq));
            }
        }

        void acl() {
            int n = 1 + rnd.nextInt(5);
            for (int i = 0; i < n; i++) {
                plain("access-list ACL-" + (++uniq) + " extended permit tcp host 192.0.2." + (1 + rnd.nextInt(250))
                        + " host 198.51.100." + (1 + rnd.nextInt(250)) + " eq " + (1 + rnd.nextInt(65000)));
            }
        }

        void secretBlock() {
            int u = ++uniq;
            switch (rnd.nextInt(10)) {
                case 0 -> users(2 + rnd.nextInt(5));
                case 1 -> secret("snmp-server host if" + u + " 192.0.2." + (1 + rnd.nextInt(250)) + " community ", " version 2c");
                case 2 -> {
                    plain("tunnel-group 198.51.100." + (1 + rnd.nextInt(250)) + " type-" + u + " ipsec-attributes");
                    secret(" ikev1 pre-shared-key ", "");
                    if (rnd.nextBoolean()) {
                        secret(" ikev2 remote-authentication pre-shared-key ", "");
                    }
                }
                case 3 -> {
                    plain("aaa-server RAD-" + u + " (inside) host 198.51.100." + (1 + rnd.nextInt(250)));
                    secret(" key ", "");
                    plain(" timeout " + (1 + rnd.nextInt(30)));
                }
                case 4 -> {
                    if (cryptoN < 240) {
                        secret("crypto isakmp key ", " address 203.0.113." + (1 + cryptoN++));
                    } else {
                        users(1);
                    }
                }
                case 5 -> secret("ntp authentication-key " + u + " md5 ", "");
                case 6 -> {
                    if (!enableUsed) {
                        enableUsed = true;
                        secret("enable password ", "");
                    } else if (!passwdUsed) {
                        passwdUsed = true;
                        secret("passwd ", "");
                    } else if (!failoverUsed) {
                        failoverUsed = true;
                        secret("failover key ", "");
                    } else if (!communityUsed) {
                        communityUsed = true;
                        secret("snmp-server community ", "");
                    } else {
                        users(1);
                    }
                }
                case 7 -> secret("aaa-server RAD-S" + u + " (inside) host 198.51.100." + (1 + rnd.nextInt(250)) + " key ",
                        " timeout 10");
                case 8 -> {
                    plain("aaa-server LDAP-" + u + " (inside) host 198.51.100." + (1 + rnd.nextInt(250)));
                    secret(" ldap-login-password ", "");
                }
                default -> {
                    plain("interface GigabitEthernet1/" + u);
                    plain(" nameif ospf" + u);
                    secret(rnd.nextBoolean() ? " ospf authentication-key " : " ospf message-digest-key 1 md5 ", "");
                }
            }
        }
    }

    static Base base(Random rnd, int target, boolean separators) {
        Gen g = new Gen(rnd, separators);
        g.run.add(new Row(0, "ASA Version 9.22(1)", "", "", false));
        g.start.add(g.run.get(0));
        g.plain("hostname FW-TANGO-" + (10 + rnd.nextInt(80)));
        // a run of adjacent secret lines in every configuration: the shape a reorder inside one block would hide in
        g.users(3);
        while (g.run.size() < target && g.run.size() + 9 <= 400) {
            switch (rnd.nextInt(7)) {
                case 0, 1 -> g.iface();
                case 2 -> g.object();
                case 3 -> g.group();
                case 4 -> g.acl();
                default -> g.secretBlock();
            }
            if (separators) {
                g.plain("!");
            }
        }
        return new Base(g.run, g.start, g.secrets);
    }

    // ------------------------------------------------------------------ rendering ---------------------------------

    static String render(List<Row> rows, Random rnd, boolean running, boolean noise) {
        String nl = noise && rnd.nextInt(4) == 0 ? "\r\n" : "\n";
        StringBuilder sb = new StringBuilder();
        sb.append(": Saved").append(nl);
        if (running) {
            sb.append(": Hardware:   FPR4112").append(nl).append(":").append(nl);
        } else {
            sb.append(": Written by enable_15 at 10:00:00.000 UTC Mon Nov 16 2026").append(nl);
        }
        for (Row r : rows) {
            if (noise) {
                int roll = rnd.nextInt(100);
                if (roll < 4) {
                    sb.append(rnd.nextBoolean() ? "" : "   \t").append(nl);
                } else if (roll < 7) {
                    sb.append(rnd.nextBoolean() ? ": Last configuration change at 10:0" + rnd.nextInt(10) : ":").append(nl);
                } else if (roll < 9) {
                    sb.append("Cryptochecksum:").append(hex(rnd)).append(nl);
                }
            }
            sb.append(r.text());
            if (noise && rnd.nextInt(100) < 8) {
                sb.append(rnd.nextBoolean() ? "   " : " \t ");
            }
            sb.append(nl);
        }
        sb.append("Cryptochecksum:").append(hex(rnd)).append(nl);
        if (running) {
            sb.append(": end").append(nl);
        }
        return sb.toString();
    }

    static String hex(Random rnd) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            sb.append("0123456789abcdef".charAt(rnd.nextInt(16)));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ the keyword model -------------------------

    /** The command keyword the contract names: the first word of the top-level command, "other" for a non-command word. */
    static String kwOfText(String text) {
        String[] w = text.trim().split("\\s+");
        String first = w[0];
        if (first.equals("no") && w.length > 1) {
            first = w[1];
        }
        return first.matches("[a-z][a-z-]{0,23}") ? first : "other";
    }

    static String kwAt(List<Row> rows, int idx) {
        for (int i = idx; i >= 0; i--) {
            String t = rows.get(i).text();
            if (!t.startsWith(" ")) {
                return kwOfText(t);
            }
        }
        return "other";
    }

    // ------------------------------------------------------------------ the mutations -----------------------------

    enum Kind {
        NONE, COSMETIC, ODD_SECRET_VALUES, SECRET_IS_MASK,
        INSERT_RUNNING, INSERT_STARTUP, DELETE_RUNNING, DELETE_STARTUP, EDIT_RUNNING, EDIT_STARTUP,
        MOVE_RUNNING, MOVE_STARTUP, EXTRA_SECRET_LINE, FIXED_PIECE_NEXT_TO_MASK, EMPTY_SECRET, MIXED,
        SEPARATORS_NONE, SEPARATORS_MIXED, NOT_EVALUABLE
    }

    static final String[] COMMANDS = {"route", "logging", "ntp", "snmp-server", "ssh", "http", "telnet", "mtu", "timeout", "arp"};

    /** The mutated pair of sides with the expectation computed by construction. */
    static final class Work {
        final Random rnd;
        final Base base;
        final List<Row> run;
        final List<Row> start;
        final Set<Integer> touched = new HashSet<>();
        int dMin;
        int dMax;
        int lost;
        int ops;
        int nextNeg = -1;
        int uniq = 100000;
        boolean maskExact = true;
        String lastKw;
        int sameRunMoves;

        Work(Random rnd, Base b) {
            this.rnd = rnd;
            this.base = b;
            this.run = new ArrayList<>(b.running());
            this.start = new ArrayList<>(b.startup());
        }

        List<Row> side(boolean running) {
            return running ? run : start;
        }

        /** An untouched, non-header row of the side; -1 when none. */
        int pick(List<Row> l, boolean secretOnly) {
            List<Integer> c = new ArrayList<>();
            for (int i = 0; i < l.size(); i++) {
                Row r = l.get(i);
                if (r.id() > 0 && !touched.contains(r.id()) && (!secretOnly || r.secret())) {
                    c.add(i);
                }
            }
            return c.isEmpty() ? -1 : c.get(rnd.nextInt(c.size()));
        }

        void insertPlain(boolean running) {
            List<Row> l = side(running);
            int pos = rnd.nextInt(l.size() + 1);
            String t = COMMANDS[rnd.nextInt(COMMANDS.length)] + " X-" + (uniq++) + " 192.0.2." + (1 + rnd.nextInt(250));
            l.add(pos, new Row(nextNeg--, t, "", "", false));
            lastKw = kwAt(l, pos);
            dMin++;
            dMax++;
            ops++;
        }

        void insertSecret(boolean running) {
            List<Row> l = side(running);
            int pos = rnd.nextInt(l.size() + 1);
            int u = uniq++;
            String pre;
            String post;
            switch (rnd.nextInt(4)) {
                case 0 -> {
                    pre = "username FW-TANGO-n" + u + "-adm password ";
                    post = " privilege 15";
                }
                case 1 -> {
                    pre = "snmp-server host nif" + u + " 192.0.2." + (1 + rnd.nextInt(250)) + " community ";
                    post = " version 2c";
                }
                case 2 -> {
                    pre = "crypto isakmp key ";
                    post = " address 203.0.113." + (1 + (u % 250)) + " nif" + u;
                }
                default -> {
                    pre = "ntp authentication-key " + (1000 + u) + " md5 ";
                    post = "";
                }
            }
            l.add(pos, new Row(nextNeg--, pre, running ? secretValue(rnd, false) : M, post, true));
            lastKw = kwAt(l, pos);
            dMin++;
            dMax++;
            ops++;
        }

        void delete(boolean running) {
            List<Row> l = side(running);
            int i = pick(l, false);
            if (i < 0) {
                return;
            }
            Row r = l.get(i);
            lastKw = kwAt(l, i);
            l.remove(i);
            touched.add(r.id());
            if (r.secret()) {
                lost++;
            }
            dMin++;
            dMax++;
            ops++;
        }

        void edit(boolean running, boolean secretOnly) {
            List<Row> l = side(running);
            int i = pick(l, secretOnly);
            if (i < 0) {
                return;
            }
            Row r = l.get(i);
            Row n;
            if (!r.secret()) {
                n = new Row(r.id(), r.pre() + "-chg" + (uniq++), "", "", false);
            } else {
                boolean prefix = r.post().isEmpty() || (running ? rnd.nextBoolean() : rnd.nextBoolean());
                if (prefix) {
                    // the first word of the command gets a suffix: the fixed text differs, the secret/mask is untouched
                    n = new Row(r.id(), r.pre().replaceFirst("([a-z]+)", "$1x"), r.mid(), r.post(), true);
                } else {
                    n = new Row(r.id(), r.pre(), r.mid(), r.post() + "-chg" + (uniq++), true);
                }
                lost++;
            }
            l.set(i, n);
            touched.add(r.id());
            dMin += 2;
            dMax += 2;
            ops++;
        }

        void move(boolean running) {
            List<Row> l = side(running);
            int i = pick(l, rnd.nextInt(3) != 0 && l.stream().anyMatch(Row::secret));
            if (i < 0) {
                return;
            }
            int j;
            if (rnd.nextBoolean()) {
                int d = 1 + rnd.nextInt(3);
                j = Math.max(0, Math.min(l.size() - 1, rnd.nextBoolean() ? i + d : i - d));
            } else {
                j = rnd.nextInt(l.size());
            }
            if (j == i) {
                j = (i + 1) % l.size();
            }
            Row mv = l.get(i);
            int lo = j > i ? i + 1 : j;
            int hi = j > i ? j : i - 1;
            int cross = 0;
            for (int k = lo; k <= hi; k++) {
                if (l.get(k).secret()) {
                    cross++;
                }
            }
            l.remove(i);
            l.add(j, mv);
            touched.add(mv.id());
            dMin += 2;
            if (cross == 0) {
                dMax += 2;
                if (mv.secret()) {
                    lost++;
                }
            } else {
                dMax += 2 + 2 * cross;
                maskExact = false;
                if (mv.secret()) {
                    sameRunMoves++;
                }
            }
            ops++;
        }

        void randomOp(boolean allowSecretInsert) {
            boolean running = rnd.nextBoolean();
            switch (rnd.nextInt(allowSecretInsert ? 4 : 3)) {
                case 0 -> insertPlain(running);
                case 1 -> delete(running);
                case 2 -> edit(running, false);
                default -> insertSecret(running);
            }
        }
    }

    /** One generated case with its independently computed expectation. */
    static final class Case {
        final String label;
        final Kind kind;
        String running;
        String startup;
        Result expected;
        int dMin;
        int dMax;
        int maskOnly = -1;
        int maskMax;
        Map<String, Integer> kwExact;
        List<Row> runRows;
        List<Row> startRows;
        Set<String> vocab = new HashSet<>();
        int baseSize;
        int sameRunMoves;

        Case(String label, Kind kind) {
            this.label = label;
            this.kind = kind;
        }
    }

    static Case build(Kind kind, Random rnd, String label) {
        int target = switch (rnd.nextInt(4)) {
            case 0 -> 20 + rnd.nextInt(30);
            case 1 -> 350 + rnd.nextInt(51);
            default -> 20 + rnd.nextInt(381);
        };
        boolean sep = kind == Kind.SEPARATORS_NONE || kind == Kind.SEPARATORS_MIXED;
        Base b = base(rnd, target, sep);
        Work w = new Work(rnd, b);
        Case c = new Case(label, kind);
        c.baseSize = b.running().size();
        c.maskMax = b.secrets();
        boolean noise = rnd.nextInt(10) < 3;
        c.expected = Result.MISMATCH;
        switch (kind) {
            case NONE, SEPARATORS_NONE -> c.expected = Result.MATCH;
            case COSMETIC -> {
                c.expected = Result.MATCH;
                noise = true;
            }
            case ODD_SECRET_VALUES -> {
                c.expected = Result.MATCH;
                for (int i = 0; i < w.run.size(); i++) {
                    Row r = w.run.get(i);
                    if (r.secret() && rnd.nextInt(2) == 0) {
                        String v = switch (rnd.nextInt(3)) {
                            case 0 -> secretValue(rnd, true) + " " + secretValue(rnd, false);
                            case 1 -> "ab" + M + "cd";
                            default -> r.post().isBlank() ? "zz tail" : r.post().strip() + " tail";
                        };
                        w.run.set(i, r.withMid(v));
                    }
                }
            }
            case SECRET_IS_MASK -> {
                // the clear value is the mask token itself: the two lines are textually equal, not an equal-by-mask pair
                c.expected = Result.MATCH;
                int n = 1 + rnd.nextInt(3);
                for (int k = 0; k < n; k++) {
                    int i = w.pick(w.run, true);
                    if (i >= 0) {
                        w.touched.add(w.run.get(i).id());
                        w.run.set(i, w.run.get(i).withMid(M));
                        w.lost++;
                    }
                }
            }
            case EMPTY_SECRET -> {
                int n = 1 + rnd.nextInt(3);
                for (int k = 0; k < n; k++) {
                    int i = w.pick(w.run, true);
                    if (i >= 0) {
                        w.touched.add(w.run.get(i).id());
                        w.run.set(i, w.run.get(i).withMid(""));
                        w.lost++;
                        w.dMin += 2;
                        w.dMax += 2;
                        w.ops++;
                    }
                }
            }
            case INSERT_RUNNING, INSERT_STARTUP -> {
                for (int k = 1 + rnd.nextInt(3); k > 0; k--) {
                    if (rnd.nextInt(4) == 0) {
                        w.insertSecret(kind == Kind.INSERT_RUNNING);
                    } else {
                        w.insertPlain(kind == Kind.INSERT_RUNNING);
                    }
                }
            }
            case DELETE_RUNNING, DELETE_STARTUP -> {
                for (int k = 1 + rnd.nextInt(3); k > 0; k--) {
                    w.delete(kind == Kind.DELETE_RUNNING);
                }
            }
            case EDIT_RUNNING, EDIT_STARTUP -> {
                for (int k = 1 + rnd.nextInt(2); k > 0; k--) {
                    w.edit(kind == Kind.EDIT_RUNNING, false);
                }
            }
            case MOVE_RUNNING, MOVE_STARTUP -> w.move(kind == Kind.MOVE_RUNNING);
            case EXTRA_SECRET_LINE -> {
                for (int k = 1 + rnd.nextInt(2); k > 0; k--) {
                    w.insertSecret(rnd.nextBoolean());
                }
            }
            case FIXED_PIECE_NEXT_TO_MASK -> {
                for (int k = 1 + rnd.nextInt(2); k > 0; k--) {
                    w.edit(rnd.nextBoolean(), true);
                }
            }
            case MIXED -> {
                for (int k = 1 + rnd.nextInt(4); k > 0; k--) {
                    w.randomOp(true);
                }
            }
            case SEPARATORS_MIXED -> {
                for (int k = 1 + rnd.nextInt(3); k > 0; k--) {
                    w.randomOp(false);
                }
                w.maskExact = false;
            }
            case NOT_EVALUABLE -> {
                return notEvaluable(c, w, rnd);
            }
            default -> throw new IllegalStateException();
        }
        if (c.expected == Result.MISMATCH && w.dMax == 0) {
            w.insertPlain(rnd.nextBoolean());
        }
        c.dMin = w.dMin;
        c.dMax = w.dMax;
        if (kind == Kind.SEPARATORS_MIXED) {
            // with duplicate separator lines the alignment is ambiguous: only the sound direction is asserted
            c.dMin = 1;
            c.dMax = Integer.MAX_VALUE;
        }
        c.maskOnly = w.maskExact ? b.secrets() - w.lost : -1;
        if (w.ops == 1 && (kind == Kind.INSERT_RUNNING || kind == Kind.INSERT_STARTUP || kind == Kind.DELETE_RUNNING
                || kind == Kind.DELETE_STARTUP || kind == Kind.EXTRA_SECRET_LINE || kind == Kind.MIXED)
                && w.dMax == 1) {
            c.kwExact = Map.of(w.lastKw, 1);
        }
        c.sameRunMoves = w.sameRunMoves;
        c.runRows = w.run;
        c.startRows = w.start;
        for (List<Row> l : List.of(b.running(), b.startup(), w.run, w.start)) {
            for (Row r : l) {
                if (!r.text().startsWith(" ")) {
                    c.vocab.add(kwOfText(r.text()));
                }
            }
        }
        c.vocab.add("other");
        c.running = render(w.run, rnd, true, noise);
        c.startup = render(w.start, rnd, false, noise);
        return c;
    }

    static Case notEvaluable(Case c, Work w, Random rnd) {
        c.expected = Result.NOT_EVALUABLE;
        List<Row> noAsa = new ArrayList<>(w.run);
        noAsa.remove(0);
        String good = render(w.start, rnd, false, false);
        String goodRunning = render(w.run, rnd, true, false);
        switch (rnd.nextInt(10)) {
            case 0 -> {
                c.running = null;
                c.startup = good;
            }
            case 1 -> {
                c.running = goodRunning;
                c.startup = null;
            }
            case 2 -> {
                c.running = "";
                c.startup = good;
            }
            case 3 -> {
                c.running = goodRunning;
                c.startup = "  \n\t\n   ";
            }
            case 4 -> {
                c.running = render(noAsa, rnd, true, false);
                c.startup = good;
            }
            case 5 -> {
                List<Row> s = new ArrayList<>(w.start);
                s.remove(0);
                c.running = goodRunning;
                c.startup = render(s, rnd, false, false);
            }
            case 6 -> {
                c.running = "ERROR: no configuration is available\n";
                c.startup = good;
            }
            case 7 -> {
                c.running = null;
                c.startup = null;
            }
            case 8 -> {
                // the version text exists only in a header line, which the normalisation drops
                List<Row> s = new ArrayList<>(w.start);
                s.remove(0);
                c.running = goodRunning;
                c.startup = ": ASA Version 9.22(1)\n" + render(s, rnd, false, false);
            }
            default -> {
                c.running = "   ";
                c.startup = "";
            }
        }
        return c;
    }

    // ------------------------------------------------------------------ the oracle --------------------------------

    static final class Stats {
        final Map<Kind, Integer> perKind = new EnumMap<>(Kind.class);
        int match;
        int mismatch;
        int notEvaluable;
        int minSize = Integer.MAX_VALUE;
        int maxSize;
        int withSecrets;
        int sameRunMoves;
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 7L})
    void theGeneratedCasesAgreeWithTheContractModel(long seed) {
        Random rnd = new Random(seed);
        Stats st = new Stats();
        for (int round = 0; round < CASES_PER_KIND; round++) {
            for (Kind kind : Kind.values()) {
                Case c = build(kind, rnd, "seed=" + seed + " kind=" + kind + " round=" + round);
                check(c, st);
            }
        }
        // non-vacuity floors
        assertTrue(st.mismatch >= 200, "mismatch cases: " + st.mismatch);
        assertTrue(st.match >= 100, "match cases: " + st.match);
        for (Kind kind : Kind.values()) {
            assertTrue(st.perKind.getOrDefault(kind, 0) >= 15, "kind " + kind + " reached " + st.perKind.get(kind));
        }
        assertTrue(st.notEvaluable >= 15, "not evaluable cases: " + st.notEvaluable);
        assertTrue(st.minSize <= 30 && st.maxSize >= 380, "size range " + st.minSize + ".." + st.maxSize);
        assertTrue(st.withSecrets >= (st.match + st.mismatch) * 9 / 10, "cases with secret lines: " + st.withSecrets);
        assertTrue(st.sameRunMoves >= 10, "secret lines moved across other secret lines: " + st.sameRunMoves);
    }

    private static void check(Case c, Stats st) {
        st.perKind.merge(c.kind, 1, Integer::sum);
        AsaConfigRelation r = AsaConfigRelation.compare(c.running, c.startup);
        assertEquals(r, AsaConfigRelation.compare(c.running, c.startup), c.label + ": deterministic");
        // the soundness direction first: a case with a non-mask difference is never read as a MATCH
        if (c.expected == Result.MISMATCH) {
            assertNotEquals(Result.MATCH, r.result(), c.label + ": a real difference was read as MATCH");
            st.mismatch++;
        }
        assertEquals(c.expected, r.result(), c.label + ": result");
        if (c.expected == Result.NOT_EVALUABLE) {
            st.notEvaluable++;
            assertEquals(0, r.linesCompared(), c.label);
            assertEquals(0, r.linesDiffering(), c.label);
            assertEquals(0, r.linesEqualOnlyByMask(), c.label);
            assertTrue(r.differingKeywords().isEmpty(), c.label);
            return;
        }
        if (c.expected == Result.MATCH) {
            st.match++;
        }
        st.minSize = Math.min(st.minSize, c.baseSize);
        st.maxSize = Math.max(st.maxSize, c.baseSize);
        if (c.maskMax > 0) {
            st.withSecrets++;
        }
        st.sameRunMoves += c.sameRunMoves;
        assertTrue(r.linesDiffering() >= c.dMin && r.linesDiffering() <= c.dMax,
                c.label + ": linesDiffering " + r.linesDiffering() + " expected " + c.dMin + ".." + c.dMax);
        if (c.maskOnly >= 0) {
            assertEquals(c.maskOnly, r.linesEqualOnlyByMask(), c.label + ": linesEqualOnlyByMask");
        } else {
            assertTrue(r.linesEqualOnlyByMask() <= c.maskMax, c.label + ": linesEqualOnlyByMask above the secret line count");
        }
        assertEquals(Math.max(c.runRows.size(), c.startRows.size()), r.linesCompared(), c.label + ": linesCompared");
        // keywords: command words only, bounded, never a value, and consistent with the count
        Map<String, Integer> kw = r.differingKeywords();
        assertTrue(kw.size() <= AsaConfigRelation.TOP_KEYWORDS, c.label + ": keyword count");
        int sum = 0;
        for (Map.Entry<String, Integer> e : kw.entrySet()) {
            assertTrue(e.getKey().matches("[a-z][a-z-]{0,23}|other"), c.label + ": keyword shape");
            assertTrue(c.vocab.contains(e.getKey()), c.label + ": keyword is not a command word of the configuration");
            assertTrue(e.getValue() > 0, c.label);
            sum += e.getValue();
        }
        assertTrue(sum <= r.linesDiffering(), c.label + ": keyword counts exceed linesDiffering");
        if (kw.size() < AsaConfigRelation.TOP_KEYWORDS) {
            assertEquals(r.linesDiffering(), sum, c.label + ": keyword counts add up to linesDiffering");
        }
        if (r.result() == Result.MATCH) {
            assertTrue(kw.isEmpty(), c.label);
        }
        if (c.kwExact != null) {
            assertEquals(c.kwExact, kw, c.label + ": keyword of the single changed line");
        }
    }

    // ------------------------------------------------------------------ symmetry ----------------------------------

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20261129L, 7L})
    void anExtraOrMissingLineCountsTheSameOnEitherSide(long seed) {
        Random rnd = new Random(seed);
        for (int i = 0; i < 150; i++) {
            Base b = base(rnd, 20 + rnd.nextInt(381), false);
            String label = "seed=" + seed + " symmetry case " + i;
            int pos = rnd.nextInt(b.running().size() + 1);
            boolean secret = rnd.nextBoolean();
            String key = secretValue(rnd, false);
            Row extraRun = secret ? new Row(-1, "username FW-TANGO-x9 password ", key, " privilege 15", true)
                    : new Row(-1, "route X-9 192.0.2.9", "", "", false);
            Row extraStart = secret ? extraRun.withMid(M) : extraRun;
            // the longer side is the running text, then the startup text
            List<Row> longerRun = new ArrayList<>(b.running());
            longerRun.add(pos, extraRun);
            List<Row> longerStart = new ArrayList<>(b.startup());
            longerStart.add(pos, extraStart);
            AsaConfigRelation a = AsaConfigRelation.compare(render(longerRun, rnd, true, false), render(b.startup(), rnd, false, false));
            AsaConfigRelation s = AsaConfigRelation.compare(render(b.running(), rnd, true, false), render(longerStart, rnd, false, false));
            assertEquals(Result.MISMATCH, a.result(), label);
            assertEquals(1, a.linesDiffering(), label);
            assertEquals(a, s, label + ": extra line on the running side versus the startup side");
            // and a missing line (not the header): the other way round
            int at = 1 + rnd.nextInt(b.running().size() - 1);
            List<Row> shortRun = new ArrayList<>(b.running());
            shortRun.remove(at);
            List<Row> shortStart = new ArrayList<>(b.startup());
            shortStart.remove(at);
            AsaConfigRelation x = AsaConfigRelation.compare(render(shortRun, rnd, true, false), render(b.startup(), rnd, false, false));
            AsaConfigRelation y = AsaConfigRelation.compare(render(b.running(), rnd, true, false), render(shortStart, rnd, false, false));
            assertEquals(1, x.linesDiffering(), label);
            assertEquals(x, y, label + ": missing line on the running side versus the startup side");
        }
    }

    @Test
    void theKeywordListIsTheTopTenWithTheTrueCounts() {
        // 13 distinct commands with counts 13, 12, ..., 1 on the running side only; the startup read has none of them
        List<String> extra = new ArrayList<>();
        Map<String, Integer> truth = new HashMap<>();
        for (int k = 0; k < 13; k++) {
            String word = "cmd" + (char) ('a' + k);
            for (int n = 0; n < 13 - k; n++) {
                extra.add(word + " item-" + k + "-" + n);
            }
            truth.put(word, 13 - k);
        }
        List<Row> run = new ArrayList<>();
        List<Row> start = new ArrayList<>();
        run.add(new Row(0, "ASA Version 9.22(1)", "", "", false));
        start.add(run.get(0));
        int id = 1;
        for (String l : extra) {
            run.add(new Row(id++, l, "", "", false));
        }
        AsaConfigRelation r = AsaConfigRelation.compare(render(run, new Random(1), true, false), render(start, new Random(1), false, false));
        assertEquals(Result.MISMATCH, r.result());
        assertEquals(extra.size(), r.linesDiffering());
        assertEquals(AsaConfigRelation.TOP_KEYWORDS, r.differingKeywords().size());
        int min = Integer.MAX_VALUE;
        for (Map.Entry<String, Integer> e : r.differingKeywords().entrySet()) {
            assertEquals(truth.get(e.getKey()), e.getValue(), "the count of a kept keyword is its true count");
            min = Math.min(min, e.getValue());
        }
        for (Map.Entry<String, Integer> e : truth.entrySet()) {
            if (!r.differingKeywords().containsKey(e.getKey())) {
                assertTrue(e.getValue() <= min, "a dropped keyword is never larger than a kept one");
            }
        }
    }

    // ------------------------------------------------------------------ regressions the oracle proved -------------

    private static String runText(List<String> lines) {
        return ": Saved\nASA Version 9.22(1)\n" + String.join("\n", lines) + "\nCryptochecksum:00000000111111112222222233333333\n";
    }

    private static String startText(List<String> lines) {
        return ": Written by enable_15\nASA Version 9.22(1)\n" + String.join("\n", lines) + "\n";
    }

    private static final String KEY_A = String.join("", "Qa", "7z", "Lp", "3x");
    private static final String KEY_B = String.join("", "Rb", "8y", "Mq", "4w");
    private static final String KEY_C = String.join("", "Sc", "9v", "Nr", "5u");

    @Test
    void aSwapOfTwoAdjacentSecretLinesIsAMismatchNotAnEqualByMaskPairing() {
        // Regression (oracle seed 20261129): the lines of one block of secret lines are all unequal as raw text, so they share
        // one hunk, and the mask pairing used to pair them in any order: a reordered block read MATCH with 0 differences.
        List<String> clear = List.of("username FW-TANGO-1-adm password " + KEY_A + " privilege 15",
                "username FW-TANGO-2-adm password " + KEY_B + " privilege 15");
        List<String> swapped = List.of("username FW-TANGO-2-adm password " + M + " privilege 15",
                "username FW-TANGO-1-adm password " + M + " privilege 15");
        AsaConfigRelation r = AsaConfigRelation.compare(runText(clear), startText(swapped));
        assertEquals(Result.MISMATCH, r.result());
        assertEquals(2, r.linesDiffering());
        assertEquals(1, r.linesEqualOnlyByMask());
        // the same run in order stays a MATCH with both pairs
        AsaConfigRelation same = AsaConfigRelation.compare(runText(clear), startText(List.of(
                "username FW-TANGO-1-adm password " + M + " privilege 15", "username FW-TANGO-2-adm password " + M + " privilege 15")));
        assertEquals(Result.MATCH, same.result());
        assertEquals(2, same.linesEqualOnlyByMask());
    }

    @Test
    void aReversedRunOfSecretLinesIsAMismatch() {
        List<String> clear = new ArrayList<>();
        List<String> masked = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            clear.add("username FW-TANGO-" + i + "-adm password " + KEY_A + i + " privilege 15");
            masked.add("username FW-TANGO-" + i + "-adm password " + M + " privilege 15");
        }
        Collections.reverse(masked);
        AsaConfigRelation r = AsaConfigRelation.compare(runText(clear), startText(masked));
        assertEquals(Result.MISMATCH, r.result());
        assertTrue(r.linesDiffering() >= 2);
    }

    // ------------------------------------------------------------------ scale --------------------------------------

    private static List<String> usernames(int n, String key, boolean masked) {
        List<String> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            out.add("username FW-TANGO-" + i + "-adm password " + (masked ? M : key + i) + " privilege 3");
        }
        return out;
    }

    private static String withContext(List<String> block, String... after) {
        List<String> l = new ArrayList<>();
        l.add("hostname FW-TANGO-04");
        l.addAll(block);
        l.addAll(List.of(after));
        return String.join("\n", l);
    }

    @Test
    void aLongRunOfMaskedLinesPlusOneRealChangeIsOneDifference() {
        for (int n : new int[] {3000, 4500, 6000}) {
            List<String> clear = usernames(n, KEY_A, false);
            List<String> masked = usernames(n, KEY_A, true);
            String label = "n=" + n;
            // no change at all: every pair is a mask pair, the budget never turns one into a difference
            AsaConfigRelation none = AsaConfigRelation.compare(runText(List.of(withContext(clear, "end-of-config"))),
                    startText(List.of(withContext(masked, "end-of-config"))));
            assertEquals(Result.MATCH, none.result(), label);
            assertEquals(0, none.linesDiffering(), label);
            assertEquals(n, none.linesEqualOnlyByMask(), label);
            // one extra plain line in the middle of the run, on either side
            List<String> richer = new ArrayList<>(clear);
            richer.add(n / 2, "route X-1 192.0.2.9");
            AsaConfigRelation onRunning = AsaConfigRelation.compare(runText(List.of(withContext(richer, "end-of-config"))),
                    startText(List.of(withContext(masked, "end-of-config"))));
            assertEquals(Result.MISMATCH, onRunning.result(), label);
            assertEquals(1, onRunning.linesDiffering(), label);
            assertEquals(n, onRunning.linesEqualOnlyByMask(), label);
            assertEquals(Map.of("route", 1), onRunning.differingKeywords(), label);
            List<String> maskedRicher = new ArrayList<>(masked);
            maskedRicher.add(n / 3, "route X-1 192.0.2.9");
            AsaConfigRelation onStartup = AsaConfigRelation.compare(runText(List.of(withContext(clear, "end-of-config"))),
                    startText(List.of(withContext(maskedRicher, "end-of-config"))));
            assertEquals(Result.MISMATCH, onStartup.result(), label);
            assertEquals(1, onStartup.linesDiffering(), label);
            assertEquals(n, onStartup.linesEqualOnlyByMask(), label);
            // one changed fixed piece next to a mask: a deleted plus an inserted line, never an equal-by-mask pair
            List<String> edited = new ArrayList<>(masked);
            edited.set(n - 5, edited.get(n - 5).replace("privilege 3", "privilege 4"));
            AsaConfigRelation fixed = AsaConfigRelation.compare(runText(List.of(withContext(clear, "end-of-config"))),
                    startText(List.of(withContext(edited, "end-of-config"))));
            assertEquals(Result.MISMATCH, fixed.result(), label);
            assertEquals(2, fixed.linesDiffering(), label);
            assertEquals(n - 1, fixed.linesEqualOnlyByMask(), label);
        }
    }

    @Test
    void OBSERVED_whenTheMaskCheckBudgetIsExhaustedTheLeftoverPairsAreDifferencesNeverAMatch() {
        // 2200 masked lines that have no running counterpart each scan the whole remaining hunk (2500 lines): that is more than
        // the 4,000,000 checks of the budget, so the 300 genuine mask pairs behind them are not looked for any more.
        // Observed: those pairs are reported as differences (linesDiffering counts both lines of each), the result is MISMATCH.
        // PO question: none; the direction is fail-closed. A budget run-out needs hundreds of genuinely unpaired masked lines.
        int junk = 2200;
        int genuine = 300;
        List<String> run = new ArrayList<>();
        List<String> start = new ArrayList<>();
        for (int i = 0; i < junk; i++) {
            run.add("route R-" + i + " 192.0.2.1");
            start.add("snmp-server host if" + i + " 192.0.2.2 community " + M + " version 2c");
        }
        for (int i = 0; i < genuine; i++) {
            run.add("username FW-TANGO-" + i + "-adm password " + KEY_C + i + " privilege 15");
            start.add("username FW-TANGO-" + i + "-adm password " + M + " privilege 15");
        }
        AsaConfigRelation r = AsaConfigRelation.compare(runText(List.of(withContext(run, "end-of-config"))),
                startText(List.of(withContext(start, "end-of-config"))));
        int total = 2 * (junk + genuine);
        assertEquals(Result.MISMATCH, r.result());
        assertTrue(r.linesDiffering() >= 2 * junk, "the junk lines are real differences");
        assertTrue(r.linesEqualOnlyByMask() < genuine, "the budget really ran out in this case");
        assertEquals(total, r.linesDiffering() + 2 * r.linesEqualOnlyByMask(), "every line is a difference or half of a pair");
    }

    @Test
    void OBSERVED_beyondTheExactDistanceAPureReorderIsInvisible() {
        // PO question: beyond MAX_EXACT_DISTANCE the order-free multiset difference is used (pinned by AsaConfigRelationTest too),
        // so a configuration whose lines were only re-ordered reads MATCH there; on an ASA the order of access-list entries is
        // significant. A smaller reorder is a MISMATCH. Not changed here: the fallback is a documented design choice.
        for (int n : new int[] {100, 1500}) {
            List<String> a = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                a.add("access-list ACL-" + i + " extended permit ip host 192.0.2." + (1 + i % 250) + " any");
            }
            List<String> b = new ArrayList<>(a);
            Collections.reverse(b);
            AsaConfigRelation r = AsaConfigRelation.compare(runText(a), startText(b));
            if (n == 100) {
                assertEquals(Result.MISMATCH, r.result());
            } else {
                assertEquals(Result.MATCH, r.result());
                assertEquals(0, r.linesDiffering());
            }
        }
    }

    @Test
    void anAssertionMessageNeverNeedsTheConfigurationText() {
        // the oracle labels cases by seed, kind and round only; this pins that a label carries no generated value
        Case c = build(Kind.EDIT_RUNNING, new Random(7), "seed=7 kind=EDIT_RUNNING round=0");
        assertFalse(c.label.contains("password"));
        assertTrue(c.label.length() < 60);
    }
}
