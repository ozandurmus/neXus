package com.securityexpert.nexus.ui2.service.zonematrix;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.zonematrix.ZoneMatrixRepository.Version;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.CellInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Loosening;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PublishRequest;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Refused;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.ZoneInput;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixServiceTest.Memory;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Seeded decision oracle for the zone-matrix publish gate (ZONE_MATRIX_CONTRACT.md FROZEN rev 2, section 3.4 "Four-eyes
 * publishing" and "References", section 3.5 "Loosening changes"; ZM-2, ZM-3, ZM-22, ZM-29, ZM-36; PO decision
 * 2026-11-13 "Evet, sart").
 *
 * <p>Part 1 builds drafts through the real service calls by one to four actors and compares every publish (and the
 * draft view's {@code publish_check}) with a model written from section 3.4 alone. Part 2 compares the loosening
 * classifier with a semantic model that enumerates addresses, zone pairs and service points over a tiny universe; it
 * never mirrors the six code branches. Where the contract fixes no order or is silent, today's answer is pinned as
 * {@code OBSERVED_} and listed as a Product Owner question, never decided here.</p>
 *
 * <p>Synthetic principals ({@code security-1}, {@code compliance-1}, ...) and documentation ranges only.</p>
 */
class ZoneMatrixPublishGateOracleTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-11-29T09:15:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private static final long[] FOUR_EYES_SEEDS = {20261129L, 108070L};
    private static final int FOUR_EYES_SCENARIOS_PER_SEED = 400;
    private static final int ACCEPTED_FLOOR = 40, REFUSAL_FLOOR = 30;

    private static final long[] LOOSENING_SEEDS = {20261129L, 108070L};
    private static final int LOOSENING_PAIRS_PER_SEED = 150, UNASSIGNED_SHRINK_PAIRS_PER_SEED = 100, TIGHTENING_PAIRS_PER_SEED = 50;

    static final String ACCEPTED = "ACCEPTED", PNE = "PRINCIPAL_NOT_ELIGIBLE", RC = "REQUEST_CHANGED", SA = "SELF_APPROVAL",
            CRM = "COMPLIANCE_ROLE_MISSING", NTP = "NOTHING_TO_PUBLISH", RR = "RATIONALE_REQUIRED";
    private static final List<String> OUTCOMES = List.of(ACCEPTED, PNE, RC, SA, CRM, NTP, RR);

    /**
     * OBSERVED_ (contract 3.4 lists the refusals but fixes no order): the order {@code publish} applies them today. aiview
     * and root are refused before the request is read. A publisher or participant name the failover canonicalization
     * refuses is {@code PRINCIPAL_NOT_ELIGIBLE} after the self-approval check, so a refused spelling of a participant's
     * own name stays SELF_APPROVAL (pinned by {@code ZoneMatrixAcceptanceCriteriaTest} ZM-22).
     */
    static final List<String> OBSERVED_PUBLISH_REFUSAL_ORDER = List.of(
            "PRINCIPAL_NOT_ELIGIBLE(aiview or root)", "REQUEST_CHANGED", "SELF_APPROVAL",
            "PRINCIPAL_NOT_ELIGIBLE(a publisher or participant name the failover canonicalization refuses)",
            "COMPLIANCE_ROLE_MISSING", "NOTHING_TO_PUBLISH", "RATIONALE_REQUIRED");
    /**
     * OBSERVED_: the draft view's {@code publish_check} reports NOTHING_TO_PUBLISH before the four-eyes refusals, so for
     * a draft equal to the active version it names NOTHING_TO_PUBLISH where the publish names SELF_APPROVAL or
     * COMPLIANCE_ROLE_MISSING; it never judges the request (stale) or the rationale.
     */
    static final List<String> OBSERVED_CHECK_REASON_ORDER = List.of(
            "PRINCIPAL_NOT_ELIGIBLE(aiview or root)", "NOTHING_TO_PUBLISH", "SELF_APPROVAL",
            "PRINCIPAL_NOT_ELIGIBLE(a publisher or participant name the failover canonicalization refuses)", "COMPLIANCE_ROLE_MISSING");

    // =============================================================== canonicalization of the failover approval

    private static final Method FAILOVER_CANONICALIZE;
    static {
        try {
            Class<?> c = Class.forName("com.securityexpert.nexus.ui2.service.failover.PrincipalCanonicalization");
            FAILOVER_CANONICALIZE = c.getDeclaredMethod("canonicalize", String.class, String.class);
            FAILOVER_CANONICALIZE.setAccessible(true);
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    /** The failover approval's canonical form (contract 3.4 names it), or null when that gate refuses the principal. */
    static String failoverCanonical(String principal) {
        try {
            return (String) FAILOVER_CANONICALIZE.invoke(null, principal, "principal");
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof IllegalArgumentException || e.getCause() instanceof NullPointerException) return null;
            throw new IllegalStateException(e.getCause());
        } catch (IllegalAccessException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Canonical-form variants of one synthetic principal name. */
    enum Variant {
        EXACT, UPPER_CASE, SURROUNDING_SPACES, LEADING_SPACES, TRAILING_NO_BREAK_SPACE, EMBEDDED_CONTROL, TRAILING_TAB,
        LEADING_TAB, LEADING_EM_SPACE;

        String of(String name) {
            return switch (this) {
                case EXACT -> name;
                case UPPER_CASE -> name.toUpperCase(Locale.ROOT);
                case SURROUNDING_SPACES -> "  " + name + " ";
                case LEADING_SPACES -> "  " + name;
                case TRAILING_NO_BREAK_SPACE -> name + (char) 0x00A0;
                case EMBEDDED_CONTROL -> name.substring(0, 3) + (char) 0x07 + name.substring(3);
                case TRAILING_TAB -> name + '\t';
                case LEADING_TAB -> '\t' + name;
                case LEADING_EM_SPACE -> (char) 0x2003 + name;
            };
        }
    }

    private static Variant nonExact(Random r) { return Variant.values()[1 + r.nextInt(Variant.values().length - 1)]; }

    /** A principal printed with every non-printable or non-ASCII character escaped. */
    static String show(String s) {
        if (s == null) return "null";
        StringBuilder out = new StringBuilder("'");
        for (char c : s.toCharArray()) {
            if (c >= 0x20 && c < 0x7f) out.append(c);
            else out.append(String.format("\\u%04X", (int) c));
        }
        return out.append('\'').toString();
    }

    // =============================================================== part 1: four-eyes decision table

    private static final String ROOT = "root-local", BASE_EDITOR = "baseline-editor", BASE_PUBLISHER = "baseline-compliance";
    private static final List<String> POOL = List.of("security-1", "security-2", "security-3", "compliance-1", "compliance-2",
            "onboarding-1");
    private static final List<String> OUTSIDERS = List.of("security-4", "compliance-3", "compliance-4", "onboarding-2");

    private static ZoneMatrixService.Principals principals(Set<String> compliance) {
        return new ZoneMatrixService.Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return compliance.contains(actor); }
            @Override public boolean isRoot(String actor) { return ROOT.equals(actor); }
        };
    }

    private static long rev(Map<String, Object> result) { return ((Number) result.get("revision")).longValue(); }

    private static String sha(Map<String, Object> result) { return (String) result.get("content_sha256"); }

    /** What the generator did, in the model's own terms; never read back from the service. */
    private static final class Facts {
        final Set<String> compliance = new HashSet<>();
        final Set<String> editors = new LinkedHashSet<>(), confirmers = new LinkedHashSet<>();
        final Map<String, String> baseName = new HashMap<>();
        boolean withActive, equalToActive, loosens, stale, replayViewer, rationaleBlank;
        String publisher, publisherKind, staleKind;
        Variant variant;

        Set<String> participants() {
            Set<String> out = new LinkedHashSet<>(editors);
            out.addAll(confirmers);
            return out;
        }

        String describe() {
            return "publisher=" + show(publisher) + " kind=" + publisherKind + " variant=" + variant + " replay=" + replayViewer
                    + " editors=" + editors.stream().map(ZoneMatrixPublishGateOracleTest::show).toList()
                    + " confirmers=" + confirmers.stream().map(ZoneMatrixPublishGateOracleTest::show).toList()
                    + " complianceHolders=" + new TreeSet<>(compliance) + " active=" + withActive + " equalToActive=" + equalToActive
                    + " loosens=" + loosens + " stale=" + staleKind + " rationaleBlank=" + rationaleBlank;
        }
    }

    /** One draft under construction through the real service calls. */
    private static final class DraftBuilder {
        final Memory store = new Memory();
        final ZoneMatrixService service;
        final Facts f;
        final List<String> createdZones = new ArrayList<>();
        String baseZone;
        int blocks, references;

        DraftBuilder(Facts f) {
            this.f = f;
            this.service = new ZoneMatrixService(store, principals(f.compliance), MAPPER, CLOCK);
        }

        Long rev() { return store.draft().map(Version::revision).orElse(null); }

        void createZone(String actor) {
            int k = blocks++;
            var r = service.createZone(actor, rev(), new ZoneInput("Z-" + k, "synthetic", null, List.of("198.51.100." + (16 * k) + "/28")));
            createdZones.add((String) r.get("zone_id"));
            f.editors.add(actor);
        }

        /** A DENY_ALL cell with a fresh reference text (so it is PROPOSED) from a zone of this draft. */
        void proposeCell(String actor, Random rnd) {
            String source = createdZones.get(rnd.nextInt(createdZones.size()));
            String destination = rnd.nextBoolean() ? ZoneMatrixContent.UNASSIGNED : createdZones.get(rnd.nextInt(createdZones.size()));
            service.setCell(actor, rev(), new CellInput(source, destination, "DENY_ALL", List.of(), rnd.nextBoolean() ? "HIGH" : "CRITICAL",
                    null, "REF-" + references++));
            f.editors.add(actor);
        }

        boolean confirm(String actor) {
            ZoneMatrixContent content = ZoneMatrixContent.parse(store.draft().orElseThrow().content(), MAPPER);
            var cell = content.matrix().cells().stream().filter(c -> c.referenceStatus().equals("PROPOSED")).findFirst();
            if (cell.isEmpty()) return false;
            service.confirmReference(actor, false, rev(), cell.get().source(), cell.get().destination(), content.cellSha256(cell.get()));
            f.confirmers.add(actor);
            return true;
        }
    }

    private static <T> T pick(List<T> values, Random r) { return values.get(r.nextInt(values.size())); }

    /** Builds one scenario's draft; returns the builder with its facts filled in. */
    private static DraftBuilder generate(Random rnd, int index) {
        Facts f = new Facts();
        f.compliance.add(BASE_PUBLISHER);
        for (String p : POOL) if (rnd.nextDouble() < 0.3) f.compliance.add(p);
        for (String p : OUTSIDERS) if (rnd.nextDouble() < 0.55) f.compliance.add(p);
        if (rnd.nextDouble() < 0.5) f.compliance.add(ROOT);
        DraftBuilder d = new DraftBuilder(f);
        f.withActive = rnd.nextDouble() < 0.8;
        if (f.withActive) {
            var r = d.service.createZone(BASE_EDITOR, null, new ZoneInput("Z-BASE", "synthetic", null, List.of("192.0.2.0/25")));
            d.baseZone = (String) r.get("zone_id");
            d.service.publish(BASE_PUBLISHER, false, new PublishRequest(rev(r), sha(r), null));
        }
        f.equalToActive = f.withActive && rnd.nextDouble() < 0.38;
        f.loosens = f.withActive && !f.equalToActive && rnd.nextDouble() < 0.7;

        List<String> pool = new ArrayList<>(POOL);
        Collections.shuffle(pool, rnd);
        int n = 1 + rnd.nextInt(4);
        List<String> actors = new ArrayList<>();
        Set<String> confirmOnly = new HashSet<>();
        for (int i = 0; i < n; i++) {
            String base = pool.get(i), name = base;
            boolean confirmer = f.compliance.contains(base) && rnd.nextDouble() < 0.5;
            if (!confirmer && rnd.nextDouble() < 0.03) name = nonExact(rnd).of(base);
            f.baseName.put(name, base);
            actors.add(name);
            if (confirmer) confirmOnly.add(name);
        }
        String first = actors.stream().filter(a -> !confirmOnly.contains(a)).findFirst().orElse(actors.get(0));
        confirmOnly.remove(first);
        d.createZone(first);
        List<String> steps = new ArrayList<>(actors);
        for (int i = rnd.nextInt(4); i > 0; i--) steps.add(actors.get(rnd.nextInt(n)));
        Collections.shuffle(steps, rnd);
        for (String a : steps) {
            if (confirmOnly.contains(a)) {
                if (!d.confirm(a)) {
                    d.proposeCell(first, rnd);
                    assertTrue(d.confirm(a));
                }
            } else if (rnd.nextBoolean()) d.createZone(a);
            else d.proposeCell(a, rnd);
        }
        List<String> editors = List.copyOf(f.editors);
        if (f.loosens)
            d.service.setCell(pick(editors, rnd), d.rev(), new CellInput(d.baseZone, ZoneMatrixContent.UNASSIGNED, "ALLOW_ANY",
                    List.of(), "MEDIUM", null, ""));
        if (f.equalToActive) for (String z : List.copyOf(d.createdZones)) d.service.deleteZone(pick(editors, rnd), d.rev(), z);

        double p = rnd.nextDouble();
        f.variant = rnd.nextDouble() < 0.7 ? Variant.EXACT : nonExact(rnd);
        if (p < 0.07) {
            f.publisherKind = "ROOT";
            f.variant = Variant.EXACT;
            f.publisher = ROOT;
        } else if (p < 0.13) {
            f.publisherKind = "REPLAY_VIEWER";
            f.replayViewer = true;
            List<String> all = new ArrayList<>(POOL);
            all.addAll(OUTSIDERS);
            f.publisher = f.variant.of(pick(all, rnd));
        } else if (p < 0.28 || p < 0.43 && f.confirmers.isEmpty()) {
            f.publisherKind = "EDITOR";
            f.publisher = f.variant.of(f.baseName.get(pick(editors, rnd)));
        } else if (p < 0.43) {
            f.publisherKind = "CONFIRMER";
            f.publisher = f.variant.of(f.baseName.get(pick(List.copyOf(f.confirmers), rnd)));
        } else {
            f.publisherKind = "OUTSIDER";
            Set<String> taken = new HashSet<>();
            f.participants().forEach(x -> taken.add(f.baseName.get(x)));
            List<String> free = new ArrayList<>(POOL);
            free.addAll(OUTSIDERS);
            free.removeAll(taken);
            if (rnd.nextDouble() < 0.4) f.variant = Variant.EXACT;
            f.publisher = f.variant.of(pick(free, rnd));
        }
        return d;
    }

    /** The model's answers, from contract section 3.4 alone (plus the OBSERVED_ orders above). */
    private record Expected(String publish, String check, boolean zmStricterSamePerson, boolean selfBeforeNameRefusal,
            int applicableRefusals) {}

    private static boolean oddSeparatorEnd(String name) {
        if (name == null || name.isEmpty()) return false;
        return isOddSeparator(name.codePointAt(0)) || isOddSeparator(name.codePointBefore(name.length()));
    }

    private static boolean isOddSeparator(int cp) {
        int type = Character.getType(cp);
        return cp != ' ' && (type == Character.SPACE_SEPARATOR || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR);
    }

    private static Expected model(Facts f) {
        boolean pneRole = f.replayViewer || ROOT.equals(f.publisher);
        Set<String> parts = f.participants();
        // Reading sheet Z-14/Z-11 (2026-12-09): a name with a separator other than the plain space at either end is also
        // not comparable (the zone matrix is stricter than the failover approval there).
        boolean pneName = failoverCanonical(f.publisher) == null || oddSeparatorEnd(f.publisher)
                || parts.stream().anyMatch(x -> failoverCanonical(x) == null || oddSeparatorEnd(x));
        String me = failoverCanonical(f.publisher);
        // Contract: "two different people, compared by canonical immutable principal id (the same canonicalization the
        // failover approval uses)".
        boolean failoverSame = me != null && parts.stream().anyMatch(x -> me.equals(failoverCanonical(x)));
        // OBSERVED_: the zone matrix's own canonical form also strips leading non-ASCII whitespace, so it calls two names
        // the same person where the failover form does not (stricter, a refusal; pinned, not decided).
        boolean zmSame = parts.stream().anyMatch(x -> ZoneMatrixService.canonical(x).equals(ZoneMatrixService.canonical(f.publisher)));
        boolean self = failoverSame || zmSame;
        boolean stricter = !failoverSame && zmSame && !pneName;
        boolean complianceMissing = !f.compliance.contains(f.publisher) && parts.stream().noneMatch(f.compliance::contains);
        boolean rationaleMissing = f.loosens && f.rationaleBlank;
        String publish = pneRole ? PNE : f.stale ? RC : self ? SA : pneName ? PNE : complianceMissing ? CRM
                : f.equalToActive ? NTP : rationaleMissing ? RR : ACCEPTED;
        String check = pneRole ? PNE : f.equalToActive ? NTP : self ? SA : pneName ? PNE : complianceMissing ? CRM : null;
        int applicable = (pneRole || pneName ? 1 : 0) + (f.stale ? 1 : 0) + (self ? 1 : 0) + (complianceMissing ? 1 : 0)
                + (f.equalToActive ? 1 : 0) + (rationaleMissing ? 1 : 0);
        return new Expected(publish, check, stricter && !pneRole, self && pneName && !pneRole, applicable);
    }

    private static List<Object> snapshot(Memory s) {
        return List.of(new LinkedHashMap<>(s.rows), s.revisions.stream().map(r -> List.copyOf(Arrays.asList(r))).toList(),
                List.copyOf(s.access), s.confirmations.stream().map(r -> List.copyOf(Arrays.asList(r))).toList());
    }

    @Test
    void fourEyesDecisionTableAgreesWithTheContractModel() {
        long started = System.nanoTime();
        List<String> failures = new ArrayList<>(), floors = new ArrayList<>();
        StringBuilder report = new StringBuilder();
        for (long seed : FOUR_EYES_SEEDS) {
            Random rnd = new Random(seed);
            Map<String, Integer> counts = new TreeMap<>();
            OUTCOMES.forEach(o -> counts.put(o, 0));
            int stricter = 0, selfBeforeName = 0, checkDiffers = 0, multiRefusal = 0, confirmerPublishers = 0;
            for (int i = 0; i < FOUR_EYES_SCENARIOS_PER_SEED; i++) {
                DraftBuilder d = generate(rnd, i);
                Facts f = d.f;
                Version draft = d.store.draft().orElseThrow();
                long revision = draft.revision();
                String contentSha = draft.contentSha256();
                f.stale = rnd.nextDouble() < 0.15;
                f.staleKind = "fresh";
                if (f.stale) switch (rnd.nextInt(3)) {
                    case 0 -> { revision -= 1; f.staleKind = "older-revision"; }
                    case 1 -> { revision += 1; f.staleKind = "newer-revision"; }
                    default -> { contentSha = "f".repeat(64); f.staleKind = "other-hash"; }
                }
                String rationale = switch (rnd.nextInt(f.loosens ? 4 : 6)) {
                    case 0 -> null;
                    case 1 -> "";
                    case 2 -> " \t ";
                    default -> "synthetic rationale " + i;
                };
                f.rationaleBlank = rationale == null || rationale.isBlank();
                Expected want = model(f);

                List<Object> before = snapshot(d.store);
                @SuppressWarnings("unchecked") var check = (Map<String, Object>) d.service.draft(View.NAMES, f.publisher, f.replayViewer, true)
                        .get("publish_check");
                assertEquals(before, snapshot(d.store), "reading the draft view changes nothing");
                String got;
                try {
                    Map<String, Object> out = d.service.publish(f.publisher, f.replayViewer, new PublishRequest(revision, contentSha, rationale));
                    got = ACCEPTED;
                    Version active = d.store.active().orElseThrow();
                    String where = "seed " + seed + " #" + i + " ";
                    if (!active.versionId().equals(draft.versionId()) || !Objects.equals(active.number(), f.withActive ? 2 : 1)
                            || !f.publisher.equals(active.publishedBy()) || d.store.draft().isPresent()
                            || !Objects.equals(out.get("content_sha256"), draft.contentSha256()))
                        failures.add(where + "accepted publish left an inconsistent state: " + f.describe());
                    String[] last = d.store.revisions.get(d.store.revisions.size() - 1);
                    if (!last[2].equals("PUBLISH") || !last[1].equals(f.publisher))
                        failures.add(where + "accepted publish did not append its PUBLISH revision");
                } catch (Refused e) {
                    got = e.code;
                    if (!before.equals(snapshot(d.store)))
                        failures.add("seed " + seed + " #" + i + " refused " + got + " but changed the store: " + f.describe());
                }
                counts.merge(got, 1, Integer::sum);
                if (!got.equals(want.publish()))
                    failures.add("seed " + seed + " #" + i + " publish: want " + want.publish() + " got " + got + " | " + f.describe());
                Object reason = check.get("reason");
                if (!Objects.equals(reason, want.check()) || !Objects.equals(check.get("eligible"), want.check() == null))
                    failures.add("seed " + seed + " #" + i + " publish_check: want " + want.check() + " got " + reason + "/" + check.get("eligible")
                            + " | " + f.describe());
                if (want.zmStricterSamePerson()) stricter++;
                if (want.selfBeforeNameRefusal()) selfBeforeName++;
                if (reason != null && !reason.equals(got)) checkDiffers++;
                if (want.applicableRefusals() > 1) multiRefusal++;
                if (f.publisherKind.equals("CONFIRMER")) confirmerPublishers++;
            }
            report.append(String.format("four-eyes oracle seed=%d scenarios=%d outcomes=%s multi_refusal_scenarios=%d "
                            + "confirmer_publishers=%d OBSERVED_zm_stricter_same_person=%d OBSERVED_self_approval_before_name_refusal=%d "
                            + "OBSERVED_check_reason_differs_from_publish=%d%n",
                    seed, FOUR_EYES_SCENARIOS_PER_SEED, counts, multiRefusal, confirmerPublishers, stricter, selfBeforeName, checkDiffers));
            for (String code : OUTCOMES)
                if (counts.get(code) < (code.equals(ACCEPTED) ? ACCEPTED_FLOOR : REFUSAL_FLOOR))
                    floors.add("non-vacuity: " + code + " below its floor, seed " + seed + " " + counts);
        }
        report.append(String.format("four-eyes oracle elapsed_ms=%d floors: accepted>=%d each refusal>=%d per seed%n",
                (System.nanoTime() - started) / 1_000_000, ACCEPTED_FLOOR, REFUSAL_FLOOR));
        System.out.print(report);
        failures.addAll(0, floors);
        assertTrue(failures.isEmpty(), failures.size() + " disagreements, first ones:\n" + String.join("\n", failures.subList(0, Math.min(15, failures.size()))));
    }

    /** Question 1 of the brief: a reference confirmation makes its actor a participant, and a confirmer cannot publish. */
    @Test
    void question1_aReferenceConfirmerIsAParticipantOfTheDraftAndCannotPublishIt() {
        Facts f = new Facts();
        f.compliance.addAll(Set.of("compliance-1", "compliance-2"));
        DraftBuilder d = new DraftBuilder(f);
        d.createZone("security-1");
        d.service.setCell("security-1", d.rev(), new CellInput(d.createdZones.get(0), ZoneMatrixContent.UNASSIGNED, "DENY_ALL", List.of(),
                "HIGH", null, "REF-1"));
        assertTrue(d.confirm("compliance-1"));
        Version draft = d.store.draft().orElseThrow();
        assertTrue(d.store.kinds(draft.versionId()).contains("REFERENCE_CONFIRM"));
        assertEquals(Set.of("security-1", "compliance-1"), Set.copyOf(d.store.revisions.stream()
                .filter(r -> r[0].equals(draft.versionId())).map(r -> r[1]).toList()), "the confirmer wrote a draft revision");
        var request = new PublishRequest(draft.revision(), draft.contentSha256(), null);
        assertEquals(SA, assertThrows(Refused.class, () -> d.service.publish("compliance-1", false, request)).code);
        assertEquals(SA, assertThrows(Refused.class, () -> d.service.publish(" COMPLIANCE-1", false, request)).code);
        @SuppressWarnings("unchecked") var check = (Map<String, Object>) d.service.draft(View.NAMES, "compliance-1", false, true).get("publish_check");
        assertEquals(SA, check.get("reason"));
        assertEquals(1, d.service.publish("compliance-2", false, request).get("number"));
    }

    /**
     * Question 2 of the brief: the zone matrix's canonical form against the failover approval's
     * ({@code failover/PrincipalCanonicalization}, trim and lower-case, refusing control characters and trailing
     * whitespace), on every scenario principal variant. Disagreements are listed by variant, never by a real value.
     */
    @Test
    void question2_theZoneMatrixRefusesEveryNameTheFailoverCanonicalizationRefusesAndNeverCallsTwoFailoverPeopleOne() {
        record Input(String base, Variant variant, String text) {}
        List<Input> inputs = new ArrayList<>();
        List<String> bases = new ArrayList<>(POOL);
        bases.addAll(OUTSIDERS);
        bases.add(ROOT);
        for (String base : bases) for (Variant v : Variant.values()) inputs.add(new Input(base, v, v.of(base)));
        Set<String> canonicalAcceptsFailoverRefuses = new TreeSet<>(), zmSameFailoverDifferent = new TreeSet<>(),
                bothDifferentForOnePerson = new TreeSet<>(), zmStricter = new TreeSet<>();
        for (Input x : inputs) {
            boolean failoverRefuses = failoverCanonical(x.text()) == null;
            if (failoverRefuses) canonicalAcceptsFailoverRefuses.add(x.variant().name());
            boolean separatorEnd = x.variant() == Variant.TRAILING_NO_BREAK_SPACE || x.variant() == Variant.LEADING_EM_SPACE;
            if (separatorEnd) zmStricter.add(x.variant().name());
            assertEquals(failoverRefuses || separatorEnd, ZoneMatrixService.notComparable(x.text()),
                    "publish eligibility follows the failover refusal, plus a separator at either end, for " + x.variant());
        }
        assertTrue(ZoneMatrixService.notComparable(null) && ZoneMatrixService.notComparable(""));
        assertNull(failoverCanonical(""));
        for (Input x : inputs) for (Input y : inputs) {
            String fx = failoverCanonical(x.text()), fy = failoverCanonical(y.text());
            if (fx == null || fy == null) continue;
            boolean failoverSame = fx.equals(fy);
            boolean zmSame = ZoneMatrixService.canonical(x.text()).equals(ZoneMatrixService.canonical(y.text()));
            assertFalse(failoverSame && !zmSame, "the zone matrix never treats one failover principal as two: " + x.variant() + "/" + y.variant());
            if (zmSame && !failoverSame) zmSameFailoverDifferent.add(x.variant() + "~" + y.variant());
            if (x.base().equals(y.base()) && !zmSame && x.variant() != y.variant())
                bothDifferentForOnePerson.add(x.variant() + "~" + y.variant());
        }
        System.out.println("canonicalization comparison: zone matrix canonical() accepts, failover refuses (now refused: SELF_APPROVAL when it "
                + "spells a participant, else PRINCIPAL_NOT_ELIGIBLE): "
                + canonicalAcceptsFailoverRefuses);
        System.out.println("canonicalization comparison: OBSERVED_ zone matrix 'same person', failover 'different': " + zmSameFailoverDifferent);
        System.out.println("canonicalization comparison: OBSERVED_ both 'different' for spellings of one synthetic name (PO question): "
                + bothDifferentForOnePerson);
        assertEquals(Set.of("SURROUNDING_SPACES", "EMBEDDED_CONTROL", "TRAILING_TAB", "LEADING_TAB"), canonicalAcceptsFailoverRefuses);
        assertEquals(Set.of("TRAILING_NO_BREAK_SPACE", "LEADING_EM_SPACE"), zmStricter);
        assertTrue(zmSameFailoverDifferent.stream().allMatch(v -> v.contains("TRAILING_NO_BREAK_SPACE") || v.contains("LEADING_EM_SPACE")),
                zmSameFailoverDifferent.toString());
        assertTrue(zmSameFailoverDifferent.containsAll(Set.of("EXACT~TRAILING_NO_BREAK_SPACE", "TRAILING_NO_BREAK_SPACE~EXACT",
                "EXACT~LEADING_EM_SPACE", "LEADING_EM_SPACE~EXACT")), zmSameFailoverDifferent.toString());
        assertEquals(Set.of(), bothDifferentForOnePerson, "no spelling of one name reads as a second person any more");
    }

    /**
     * Permanent regression (shrunk from the oracle, seed 20261129): a publisher whose name carries an embedded control
     * character was compared by the zone matrix's own canonical form, called a different person from the editor whose
     * name it spells, and the publish was accepted; the failover canonicalization refuses that name. Likewise a draft
     * changed under a name with a trailing tab was publishable by anyone. Both are PRINCIPAL_NOT_ELIGIBLE now.
     */
    @Test
    void regression_aNameTheFailoverCanonicalizationRefusesNeitherPublishesNorLeavesAPublishableDraft() {
        Facts f = new Facts();
        f.compliance.addAll(Set.of("compliance-1", "compliance-2"));
        DraftBuilder d = new DraftBuilder(f);
        d.createZone("security-1");
        d.createZone("compliance-1");
        Version draft = d.store.draft().orElseThrow();
        var request = new PublishRequest(draft.revision(), draft.contentSha256(), null);
        String controlSpelling = "sec" + (char) 0x07 + "urity-1";
        assertEquals(PNE, assertThrows(Refused.class, () -> d.service.publish(controlSpelling, false, request)).code);
        assertEquals(PNE, assertThrows(Refused.class, () -> d.service.publish("security-2\t", false, request)).code);
        assertEquals(PNE, assertThrows(Refused.class, () -> d.service.publish(null, false, request)).code);
        @SuppressWarnings("unchecked") var check = (Map<String, Object>) d.service.draft(View.NAMES, controlSpelling, false, true).get("publish_check");
        assertEquals(PNE, check.get("reason"));
        assertEquals(draft, d.store.draft().orElseThrow(), "a refused publish changes nothing");

        d.createZone("security-3\t");
        Version changed = d.store.draft().orElseThrow();
        var again = new PublishRequest(changed.revision(), changed.contentSha256(), null);
        assertEquals(PNE, assertThrows(Refused.class, () -> d.service.publish("compliance-2", false, again)).code,
                "a participant the failover canonicalization refuses cannot be compared with the publisher");
        @SuppressWarnings("unchecked") var check2 = (Map<String, Object>) d.service.draft(View.NAMES, "compliance-2", false, true).get("publish_check");
        assertEquals(PNE, check2.get("reason"));
    }

    // =============================================================== part 2: loosening classifier

    private static final String U = ZoneMatrixContent.UNASSIGNED;
    private static final List<String> ZONE_IDS = List.of("00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b",
            "00000000-0000-4000-8000-00000000000c", "00000000-0000-4000-8000-00000000000d", "00000000-0000-4000-8000-00000000000e");
    private static final List<String> BLOCKS = List.of("192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25", "192.0.2.64/26",
            "192.0.2.200/29", "192.0.2.7/32", "198.51.100.0/24", "198.51.100.0/26", "198.51.100.128/28", "198.51.100.77/32");
    private static final List<String> VOCAB = List.of("tcp/80", "tcp/443", "tcp/8000-8099", "tcp/1-1024", "tcp/8080", "udp/53",
            "udp/50-60", "icmp/8", "icmp/8/0", "icmp/3/1", "app:pan:ssl", "app:pan:web-browsing", "ipproto/50", "icmp6/128");
    private static final List<String> STATEMENTS = List.of("DENY_ALL", "ALLOW_LISTED", "ALLOW_ANY");
    private static final List<String> SEVERITIES = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");
    private static final Pattern PORTS = Pattern.compile("(tcp|udp)/(\\d+)(?:-(\\d+))?");

    /** One explicit cell of a generated version. */
    private record CellSpec(String source, String destination, String statement, List<String> services, String severity) {}

    /** A generated version in the model's own terms; {@link #build} turns it into service content. */
    private static final class Spec {
        final TreeSet<String> zones = new TreeSet<>();
        final TreeMap<String, String> owner = new TreeMap<>();
        String defaultStatement = "DENY_ALL", defaultSeverity = "MEDIUM";
        final TreeMap<String, List<String>> sets = new TreeMap<>();
        final TreeMap<String, CellSpec> cells = new TreeMap<>();

        Spec copy() {
            Spec s = new Spec();
            s.zones.addAll(zones);
            s.owner.putAll(owner);
            s.defaultStatement = defaultStatement;
            s.defaultSeverity = defaultSeverity;
            s.sets.putAll(sets);
            s.cells.putAll(cells);
            return s;
        }

        List<String> endpoints() {
            List<String> out = new ArrayList<>(zones);
            out.add(U);
            return out;
        }

        void put(CellSpec c) { cells.put(c.source() + "->" + c.destination(), c); }

        void removeZone(String z) {
            zones.remove(z);
            owner.values().removeIf(z::equals);
            cells.values().removeIf(c -> c.source().equals(z) || c.destination().equals(z));
        }

        /** The service content; with a shuffler, every list arrives in a random order. */
        ZoneMatrixContent build(Random shuffle) {
            List<ZoneMatrixContent.Zone> zs = new ArrayList<>();
            for (String id : zones) {
                List<ZoneBlock> bs = new ArrayList<>();
                owner.forEach((b, z) -> { if (z.equals(id)) bs.add(ZoneBlock.parse(b)); });
                if (shuffle != null) Collections.shuffle(bs, shuffle);
                zs.add(new ZoneMatrixContent.Zone(id, "Z-" + id.substring(id.length() - 1).toUpperCase(Locale.ROOT), "synthetic", null, bs));
            }
            List<ZoneMatrixContent.ServiceSet> ss = new ArrayList<>();
            sets.forEach((n, e) -> {
                List<String> entries = new ArrayList<>(e);
                if (shuffle != null) Collections.shuffle(entries, shuffle);
                ss.add(new ZoneMatrixContent.ServiceSet(n, entries));
            });
            List<ZoneMatrixContent.Cell> cs = new ArrayList<>();
            for (CellSpec c : cells.values()) {
                List<String> services = new ArrayList<>(c.services());
                if (shuffle != null) Collections.shuffle(services, shuffle);
                cs.add(new ZoneMatrixContent.Cell(c.source(), c.destination(), c.statement(), services, c.severity(), null, "", "EMPTY", null, null));
            }
            if (shuffle != null) {
                Collections.shuffle(zs, shuffle);
                Collections.shuffle(ss, shuffle);
                Collections.shuffle(cs, shuffle);
            }
            ZoneMatrixContent out = new ZoneMatrixContent(zs, new ZoneMatrixContent.Matrix(defaultStatement, defaultSeverity, null, ss, cs));
            out.validate();
            return out;
        }

        String describe() {
            return "zones=" + zones.stream().map(z -> z.substring(z.length() - 1)).toList() + " blocks="
                    + owner.entrySet().stream().map(e -> e.getKey() + ">" + e.getValue().substring(e.getValue().length() - 1)).toList()
                    + " default=" + defaultStatement + "/" + defaultSeverity + " sets=" + sets + " cells=" + cells.values().stream()
                    .map(c -> tail(c.source()) + "->" + tail(c.destination()) + ":" + c.statement() + c.services() + "/" + c.severity()).toList();
        }
    }

    private static String tail(String endpoint) { return endpoint.equals(U) ? "U" : endpoint.substring(endpoint.length() - 1); }

    private static <T> T any(Collection<T> values, Random r) { return pick(List.copyOf(values), r); }

    private static List<String> entries(Random r, int min, int max) {
        int n = min + r.nextInt(max - min + 1);
        List<String> out = new ArrayList<>();
        for (int i = 0; i < n; i++) out.add(pick(VOCAB, r));
        return out.stream().distinct().sorted().toList();
    }

    private static CellSpec randomCell(Random r, Spec s, String source, String destination) {
        String statement = pick(STATEMENTS, r);
        List<String> services = new ArrayList<>();
        if (statement.equals("ALLOW_LISTED")) {
            services.addAll(entries(r, 0, 3));
            if (!s.sets.isEmpty() && r.nextDouble() < 0.35) services.add("set:" + any(s.sets.keySet(), r));
        }
        return new CellSpec(source, destination, statement, services.stream().distinct().sorted().toList(), pick(SEVERITIES, r));
    }

    private static Spec randomSpec(Random r) {
        Spec s = new Spec();
        List<String> ids = new ArrayList<>(ZONE_IDS);
        Collections.shuffle(ids, r);
        s.zones.addAll(ids.subList(0, 3 + r.nextInt(3)));
        for (String b : BLOCKS) if (r.nextDouble() < 0.55) s.owner.put(b, any(s.zones, r));
        s.defaultStatement = r.nextDouble() < 0.6 ? "DENY_ALL" : "ALLOW_LISTED";
        s.defaultSeverity = pick(SEVERITIES, r);
        for (String set : List.of("web", "dns")) if (r.nextDouble() < 0.6) s.sets.put(set, entries(r, 1, 3));
        for (String a : s.endpoints()) for (String b : s.endpoints())
            if (r.nextDouble() < (a.equals(b) ? 0.4 : 0.22)) s.put(randomCell(r, s, a, b));
        return s;
    }

    /** One random edit of any kind (statements, services, severities, defaults, blocks, zones, service sets). */
    private static void mutate(Spec s, Random r) {
        switch (r.nextInt(12)) {
            case 0 -> {
                if (s.cells.isEmpty()) { mutate(s, r); return; }
                CellSpec c = any(s.cells.values(), r);
                String statement = pick(STATEMENTS, r);
                List<String> services = !statement.equals("ALLOW_LISTED") ? List.of()
                        : c.statement().equals("ALLOW_LISTED") ? c.services() : entries(r, 0, 3);
                s.put(new CellSpec(c.source(), c.destination(), statement, services, c.severity()));
            }
            case 1 -> {
                var listed = s.cells.values().stream().filter(c -> c.statement().equals("ALLOW_LISTED")).toList();
                if (listed.isEmpty()) { mutate(s, r); return; }
                CellSpec c = pick(listed, r);
                List<String> services = new ArrayList<>(entries(r, 0, 3));
                if (!s.sets.isEmpty() && r.nextDouble() < 0.3) services.add("set:" + any(s.sets.keySet(), r));
                s.put(new CellSpec(c.source(), c.destination(), c.statement(), services.stream().distinct().sorted().toList(), c.severity()));
            }
            case 2 -> {
                if (s.cells.isEmpty()) { mutate(s, r); return; }
                CellSpec c = any(s.cells.values(), r);
                s.put(new CellSpec(c.source(), c.destination(), c.statement(), c.services(), pick(SEVERITIES, r)));
            }
            case 3 -> s.put(randomCell(r, s, any(s.endpoints(), r), any(s.endpoints(), r)));
            case 4 -> { if (!s.cells.isEmpty()) s.cells.remove(any(s.cells.keySet(), r)); }
            case 5 -> s.defaultStatement = s.defaultStatement.equals("DENY_ALL") ? "ALLOW_LISTED" : "DENY_ALL";
            case 6 -> s.defaultSeverity = pick(SEVERITIES, r);
            case 7 -> {
                String b = pick(BLOCKS, r);
                if (r.nextDouble() < 0.3) s.owner.remove(b); else s.owner.put(b, any(s.zones, r));
            }
            case 8 -> {
                List<String> absent = new ArrayList<>(ZONE_IDS);
                absent.removeAll(s.zones);
                if (absent.isEmpty()) { mutate(s, r); return; }
                Collections.shuffle(absent, r);
                List<String> added = absent.subList(0, Math.min(absent.size(), 1 + r.nextInt(2)));
                for (String z : added) {
                    s.zones.add(z);
                    for (int i = 1 + r.nextInt(2); i > 0; i--) {
                        List<String> free = BLOCKS.stream().filter(b -> !s.owner.containsKey(b)).toList();
                        s.owner.put(!free.isEmpty() && r.nextDouble() < 0.8 ? pick(free, r) : pick(BLOCKS, r), z);
                    }
                }
                if (r.nextDouble() < 0.7) {
                    String z = pick(added, r);
                    String other = added.size() > 1 && r.nextBoolean() ? pick(added, r) : any(s.endpoints(), r);
                    s.put(r.nextBoolean() ? randomCell(r, s, z, other) : randomCell(r, s, other, z));
                }
            }
            case 9 -> { if (s.zones.size() > 1) s.removeZone(any(s.zones, r)); }
            case 10 -> s.sets.put(r.nextBoolean() ? "web" : "dns", entries(r, 1, 3));
            default -> {
                String from = s.sets.containsKey("web") ? "web" : s.sets.containsKey("www") ? "www" : null;
                if (from == null) { mutate(s, r); return; }
                renameSet(s, from, from.equals("web") ? "www" : "web");
            }
        }
    }

    private static void renameSet(Spec s, String from, String to) {
        if (s.sets.containsKey(to)) return;
        s.sets.put(to, s.sets.remove(from));
        for (CellSpec c : List.copyOf(s.cells.values()))
            if (c.services().contains("set:" + from)) {
                List<String> services = new ArrayList<>(c.services());
                services.replaceAll(e -> e.equals("set:" + from) ? "set:" + to : e);
                s.put(new CellSpec(c.source(), c.destination(), c.statement(), services.stream().sorted().toList(), c.severity()));
            }
    }

    /** One edit that only tightens: statement towards DENY_ALL, services removed, severity raised, a stricter cell, a smaller set. */
    private static void tighten(Spec s, Random r) {
        switch (r.nextInt(6)) {
            case 0 -> {
                var loose = s.cells.values().stream().filter(c -> !c.statement().equals("DENY_ALL")).toList();
                if (loose.isEmpty()) return;
                CellSpec c = pick(loose, r);
                if (c.statement().equals("ALLOW_ANY") && r.nextBoolean())
                    s.put(new CellSpec(c.source(), c.destination(), "ALLOW_LISTED", entries(r, 0, 3), c.severity()));
                else s.put(new CellSpec(c.source(), c.destination(), "DENY_ALL", List.of(), c.severity()));
            }
            case 1 -> {
                var listed = s.cells.values().stream().filter(c -> c.statement().equals("ALLOW_LISTED") && !c.services().isEmpty()).toList();
                if (listed.isEmpty()) return;
                CellSpec c = pick(listed, r);
                List<String> kept = c.services().stream().filter(e -> r.nextBoolean()).toList();
                s.put(new CellSpec(c.source(), c.destination(), c.statement(), kept, c.severity()));
            }
            case 2 -> {
                if (s.cells.isEmpty()) return;
                CellSpec c = any(s.cells.values(), r);
                int from = SEVERITIES.indexOf(c.severity());
                s.put(new CellSpec(c.source(), c.destination(), c.statement(), c.services(),
                        SEVERITIES.get(from + r.nextInt(SEVERITIES.size() - from))));
            }
            case 3 -> {
                String a = any(s.endpoints(), r), b = any(s.endpoints(), r);
                if (s.cells.containsKey(a + "->" + b)) return;
                int from = SEVERITIES.indexOf(s.defaultSeverity);
                s.put(new CellSpec(a, b, "DENY_ALL", List.of(), SEVERITIES.get(from + r.nextInt(SEVERITIES.size() - from))));
            }
            case 4 -> {
                int from = SEVERITIES.indexOf(s.defaultSeverity);
                s.defaultSeverity = SEVERITIES.get(from + r.nextInt(SEVERITIES.size() - from));
            }
            default -> {
                if (s.sets.isEmpty()) return;
                String name = any(s.sets.keySet(), r);
                List<String> e = s.sets.get(name);
                List<String> kept = e.stream().filter(x -> r.nextBoolean()).toList();
                s.sets.put(name, kept.isEmpty() ? List.of(e.get(0)) : kept);
            }
        }
    }

    // ---------- the semantic model (sections 3.2, 3.3, 3.5, 4.1, 4.2), written without the classifier's branches

    /** One representative of every class of traffic the vocabulary can tell apart, plus points it never names. */
    private static final List<String> POINTS = points();

    private static List<String> points() {
        Map<String, TreeSet<Integer>> cuts = new TreeMap<>(Map.of("tcp", new TreeSet<>(Set.of(0, 65535)), "udp", new TreeSet<>(Set.of(0, 65535))));
        for (String e : VOCAB) {
            Matcher m = PORTS.matcher(e);
            if (!m.matches()) continue;
            int lo = Integer.parseInt(m.group(2)), hi = m.group(3) == null ? lo : Integer.parseInt(m.group(3));
            cuts.get(m.group(1)).add(lo);
            if (hi < 65535) cuts.get(m.group(1)).add(hi + 1);
        }
        List<String> out = new ArrayList<>();
        cuts.forEach((proto, ports) -> ports.forEach(p -> out.add(proto + ":" + p)));
        out.addAll(List.of("icmp:8:0", "icmp:8:5", "icmp:3:1", "icmp:3:4", "icmp:0:0", "icmp6:128:0", "icmp6:129:0", "app:ssl",
                "app:web-browsing", "app:other-app", "ipproto:50", "ipproto:47"));
        return List.copyOf(out);
    }

    /** Whether one canonical entry permits one traffic point (section 4.2: ports inclusive, ICMP type covers its codes). */
    static boolean permits(String entry, String point) {
        String[] p = point.split(":");
        Matcher m = PORTS.matcher(entry);
        if (m.matches()) {
            if (!p[0].equals(m.group(1))) return false;
            int lo = Integer.parseInt(m.group(2)), hi = m.group(3) == null ? lo : Integer.parseInt(m.group(3)), port = Integer.parseInt(p[1]);
            return lo <= port && port <= hi;
        }
        if (entry.startsWith("icmp/") || entry.startsWith("icmp6/")) {
            String proto = entry.substring(0, entry.indexOf('/'));
            String[] tc = entry.substring(proto.length() + 1).split("/");
            return p[0].equals(proto) && p[1].equals(tc[0]) && (tc.length == 1 || p[2].equals(tc[1]));
        }
        if (entry.startsWith("ipproto/")) return p[0].equals("ipproto") && p[1].equals(entry.substring("ipproto/".length()));
        if (entry.startsWith("app:pan:")) return p[0].equals("app") && p[1].equals(entry.substring("app:pan:".length()));
        throw new IllegalArgumentException("unexpected entry");
    }

    private record Eff(int rank, Set<String> allowed, int severity) {}

    /** The pair's statement in force (section 4.1; UNASSIGNED to UNASSIGNED without a cell is DENY_ALL, section 3.3). */
    private static Eff eff(Spec s, String source, String destination) {
        CellSpec c = s.cells.get(source + "->" + destination);
        String statement = c != null ? c.statement() : source.equals(U) && destination.equals(U) ? "DENY_ALL" : s.defaultStatement;
        List<String> services = c != null ? c.services() : List.of();
        Set<String> allowed = new TreeSet<>();
        if (statement.equals("ALLOW_ANY")) allowed.addAll(POINTS);
        else if (statement.equals("ALLOW_LISTED")) {
            List<String> expanded = new ArrayList<>();
            for (String e : services) {
                if (e.startsWith("set:")) expanded.addAll(s.sets.getOrDefault(e.substring(4), List.of()));
                else expanded.add(e);
            }
            for (String point : POINTS) if (expanded.stream().anyMatch(e -> permits(e, point))) allowed.add(point);
        }
        return new Eff(STATEMENTS.indexOf(statement), allowed, SEVERITIES.indexOf(c != null ? c.severity() : s.defaultSeverity));
    }

    private static final List<Long> ADDRESSES = addresses();

    private static List<Long> addresses() {
        List<Long> out = new ArrayList<>();
        for (long base : List.of(ip("192.0.2.0"), ip("198.51.100.0"))) for (int i = 0; i < 256; i++) out.add(base + i);
        out.add(ip("203.0.113.1"));
        return List.copyOf(out);
    }

    private static long ip(String text) {
        long v = 0;
        for (String part : text.split("\\.")) v = v * 256 + Integer.parseInt(part);
        return v;
    }

    /** The zone of one address: the longest block containing it, else UNASSIGNED (section 3.2). */
    private static String zoneOf(Spec s, long address) {
        int best = -1;
        String zone = U;
        for (var e : s.owner.entrySet()) {
            String[] cidr = e.getKey().split("/");
            int prefix = Integer.parseInt(cidr[1]);
            long mask = prefix == 0 ? 0 : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            if ((address & mask) == ip(cidr[0]) && prefix > best) { best = prefix; zone = e.getValue(); }
        }
        return zone;
    }

    /**
     * Why the model says this version change needs a rationale (empty: it does not). Named cases: the version default
     * changed (3.5); per zone pair present in both versions, a statement relaxed, traffic grown, or severity lowered
     * (3.5); an address left a zone (3.2, 3.5); and, per concrete address pair, traffic grown (3.3 "UNASSIGNED shrunk"
     * into a less strict zone, and every grown flow).
     */
    static Set<String> modelReasons(Spec b, Spec a) {
        Set<String> out = new TreeSet<>();
        if (!b.defaultStatement.equals(a.defaultStatement)) out.add("DEFAULT_STATEMENT_CHANGED");
        if (SEVERITIES.indexOf(a.defaultSeverity) < SEVERITIES.indexOf(b.defaultSeverity)) out.add("DEFAULT_SEVERITY_LOWERED");
        Set<String> both = new TreeSet<>(b.endpoints());
        both.retainAll(a.endpoints());
        for (String x : both) for (String y : both) {
            Eff eb = eff(b, x, y), ea = eff(a, x, y);
            if (ea.rank() > eb.rank()) out.add("PAIR_STATEMENT_RELAXED");
            if (!eb.allowed().containsAll(ea.allowed())) out.add("PAIR_TRAFFIC_GREW");
            if (ea.severity() < eb.severity()) out.add("PAIR_SEVERITY_LOWERED");
        }
        Set<List<String>> atoms = new LinkedHashSet<>();
        for (long address : ADDRESSES) atoms.add(List.of(zoneOf(b, address), zoneOf(a, address)));
        for (List<String> atom : atoms) if (!atom.get(0).equals(U) && !atom.get(0).equals(atom.get(1))) out.add("ADDRESS_LEFT_A_ZONE");
        for (List<String> x : atoms) for (List<String> y : atoms)
            if (!eff(b, x.get(0), y.get(0)).allowed().containsAll(eff(a, x.get(1), y.get(1)).allowed())) out.add("ADDRESS_FLOW_GREW");
        for (List<String> x : atoms) for (List<String> y : atoms) {
            boolean leftUnassigned = x.get(0).equals(U) && !x.get(1).equals(U) || y.get(0).equals(U) && !y.get(1).equals(U);
            if (leftUnassigned && eff(a, x.get(1), y.get(1)).severity() < eff(b, x.get(0), y.get(0)).severity())
                out.add("ADDRESS_SEVERITY_LOWERED");
        }
        return out;
    }

    private static ZoneMatrixService looseningService() {
        return new ZoneMatrixService(new Memory(), principals(Set.of("compliance-1")), MAPPER, CLOCK);
    }

    /** The diff view's rationale_required and the publish without rationale, for {@code before} active and {@code after} the draft. */
    @SuppressWarnings("unchecked")
    private static List<String> diffAndPublish(ZoneMatrixContent before, ZoneMatrixContent after, boolean loosens) {
        List<String> problems = new ArrayList<>();
        Memory store = new Memory();
        String activeId = "a0000000-0000-4000-8000-000000000001", draftId = "d0000000-0000-4000-8000-000000000002";
        store.rows.put(activeId, new Version(activeId, 1, "ACTIVE", 1, before.canonicalJson(), before.sha256(), null, BASE_EDITOR, NOW,
                BASE_EDITOR, NOW, BASE_PUBLISHER, NOW));
        store.rows.put(draftId, new Version(draftId, null, "DRAFT", 2, after.canonicalJson(), after.sha256(), activeId, "security-1", NOW,
                "security-1", NOW, null, null));
        store.revisions.add(new String[]{draftId, "security-1", "DRAFT_CREATE", "1"});
        store.revisions.add(new String[]{draftId, "security-1", "ZONE_UPDATE", "2"});
        var service = new ZoneMatrixService(store, principals(Set.of("compliance-1")), MAPPER, CLOCK);
        var diff = (Map<String, Object>) service.draft(View.NAMES, "compliance-1", false, true).get("diff");
        if (!Objects.equals(diff.get("rationale_required"), loosens)) problems.add("diff rationale_required " + diff.get("rationale_required"));
        if (((List<?>) diff.get("loosening")).isEmpty() == loosens) problems.add("diff loosening rows disagree with the classifier");
        String got;
        try {
            service.publish("compliance-1", false, new PublishRequest(2L, after.sha256(), null));
            got = ACCEPTED;
        } catch (Refused e) {
            got = e.code;
        }
        if (!got.equals(loosens ? RR : ACCEPTED)) problems.add("publish without rationale gave " + got);
        return problems;
    }

    /**
     * Addresses only from UNASSIGNED into one or two zones (new or existing, section 3.3); a new zone may get one cell,
     * towards another new zone or any endpoint (a cell of a zone present in both versions would be a pair change).
     */
    private static void shrinkUnassigned(Spec s, Random r) {
        List<String> targets = new ArrayList<>(), added = new ArrayList<>();
        List<String> absent = new ArrayList<>(ZONE_IDS);
        absent.removeAll(s.zones);
        for (int n = 1 + r.nextInt(2); n > 0; n--) {
            if (!absent.isEmpty() && r.nextDouble() < 0.7) {
                String z = absent.remove(r.nextInt(absent.size()));
                s.zones.add(z);
                targets.add(z);
                added.add(z);
            } else targets.add(any(s.zones, r));
        }
        for (String z : targets) {
            List<String> free = BLOCKS.stream().filter(b -> !s.owner.containsKey(b) && wholeBlockUnassigned(s, b)).toList();
            if (!free.isEmpty()) s.owner.put(pick(free, r), z);
        }
        if (!added.isEmpty() && r.nextDouble() < 0.8) {
            String a = pick(added, r), b = r.nextDouble() < 0.6 ? pick(targets, r) : any(s.endpoints(), r);
            s.put(r.nextBoolean() ? randomCell(r, s, a, b) : randomCell(r, s, b, a));
        }
    }

    private static boolean wholeBlockUnassigned(Spec s, String block) {
        String[] cidr = block.split("/");
        long start = ip(cidr[0]), size = 1L << (32 - Integer.parseInt(cidr[1]));
        for (long a = start; a < start + size; a++) if (!zoneOf(s, a).equals(U)) return false;
        return true;
    }

    /** Counters of one seed of the loosening oracle. */
    private static final class LooseningTally {
        final Map<String, Integer> kinds = new TreeMap<>(), reasons = new TreeMap<>();
        int pairs, required, notRequired, overReported, identical, published;
    }

    /** Assertions (a) to (d) of the brief for one generated version pair; disagreements go to {@code failures}. */
    private static void checkPair(ZoneMatrixService service, String where, Spec before, Spec after, Random r, LooseningTally t,
            List<String> failures) {
        t.pairs++;
        ZoneMatrixContent cb = before.build(null), ca = after.build(null);
        List<Loosening> got = service.loosening(Optional.of(cb), ca);
        Set<String> why = modelReasons(before, after);
        got.forEach(l -> t.kinds.merge(l.kind(), 1, Integer::sum));
        why.forEach(w -> t.reasons.merge(w, 1, Integer::sum));
        String states = " | before " + before.describe() + " | after " + after.describe();
        if (!why.isEmpty()) {
            t.required++;
            if (got.isEmpty()) failures.add(where + "(a) model " + why + " but no loosening" + states);
        } else {
            t.notRequired++;
            if (!got.isEmpty()) {
                if (got.stream().allMatch(l -> l.kind().equals("UNASSIGNED_SHRUNK"))) t.overReported++;
                else failures.add(where + "(b) invented loosening " + got + states);
            }
        }
        boolean moved = got.stream().anyMatch(l -> l.kind().equals("ADDRESSES_MOVED"));
        if (moved != why.contains("ADDRESS_LEFT_A_ZONE")) failures.add(where + "ADDRESSES_MOVED " + moved + " vs model " + why + states);
        // (b) identical content and the first version
        if (!service.loosening(Optional.of(cb), before.build(r)).isEmpty()) failures.add(where + "(b) identical content loosens");
        if (!service.loosening(Optional.empty(), ca).isEmpty()) failures.add(where + "(b) the first version loosens");
        // (c) deterministic and independent of input order, also through the stored canonical JSON
        if (!got.equals(service.loosening(Optional.of(before.build(r)), after.build(r)))) failures.add(where + "(c) order dependent");
        if (!got.equals(service.loosening(Optional.of(ZoneMatrixContent.parse(cb.canonicalJson(), MAPPER)),
                ZoneMatrixContent.parse(ca.canonicalJson(), MAPPER)))) failures.add(where + "(c) differs after a stored round trip");
        // (d) the diff view and the publish without rationale
        if (cb.sha256().equals(ca.sha256())) t.identical++;
        else {
            t.published++;
            for (String p : diffAndPublish(cb, ca, !got.isEmpty())) failures.add(where + "(d) " + p);
        }
    }

    @Test
    void looseningClassifierAgreesWithTheSemanticModel() {
        long started = System.nanoTime();
        ZoneMatrixService service = looseningService();
        List<String> failures = new ArrayList<>();
        StringBuilder report = new StringBuilder();
        for (long seed : LOOSENING_SEEDS) {
            Random r = new Random(seed);
            LooseningTally t = new LooseningTally();
            for (int i = 0; i < LOOSENING_PAIRS_PER_SEED; i++) {
                Spec before = randomSpec(r), after = before.copy();
                int edits = r.nextDouble() < 0.1 ? 0 : r.nextDouble() < 0.5 ? 1 : 1 + r.nextInt(4);
                for (int k = 0; k < edits; k++) mutate(after, r);
                checkPair(service, "seed " + seed + " random #" + i + " ", before, after, r, t, failures);
            }
            for (int i = 0; i < UNASSIGNED_SHRINK_PAIRS_PER_SEED; i++) {
                Spec before = randomSpec(r);
                if (r.nextBoolean()) before.cells.clear();
                Spec after = before.copy();
                shrinkUnassigned(after, r);
                checkPair(service, "seed " + seed + " unassigned-shrink #" + i + " ", before, after, r, t, failures);
            }
            int tightenOnly = 0;
            for (int i = 0; i < TIGHTENING_PAIRS_PER_SEED; i++) {
                Spec before = randomSpec(r), after = before.copy();
                for (int k = 1 + r.nextInt(3); k > 0; k--) tighten(after, r);
                List<Loosening> got = service.loosening(Optional.of(before.build(null)), after.build(null));
                Set<String> why = modelReasons(before, after);
                tightenOnly++;
                if (!got.isEmpty() || !why.isEmpty())
                    failures.add("seed " + seed + " tighten #" + i + " (b) code " + got + " model " + why + " | before " + before.describe()
                            + " | after " + after.describe());
            }
            report.append(String.format("loosening oracle seed=%d pairs=%d (random=%d unassigned_shrink=%d) required=%d not_required=%d "
                            + "identical_content=%d published_through_diff=%d tighten_only=%d OBSERVED_unassigned_shrunk_without_grown_flow=%d "
                            + "kinds=%s model_reasons=%s%n",
                    seed, t.pairs, LOOSENING_PAIRS_PER_SEED, UNASSIGNED_SHRINK_PAIRS_PER_SEED, t.required, t.notRequired, t.identical,
                    t.published, tightenOnly, t.overReported, t.kinds, t.reasons));
            assertTrue(t.required >= 60 && t.notRequired >= 20, "non-vacuity, seed " + seed + ": required " + t.required + " not " + t.notRequired);
            for (String k : List.of("DEFAULT_CHANGED", "STATEMENT_RELAXED", "SERVICES_ADDED", "SEVERITY_DOWNGRADED", "ADDRESSES_MOVED", "UNASSIGNED_SHRUNK"))
                assertTrue(t.kinds.getOrDefault(k, 0) >= 5, "non-vacuity: kind " + k + " seen " + t.kinds.getOrDefault(k, 0) + ", seed " + seed);
        }
        report.append(String.format("loosening oracle elapsed_ms=%d%n", (System.nanoTime() - started) / 1_000_000));
        System.out.print(report);
        assertTrue(failures.isEmpty(), failures.size() + " disagreements, first ones:\n" + String.join("\n", failures.subList(0, Math.min(10, failures.size()))));
    }

    private static List<String> kinds(Spec before, Spec after) {
        return looseningService().loosening(Optional.of(before.build(null)), after.build(null)).stream().map(Loosening::kind).toList();
    }

    private static Spec oneZone() {
        Spec s = new Spec();
        s.zones.add(ZONE_IDS.get(0));
        s.owner.put("192.0.2.0/25", ZONE_IDS.get(0));
        return s;
    }

    /**
     * Permanent regression (shrunk from the oracle, seed 20261129 unassigned-shrink #58): two new zones filled from
     * UNASSIGNED with an ALLOW_ANY cell between them. Traffic between those addresses grows from UNASSIGNED to
     * UNASSIGNED (DENY_ALL) to ALLOW_ANY, a loosening by section 3.3, but the classifier compared a new zone only with
     * endpoints that existed before and reported nothing, so the version published without a rationale.
     */
    @Test
    void regression_addressesLeavingUnassignedIntoTwoNewZonesWithAnAllowAnyCellBetweenThemNeedARationale() {
        String d = ZONE_IDS.get(3), e = ZONE_IDS.get(4);
        Spec before = oneZone(), after = before.copy();
        after.zones.addAll(List.of(d, e));
        after.owner.put("198.51.100.0/26", d);
        after.owner.put("198.51.100.128/28", e);
        after.put(new CellSpec(d, e, "ALLOW_ANY", List.of(), "MEDIUM"));
        assertEquals(Set.of("ADDRESS_FLOW_GREW"), modelReasons(before, after));
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(before, after).stream().distinct().toList());
        assertEquals(List.of(), diffAndPublish(before.build(null), after.build(null), true));
    }

    /**
     * Permanent regression (the same defect, second shape): addresses from UNASSIGNED join a zone that already had
     * addresses. Before, traffic from them to the zone's old addresses was UNASSIGNED to the zone (default DENY_ALL);
     * after, it is the zone's own ALLOW_ANY diagonal. The classifier compared only UNASSIGNED to UNASSIGNED (here also
     * ALLOW_ANY) and reported nothing.
     */
    @Test
    void regression_addressesLeavingUnassignedIntoAZoneWithOldAddressesAreComparedWithBothOrigins() {
        String a = ZONE_IDS.get(0);
        Spec before = oneZone();
        before.put(new CellSpec(U, U, "ALLOW_ANY", List.of(), "MEDIUM"));
        before.put(new CellSpec(a, a, "ALLOW_ANY", List.of(), "MEDIUM"));
        Spec after = before.copy();
        after.owner.put("198.51.100.0/26", a);
        assertEquals(Set.of("ADDRESS_FLOW_GREW"), modelReasons(before, after));
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(before, after).stream().distinct().toList());
        assertEquals(List.of(), diffAndPublish(before.build(null), after.build(null), true));
    }

    /**
     * OBSERVED_ answers where contract 3.5 is silent or read literally; pinned as today's behaviour and listed as
     * Product Owner questions, never decided here.
     */
    @Test
    void observedSilentCasesArePinned() {
        String a = ZONE_IDS.get(0), c = ZONE_IDS.get(2), d = ZONE_IDS.get(3);
        Map<String, List<String>> observed = new LinkedHashMap<>();

        Spec withEmpty = oneZone();
        withEmpty.zones.add(c);
        withEmpty.put(new CellSpec(c, a, "ALLOW_ANY", List.of(), "LOW"));
        Spec removed = withEmpty.copy();
        removed.removeZone(c);
        observed.put("OBSERVED_ZONE_WITHOUT_ADDRESSES_REMOVED", kinds(withEmpty, removed));

        Spec added = oneZone().copy();
        added.zones.add(d);
        added.put(new CellSpec(d, a, "ALLOW_ANY", List.of(), "LOW"));
        observed.put("OBSERVED_ZONE_WITHOUT_ADDRESSES_ADDED_WITH_AN_ALLOW_ANY_CELL", kinds(oneZone(), added));

        Spec webSet = oneZone();
        webSet.zones.add(c);
        webSet.owner.put("198.51.100.0/26", c);
        webSet.sets.put("web", List.of("tcp/443"));
        webSet.put(new CellSpec(a, c, "ALLOW_LISTED", List.of("set:web"), "HIGH"));
        Spec renamed = webSet.copy();
        renameSet(renamed, "web", "www");
        observed.put("OBSERVED_SERVICE_SET_RENAMED_WITH_THE_SAME_CONTENT", kinds(webSet, renamed));

        Spec listedDefault = oneZone();
        listedDefault.defaultStatement = "ALLOW_LISTED";
        observed.put("OBSERVED_DEFAULT_TIGHTENED_ALLOW_LISTED_TO_DENY_ALL", kinds(listedDefault, oneZone()));

        Spec raised = oneZone();
        raised.defaultSeverity = "CRITICAL";
        observed.put("OBSERVED_DEFAULT_SEVERITY_RAISED", kinds(oneZone(), raised));

        Spec towardsEmpty = withEmpty.copy();
        towardsEmpty.cells.clear();
        Spec filled = towardsEmpty.copy();
        filled.zones.add(d);
        filled.owner.put("198.51.100.0/26", d);
        filled.put(new CellSpec(d, c, "ALLOW_ANY", List.of(), "MEDIUM"));
        observed.put("OBSERVED_UNASSIGNED_SHRUNK_LOOSER_ONLY_TOWARDS_A_ZONE_WITHOUT_ADDRESSES", kinds(towardsEmpty, filled));

        Spec emptyListed = oneZone();
        emptyListed.put(new CellSpec(a, U, "ALLOW_LISTED", List.of(), "MEDIUM"));
        observed.put("OBSERVED_DENY_ALL_TO_ALLOW_LISTED_WITH_NO_SERVICES", kinds(oneZone(), emptyListed));

        observed.forEach((name, kinds) -> System.out.println("observed " + name + " -> " + kinds));
        assertEquals(List.of(), observed.get("OBSERVED_ZONE_WITHOUT_ADDRESSES_REMOVED"));
        assertEquals(List.of(), observed.get("OBSERVED_ZONE_WITHOUT_ADDRESSES_ADDED_WITH_AN_ALLOW_ANY_CELL"));
        assertEquals(List.of(), observed.get("OBSERVED_SERVICE_SET_RENAMED_WITH_THE_SAME_CONTENT"));
        assertEquals(List.of("DEFAULT_CHANGED"), observed.get("OBSERVED_DEFAULT_TIGHTENED_ALLOW_LISTED_TO_DENY_ALL"));
        assertEquals(List.of(), observed.get("OBSERVED_DEFAULT_SEVERITY_RAISED"));
        assertEquals(List.of("UNASSIGNED_SHRUNK"), observed.get("OBSERVED_UNASSIGNED_SHRUNK_LOOSER_ONLY_TOWARDS_A_ZONE_WITHOUT_ADDRESSES"));
        assertEquals(List.of("STATEMENT_RELAXED"), observed.get("OBSERVED_DENY_ALL_TO_ALLOW_LISTED_WITH_NO_SERVICES"));
    }

    /** An addressed move out of UNASSIGNED into new zone {@code d}, with the cells given for (d, UNASSIGNED) and (UNASSIGNED, d). */
    private static Spec movedIntoNewZone(String towardsUnassigned, String fromUnassigned) {
        String d = ZONE_IDS.get(3);
        Spec s = oneZone();
        s.zones.add(d);
        s.owner.put("198.51.100.0/26", d);
        if (towardsUnassigned != null) s.put(new CellSpec(d, U, "DENY_ALL", List.of(), towardsUnassigned));
        if (fromUnassigned != null) s.put(new CellSpec(U, d, "DENY_ALL", List.of(), fromUnassigned));
        return s;
    }

    /** Reading sheet Z-14 (Q12 option A): as strict but a lower severity than UNASSIGNED's is an UNASSIGNED shrink. */
    @Test
    void addressesLeavingUnassignedIntoAZoneWithALowerSeverityAreAnUnassignedShrink() {
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(oneZone(), movedIntoNewZone("LOW", "LOW")));
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(oneZone(), movedIntoNewZone("LOW", null)), "statements from the new zone");
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(oneZone(), movedIntoNewZone(null, "LOW")), "statements towards the new zone");
        assertEquals(List.of(), kinds(oneZone(), movedIntoNewZone("MEDIUM", "MEDIUM")), "equal severity and strictness");
        assertEquals(List.of(), kinds(oneZone(), movedIntoNewZone(null, null)), "no cell: the default applies");
        assertEquals(List.of(), kinds(oneZone(), movedIntoNewZone("HIGH", "CRITICAL")), "a higher severity");
        assertEquals(List.of("UNASSIGNED_SHRUNK"), kinds(oneZone(), movedIntoNewZone("HIGH", "LOW")), "one lower direction is enough");
    }

    /** The lower-severity move needs a rationale before publish; with one it publishes. */
    @Test
    void theLowerSeverityMoveIsRefusedWithoutARationaleAndPublishesWithOne() {
        ZoneMatrixContent before = oneZone().build(null), after = movedIntoNewZone("LOW", "LOW").build(null);
        assertEquals(List.of(), diffAndPublish(before, after, true));
        Memory store = new Memory();
        String activeId = "a0000000-0000-4000-8000-000000000001", draftId = "d0000000-0000-4000-8000-000000000002";
        store.rows.put(activeId, new Version(activeId, 1, "ACTIVE", 1, before.canonicalJson(), before.sha256(), null, BASE_EDITOR, NOW,
                BASE_EDITOR, NOW, BASE_PUBLISHER, NOW));
        store.rows.put(draftId, new Version(draftId, null, "DRAFT", 2, after.canonicalJson(), after.sha256(), activeId, "security-1", NOW,
                "security-1", NOW, null, null));
        store.revisions.add(new String[]{draftId, "security-1", "DRAFT_CREATE", "1"});
        store.revisions.add(new String[]{draftId, "security-1", "ZONE_UPDATE", "2"});
        var service = new ZoneMatrixService(store, principals(Set.of("compliance-1")), MAPPER, CLOCK);
        var published = service.publish("compliance-1", false, new PublishRequest(2L, after.sha256(), "synthetic rationale for a lower severity"));
        assertEquals(2, published.get("number"));
    }
}
