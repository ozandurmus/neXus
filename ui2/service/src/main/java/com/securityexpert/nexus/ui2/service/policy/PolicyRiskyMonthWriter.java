package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Due;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Month;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.NewRule;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRiskyMonthRepository.Written;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Writer of the monthly risky rules (docs/design/MONTHLY_RISKY_RULES_2027_01_01.md): one stored policy per tick, only when its current
 * collection is newer than the row of that collection's month, under the shared {@link PolicyBackgroundLock}. Nothing schedules a month
 * end: a row stays as the last complete collection read in its month. An incomplete or pending collection writes nothing. The risk marks
 * are {@link PolicyRiskyRules}' own. Contacts no device; logs carry exception class names only.
 */
@Component
public class PolicyRiskyMonthWriter {
    private static final System.Logger LOG = System.getLogger(PolicyRiskyMonthWriter.class.getName());
    static final String TAG = "[POLICY_RISKY_MONTH]";
    /** The definition of the stored marks; raised when {@link PolicyRiskyRules} or the verdict it reads changes what a mark means. */
    static final int DEFINITION_VERSION = 1;
    static final int RETENTION_MONTHS = 24;
    static final ZoneOffset DISPLAY_ZONE = ZoneOffset.ofHours(3);
    static final int MAX_ATTEMPTS = 3;
    static final int MAX_NAMES = 20;
    static final int MAX_NAME_CHARS = 200;

    enum Outcome { LOCKED, IDLE, WRITTEN, INCOMPLETE_SKIPPED, NOT_NEWER, SNAPSHOT_CHANGED, FAILED }

    interface Store {
        List<Due> due(Collection<String> vendors, Instant since, int definitionVersion);
        Written write(Month month, List<NewRule> rules);
        int prune(LocalDate oldestKept);

        static Store of(PolicyRiskyMonthRepository repository) {
            return new Store() {
                @Override public List<Due> due(Collection<String> vendors, Instant since, int version) { return repository.due(vendors, since, version); }
                @Override public Written write(Month month, List<NewRule> rules) { return repository.write(month, rules); }
                @Override public int prune(LocalDate oldestKept) { return repository.prune(oldestKept); }
            };
        }
    }

    interface Engine {
        Optional<PolicySnapshot> find(String policyId);
        PolicyQueryService.MonthlyRisk risk(PolicySnapshot snapshot);

        static Engine of(PolicyQueryService policies) {
            return new Engine() {
                @Override public Optional<PolicySnapshot> find(String id) { return policies.find(id); }
                @Override public PolicyQueryService.MonthlyRisk risk(PolicySnapshot snapshot) { return policies.monthlyRisk(snapshot); }
            };
        }
    }

    private final Store store;
    private final Engine engine;
    private final PolicyBackgroundLock lock;
    private final Clock clock;
    private final Map<String, Integer> attempts = new HashMap<>();
    /** Collections passed over (incomplete, or failed {@link #MAX_ATTEMPTS} times) until the stored collection changes. */
    private final Set<String> passed = new HashSet<>();

    @Autowired
    public PolicyRiskyMonthWriter(TransactionBoundary transactions, PolicyQueryService policies, PolicyBackgroundLock lock) {
        this(Store.of(new PolicyRiskyMonthRepository(transactions)), Engine.of(policies), lock, Clock.systemUTC());
    }

    PolicyRiskyMonthWriter(Store store, Engine engine, PolicyBackgroundLock lock, Clock clock) {
        this.store = Objects.requireNonNull(store, "store");
        this.engine = Objects.requireNonNull(engine, "engine");
        this.lock = Objects.requireNonNull(lock, "lock");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    static YearMonth monthOf(Instant at) { return YearMonth.from(at.atOffset(DISPLAY_ZONE)); }

    @Scheduled(fixedDelay = 30_000, initialDelay = 60_000)
    public void tick() { runOnce(); }

    synchronized Outcome runOnce() {
        if (!lock.tryAcquire()) return Outcome.LOCKED;
        try {
            LocalDate oldestKept = monthOf(clock.instant()).minusMonths(RETENTION_MONTHS - 1).atDay(1);
            store.prune(oldestKept);
            List<Due> due = store.due(PolicyRiskyRules.VENDORS, oldestKept.atStartOfDay().toInstant(DISPLAY_ZONE), DEFINITION_VERSION);
            Set<String> keys = new HashSet<>();
            for (var d : due) keys.add(key(d));
            attempts.keySet().retainAll(keys);
            passed.retainAll(keys);
            for (var d : due) if (!passed.contains(key(d))) return write(d);
            return Outcome.IDLE;
        } catch (RuntimeException failed) {
            LOG.log(System.Logger.Level.WARNING, TAG + " tick skipped: " + failed.getClass().getSimpleName());
            return Outcome.FAILED;
        } finally {
            lock.release();
        }
    }

    private static String key(Due due) { return due.policyId() + "\u0000" + due.collectedAt(); }

    private Outcome write(Due due) {
        String key = key(due);
        try {
            var found = engine.find(due.policyId());
            if (found.isEmpty()) return Outcome.SNAPSHOT_CHANGED;
            if (!found.get().ruleComplete()) {
                passed.add(key);
                return Outcome.INCOMPLETE_SKIPPED;
            }
            var risk = engine.risk(found.get());
            var rules = rules(risk);
            Written written = store.write(month(due, risk.result()), rules);
            attempts.remove(key);
            return switch (written) {
                case WRITTEN -> Outcome.WRITTEN;
                case NOT_NEWER -> Outcome.NOT_NEWER;
                case SNAPSHOT_CHANGED -> Outcome.SNAPSHOT_CHANGED;
            };
        } catch (RuntimeException failed) {
            int n = attempts.merge(key, 1, Integer::sum);
            if (n >= MAX_ATTEMPTS) passed.add(key);
            LOG.log(System.Logger.Level.WARNING, TAG + " one policy not written (attempt " + n + " of " + MAX_ATTEMPTS + "): "
                + failed.getClass().getSimpleName());
            return Outcome.FAILED;
        }
    }

    /** The counts of one evaluation. {@code risky} and {@code notEvaluable} count rules by the marks that count only. */
    static Month month(Due due, PolicyRiskyRules.Result result) {
        int risky = 0, notEvaluable = 0;
        for (var entry : result.entries()) {
            if (entry.marks().stream().anyMatch(PolicyRiskyMonthReader.MARKS::contains)) risky++;
            if (entry.unknown().stream().anyMatch(PolicyRiskyMonthReader.MARKS::contains)) notEvaluable++;
        }
        return new Month(due.policyId(), monthOf(due.collectedAt()).atDay(1), due.collectedAt(), PolicyRiskyMonthRepository.READ,
            DEFINITION_VERSION, result.assessed(), result.notAssessed(), risky, notEvaluable,
            count(result, PolicyRiskyRules.ANY_SOURCE), count(result, PolicyRiskyRules.ANY_DESTINATION), count(result, PolicyRiskyRules.ANY_SERVICE),
            count(result, PolicyRiskyRules.ANY_ALL), count(result, PolicyRiskyRules.BROAD_ACCESS), count(result, PolicyRiskyRules.HIGH_RISK_SERVICE));
    }

    private static int count(PolicyRiskyRules.Result result, String mark) {
        return result.list(mark, PolicyRiskyRules.MEMBERS).size();
    }

    /** The rows of the rules with any mark or not evaluable one; one row for a rule that appears twice (a reused inline layer). */
    static List<NewRule> rules(PolicyQueryService.MonthlyRisk risk) {
        Map<Rule, Section> sections = new IdentityHashMap<>();
        for (var section : risk.snapshot().sections()) for (var rule : section.rules()) sections.put(rule, section);
        Map<List<Object>, PolicyRiskyRules.Entry> distinct = new LinkedHashMap<>();
        Map<List<Object>, Integer> perKey = new HashMap<>();
        for (var entry : risk.result().entries()) {
            if (entry.marks().isEmpty() && entry.unknown().isEmpty()) continue;
            var identity = identity(sections.get(entry.rule()), entry.rule());
            var key = new ArrayList<>(identity);
            key.add(entry.rule().id());
            if (distinct.putIfAbsent(key, entry) == null) perKey.merge(identity, 1, Integer::sum);
        }
        var objects = risk.snapshot().objects();
        List<NewRule> out = new ArrayList<>(distinct.size());
        for (var entry : distinct.values()) {
            Rule rule = entry.rule();
            Section section = sections.get(rule);
            var source = names(rule.source(), objects);
            var destination = names(rule.destination(), objects);
            var service = names(rule.service(), objects);
            List<String> negated = new ArrayList<>(0);
            if (rule.source().negated()) negated.add("source");
            if (rule.destination().negated()) negated.add("destination");
            if (rule.service().negated()) negated.add("service");
            out.add(new NewRule(section.source(), section.name(), rule.uuid(), rule.name(), rule.id(), rule.number(),
                perKey.get(identity(section, rule)) > 1, entry.marks(), entry.unknown(), source.names, source.kinds,
                destination.names, destination.kinds, service.names, service.kinds, source.more, destination.more, service.more, negated));
        }
        return out;
    }

    private static List<Object> identity(Section section, Rule rule) {
        return rule.uuid() != null && !rule.uuid().isEmpty() ? List.of(rule.uuid())
            : Arrays.asList((Object) section.source(), section.name(), rule.name());
    }

    private record Names(List<String> names, List<String> kinds, int more) {}

    private static Names names(Cell cell, Map<String, PolicySnapshot.PolicyObject> objects) {
        List<String> names = new ArrayList<>(), kinds = new ArrayList<>();
        for (String ref : cell.refs()) {
            if (names.size() == MAX_NAMES) break;
            var object = objects.get(ref);
            String name = object == null || object.name() == null ? "UNKNOWN" : object.name();
            names.add(name.length() > MAX_NAME_CHARS ? name.substring(0, MAX_NAME_CHARS) : name);
            kinds.add(object == null || object.type() == null ? "UNKNOWN" : object.type());
        }
        return new Names(names, kinds, cell.refs().size() - names.size());
    }
}
