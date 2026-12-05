package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * G1575 / failure class 19: evaluation code has no hidden clock. Production code in the policy packages of the service module that
 * judges rules, schedules or traffic takes the instant it judges at as a parameter (a live request passes its own time; a
 * historical evaluation passes "no expiry skip"). A clock-less {@code now()} (any {@code java.time} type) or {@code System.currentTimeMillis()}
 * there silently turns "as of the request" into "as of today" for
 * callers that evaluate the past -- the review BLOCK of lane G1575, where the offline log analysis and the cutover assessment
 * judged old log rows against today's schedules.
 *
 * <p>Only the request and scheduler entry points listed below may read the clock. Each names the class, the method that
 * reads it and why that is an entry point or a wall-clock budget rather than evaluation. {@code System.nanoTime()} is a
 * monotonic duration measure, not a date, and is not covered; an injected {@link java.time.Clock} (a constructor default of
 * {@code Clock.systemUTC()}) is an explicit, replaceable dependency and is not a hidden clock. A stale entry (the method no longer reads the clock) fails
 * the test, so the list can only shrink or be justified again.
 */
class PolicyEvaluationTakesTimeFenceTest {

    private static final String SERVICE = "com.securityexpert.nexus.ui2.service.";
    private static final Pattern LAMBDA = Pattern.compile("lambda\\$(.+)\\$\\d+");

    /** "SimpleClassName#method" of the request/scheduler entry points that read the clock, with the reason. */
    private static final Set<String> ENTRY_POINTS = Set.of(
            // Per-request reads: the request's time is "now" and is handed on to the evaluators below.
            "PolicyQueryService#page",                  // rule viewer page: compiles the query predicate at request time
            "PolicyQueryService#ruleView",              // rule detail request: schedule status shown as of the request
            "PolicyQueryService#analysis",              // hygiene analysis request: log windows end at the request
            "PolicyQueryService#hygieneReport",         // hygiene report request
            "PolicyQueryService#rulesCsv",              // rule CSV export request: schedule status shown as of the request
            "PolicyQueryService#sourceHostnames",       // cache freshness of a device-name read
            "PolicyChangesService#parseCursor",         // default upper bound of a change-history request
            "PolicyFirewallNames#index",                // freshness window of the cached inventory read
            // Wall-clock budget of one assessment run (deadline given by the caller), not a judgement of any rule or schedule.
            "CutoverAssessment$Run#finish");

    private static boolean policyPackage(JavaClass c) {
        // Controllers are request entry points (the request's own time), whichever package they live in; they sat in
        // service.api, outside this fence, before module step 6 moved them into their module packages.
        return c.getPackageName().startsWith(SERVICE) && Arrays.asList(c.getPackageName().split("\\.")).contains("policy")
                && !c.getName().substring(c.getName().lastIndexOf('.') + 1).split("\\$")[0].endsWith("Controller");
    }

    private static boolean clockRead(JavaMethodCall call) {
        String owner = call.getTargetOwner().getName(), name = call.getName();
        if (owner.startsWith("java.time.") && name.equals("now")) {
            // now(Clock) takes the clock from the caller; now() and now(ZoneId) read the system clock.
            return call.getTarget().getRawParameterTypes().stream().noneMatch(t -> t.getName().equals("java.time.Clock"));
        }
        return owner.equals("java.lang.System") && name.equals("currentTimeMillis");
    }

    private static String entry(JavaMethodCall call) {
        String method = call.getOrigin().getName(), simple = call.getOriginOwner().getName();
        simple = simple.substring(simple.lastIndexOf('.') + 1);
        var lambda = LAMBDA.matcher(method);
        return simple + "#" + (lambda.matches() ? lambda.group(1) : method);
    }

    @Test
    void policyEvaluationCodeReadsNoClockOutsideTheRequestEntryPoints() {
        var classes = Ui2ArchitectureTest.productionClasses().stream().filter(PolicyEvaluationTakesTimeFenceTest::policyPackage).toList();
        assertTrue(classes.stream().anyMatch(c -> c.getSimpleName().equals("PolicyLookup")), "vacuous: PolicyLookup not imported");
        assertTrue(classes.stream().anyMatch(c -> c.getSimpleName().equals("HopPolicyEvaluator")), "vacuous: HopPolicyEvaluator not imported");
        var violations = new TreeSet<String>(); var used = new TreeSet<String>();
        for (var c : classes) for (var call : c.getMethodCallsFromSelf()) {
            if (!clockRead(call)) continue;
            String entry = entry(call);
            if (ENTRY_POINTS.contains(entry)) used.add(entry);
            else violations.add(entry + " reads " + call.getTargetOwner().getSimpleName() + "." + call.getName() + " (" + call.getSourceCodeLocation() + ")");
        }
        assertTrue(violations.isEmpty(), "policy evaluation code reads the clock; take the instant as a parameter, or list a request"
                + " entry point with its reason: " + violations);
        assertEquals(new TreeSet<>(ENTRY_POINTS), used, "stale entry-point entries (no clock read there any more)");
    }

    @Test
    void theEvaluatorsTheReviewNamedHaveNoClockAtAll() {
        var evaluators = Set.of("PolicyLookup", "HopPolicyEvaluator", "PolicyScheduleExpiry", "OfflineAnalysis", "ExpirySkip");
        var seen = new TreeSet<String>();
        for (var c : Ui2ArchitectureTest.productionClasses()) {
            if (!policyPackage(c)) continue;
            String top = c.getName().substring(c.getName().lastIndexOf('.') + 1).split("\\$")[0];
            if (!evaluators.contains(top)) continue;
            seen.add(top);
            assertFalse(c.getMethodCallsFromSelf().stream().anyMatch(PolicyEvaluationTakesTimeFenceTest::clockRead),
                    top + " must take its time as a parameter");
        }
        assertEquals(new TreeSet<>(evaluators), seen, "vacuous: an evaluator class was not imported");
    }
}
