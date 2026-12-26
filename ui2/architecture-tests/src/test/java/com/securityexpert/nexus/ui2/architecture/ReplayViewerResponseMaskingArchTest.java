package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.annotation.Annotation;
import java.lang.reflect.GenericArrayType;
import java.lang.reflect.Method;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.lang.reflect.WildcardType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.temporal.Temporal;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.ActionDescriptor;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.routes.ModuleRoutes;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethodCall;

/**
 * The masking architecture test of OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 7.2 (module structure step 4, Council S8).
 *
 * <p>All browser traffic to the aiview persona ({@code role:replay_viewer}) passes through one funnel
 * ({@code PrivacyMaskingResponseBodyAdvice}). This test makes it structurally impossible for a module team to add a response type
 * that silently bypasses the funnel or is masked twice:</p>
 * <ol>
 *   <li><b>Reachable routes.</b> Every route of {@link ModuleRoutes#ACTION_ID_BY_ROUTE} whose {@link ActionRegistry} action admits
 *       {@code role:replay_viewer} -- explicitly, through {@code AIVIEW_READONLY_ADMIN_READS} (the registry is built with that flag
 *       on, the widest admission any deployment can have) or because the action is open to every session -- is resolved to its
 *       Spring handler method. A reachable route without a handler fails.</li>
 *   <li><b>Declared body type.</b> The handler's return type is unwrapped ({@code ResponseEntity}, {@code Optional}, collections,
 *       arrays, maps) to its concrete leaf types. Each leaf is exactly one of: <b>(a)</b> a self-masking wrapper handled by an
 *       {@code instanceof} branch of the advice with a fail-closed {@code if (!x.masked()) throw new IllegalStateException}
 *       guard (or the one reviewed branch that masks inside the advice); <b>(b)</b> a DTO masked generically by the advice and
 *       registered with the test that proves it (the test file must exist and contain that test method); <b>(c)</b> an
 *       identity-free DTO from the allowlist whose components pass an automatic type check; or an untyped body
 *       ({@code Map}/{@code Object}/{@code JsonNode}/{@code ?}), which only the generic funnel can mask and which the funnel's
 *       own registered tests prove. Any other leaf type fails.</li>
 *   <li><b>Wrappers.</b> Every record with a {@code boolean masked} and a {@code body} component must have its branch in the advice;
 *       a wrapper with no branch, or a branch without the guard, fails (a new wrapper would otherwise be masked a second time, or
 *       reach aiview unmasked).</li>
 *   <li><b>Raw bodies.</b> A handler that can emit bytes or a stream bypasses the advice (it is not an object). Each reachable one is
 *       listed with its reason, its controller must read the replay-viewer predicate, and a stale entry fails.</li>
 * </ol>
 * The detection of a raw body is by declared type and by the types a controller refers to (bytecode); a handler that obtains a
 * stream through a type this test does not know is the residual risk that review must catch.
 */
class ReplayViewerResponseMaskingArchTest {

    private static final String ADVICE = "com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice";
    private static final String PRODUCTION_ROOT = "com.securityexpert.nexus.ui2.service";

    /**
     * (a, reviewed branch) The one advice branch with no {@code masked()} guard: it masks the body itself by
     * {@code PolicyPrivacy.mask}, so there is nothing to double-mask or to refuse. Value: the test that proves the masking.
     */
    private static final Map<String, String> BRANCH_MASKED_INSIDE_THE_ADVICE = Map.of(
            "PolicyResponse", "service/src/test/java/com/securityexpert/nexus/ui2/service/security/AiviewMaskingLeakAuditTest.java");

    /**
     * (b) A typed DTO masked by the generic funnel: leaf simple name to {test file relative to ui2/, test method that proves it
     * pseudonymizes synthetic hostnames/addresses for the replay viewer}.
     */
    private static final Map<String, String[]> GENERIC_MASKED_DTOS = Map.of(
            "JobPage", new String[] {
                    "service/src/test/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdviceTest.java",
                    "masksTheJobLogPageForReplayViewer"});

    /** The generic funnel's own proof that an untyped body is masked and marked {@code X-Nexus-Masked: true}. */
    private static final String FUNNEL_TEST =
            "service/src/test/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdviceTest.java";
    private static final List<String> FUNNEL_TEST_METHODS =
            List.of("marksAMaskedResponseWithTheMaskedHeaderAndOnlyThat", "returnsUnmaskedDataWhenNotReplayViewer",
                    "masksJacksonJsonNodeObjectsArraysAndTextNodesForReplayViewerAndFailsClosedOnNonPlainNodes");

    /**
     * (c) Identity-free DTOs (counts, booleans, enums, opaque ids, timestamps). A component of any other type is a failure
     * unless it is listed in {@link #CLOSED_VOCABULARY_COMPONENTS}.
     */
    private static final Set<String> IDENTITY_FREE_DTOS = Set.of("Stats", "Facets", "TranscriptHealth");

    /** {@code Type#component}: a text component that is a closed vocabulary (state words, job types, format and error codes). */
    private static final Map<String, String> CLOSED_VOCABULARY_COMPONENTS = Map.of(
            "Stats#byState", "state word (upper case) to count; the job state vocabulary",
            "Facets#states", "the job state vocabulary",
            "Facets#jobTypes", "the job type vocabulary (registered job type ids)",
            "TranscriptHealth#format", "the transcript format token written by the service",
            "TranscriptHealth#errorCode", "a fixed error code of the transcript loader");

    /** Types whose use makes a handler able to emit a body the advice cannot see (bytes, streams, direct response writes). */
    private static final Set<String> RAW_BODY_TYPES = Set.of(
            "org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody",
            "org.springframework.web.servlet.mvc.method.annotation.ResponseBodyEmitter",
            "org.springframework.web.servlet.mvc.method.annotation.SseEmitter",
            "org.springframework.core.io.Resource", "org.springframework.core.io.InputStreamResource",
            "org.springframework.core.io.ByteArrayResource", "org.springframework.core.io.FileSystemResource",
            "jakarta.servlet.http.HttpServletResponse", "byte[]");

    /**
     * Reviewed raw-body routes reachable by aiview: each masks its own bytes for the replay viewer (reviewed 2026-11-15 and
     * 2026-12-08). Value: how.
     */
    private static final Map<String, String> SELF_MASKING_RAW_ROUTES = Map.of(
            "GET /api/v2/jobs/export.csv", "rows go through the JSON record masking, then the rendered CSV text is masked once more",
            "GET /api/v2/packet-analysis/cases/*/export/expert-report", "ReportMasker projection; the raw workbook needs canRaw && !masked",
            "GET /api/v2/policy/changes.csv", "PolicyChangesService.csv(filters, masked, out) projects each row when masked",
            "GET /api/v2/policy/export.zip", "PolicyExportZip writes the masked rules.csv projection, masked file names and masked index rows",
            "GET /api/v2/reports/runs/*/download", "ReportService.download(actor, masked, id) serves the masked run file only");

    // ------------------------------------------------------------------------------------------------------ discovery

    record Endpoint(String routeKey, Class<?> controller, Method handler) {
    }

    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }

    private static String read(String relativeToUi2) throws IOException {
        return Files.readString(ui2Root().resolve(relativeToUi2));
    }

    /** Route keys whose action admits {@code role:replay_viewer} under the widest registry any deployment can have. */
    static Map<String, String> reachableRoutes() {
        ActionRegistry registry = new ActionRegistry(true);
        Map<String, String> reachable = new TreeMap<>();
        for (Map.Entry<String, String> route : ModuleRoutes.ACTION_ID_BY_ROUTE.entrySet()) {
            ActionDescriptor action = registry.find(route.getValue()).orElse(null);
            if (action == null) {
                continue;
            }
            if (action.requiredRoleToken().isEmpty() || action.requiredRoleTokens().contains(RoleToken.REPLAY_VIEWER)) {
                reachable.put(route.getKey(), route.getValue());
            }
        }
        return reachable;
    }

    private static String[] mappingPaths(Annotation annotation) throws ReflectiveOperationException {
        for (String attribute : new String[] {"path", "value"}) {
            String[] values = (String[]) annotation.annotationType().getMethod(attribute).invoke(annotation);
            if (values.length > 0) {
                return values;
            }
        }
        return new String[] {""};
    }

    private static String verbOf(Annotation annotation) throws ReflectiveOperationException {
        return switch (annotation.annotationType().getName()) {
            case "org.springframework.web.bind.annotation.GetMapping" -> "GET";
            case "org.springframework.web.bind.annotation.PostMapping" -> "POST";
            case "org.springframework.web.bind.annotation.PutMapping" -> "PUT";
            case "org.springframework.web.bind.annotation.DeleteMapping" -> "DELETE";
            case "org.springframework.web.bind.annotation.PatchMapping" -> "PATCH";
            case "org.springframework.web.bind.annotation.RequestMapping" -> {
                Object[] methods = (Object[]) annotation.annotationType().getMethod("method").invoke(annotation);
                yield methods.length == 0 ? null : methods[0].toString();
            }
            default -> null;
        };
    }

    /** Every controller handler of the service, keyed like {@link ModuleRoutes} ({@code METHOD /a/*}/b}: path variables as {@code *}). */
    static Map<String, Endpoint> handlers() throws ReflectiveOperationException {
        Map<String, Endpoint> handlers = new LinkedHashMap<>();
        for (JavaClass type : Ui2ArchitectureTest.productionClasses()) {
            if (!type.getPackageName().startsWith(PRODUCTION_ROOT)) {
                continue;
            }
            boolean controller = type.isAnnotatedWith("org.springframework.web.bind.annotation.RestController")
                    || type.isAnnotatedWith("org.springframework.stereotype.Controller");
            if (!controller) {
                continue;
            }
            Class<?> loaded = Class.forName(type.getName());
            String[] prefixes = {""};
            for (Annotation annotation : loaded.getAnnotations()) {
                if (annotation.annotationType().getName().equals("org.springframework.web.bind.annotation.RequestMapping")) {
                    prefixes = mappingPaths(annotation);
                }
            }
            for (Method method : loaded.getDeclaredMethods()) {
                for (Annotation annotation : method.getAnnotations()) {
                    String verb = verbOf(annotation);
                    if (verb == null) {
                        continue;
                    }
                    for (String prefix : prefixes) {
                        for (String path : mappingPaths(annotation)) {
                            String key = verb + " " + (prefix + path).replaceAll("\\{[^}/]*}", "*");
                            handlers.putIfAbsent(key, new Endpoint(key, loaded, method));
                        }
                    }
                }
            }
        }
        return handlers;
    }

    // ------------------------------------------------------------------------------------------- body type resolution

    /** The concrete leaf classes a declared return type can carry; {@code null} stands for an untyped body (the generic funnel). */
    static Set<Class<?>> leaves(Type type) {
        Set<Class<?>> out = new LinkedHashSet<>();
        collect(type, out);
        return out;
    }

    private static void collect(Type type, Set<Class<?>> out) {
        if (type instanceof WildcardType) {
            out.add(null);
        } else if (type instanceof GenericArrayType array) {
            collect(array.getGenericComponentType(), out);
        } else if (type instanceof ParameterizedType parameterized) {
            Class<?> raw = (Class<?>) parameterized.getRawType();
            if (raw.getName().equals("org.springframework.http.ResponseEntity") || Optional.class.isAssignableFrom(raw)
                    || Collection.class.isAssignableFrom(raw) || raw.getName().startsWith("java.util.concurrent.")) {
                for (Type argument : parameterized.getActualTypeArguments()) {
                    collect(argument, out);
                }
            } else if (Map.class.isAssignableFrom(raw)) {
                Type value = parameterized.getActualTypeArguments()[1];
                if (value instanceof Class<?> valueClass && !valueClass.equals(Object.class)) {
                    collect(valueClass, out);
                } else {
                    out.add(null);
                }
            } else {
                out.add(raw);
            }
        } else if (type instanceof Class<?> clazz) {
            if (clazz.isArray()) {
                collect(clazz.getComponentType(), out);
            } else if (clazz.equals(Object.class) || clazz.equals(String.class) || clazz.equals(void.class)
                    || clazz.equals(Void.class) || Map.class.isAssignableFrom(clazz) || Collection.class.isAssignableFrom(clazz)
                    || clazz.getName().startsWith("com.fasterxml.jackson.databind.")) {
                out.add(null);
            } else if (clazz.isPrimitive() || Number.class.isAssignableFrom(clazz) || clazz.equals(Boolean.class)) {
                out.add(null);
            } else {
                out.add(clazz);
            }
        } else {
            out.add(null);
        }
    }

    private static String rawTypeNameOf(Type type) {
        if (type instanceof Class<?> clazz) {
            return clazz.isArray() ? clazz.getComponentType().getName() + "[]" : clazz.getName();
        }
        if (type instanceof ParameterizedType parameterized) {
            return ((Class<?>) parameterized.getRawType()).getName();
        }
        return type.getTypeName();
    }

    /** True when the declared return type or a declared type argument is one of the raw-body types, or a parameter writes the response. */
    static boolean declaresRawBody(Method handler) {
        List<Type> declared = new ArrayList<>();
        declared.add(handler.getGenericReturnType());
        if (handler.getGenericReturnType() instanceof ParameterizedType parameterized) {
            declared.addAll(List.of(parameterized.getActualTypeArguments()));
        }
        declared.addAll(List.of(handler.getGenericParameterTypes()));
        for (Type type : declared) {
            if (RAW_BODY_TYPES.contains(rawTypeNameOf(type))) {
                return true;
            }
        }
        return handler.getReturnType().equals(void.class) && handler.getParameterCount() > 0
                && List.of(handler.getParameterTypes()).stream().anyMatch(p -> p.getName().equals("jakarta.servlet.http.HttpServletResponse"));
    }

    /** True when the controller class refers to a raw-body type in its bytecode (a method call, a constructor call or a return type). */
    private static boolean controllerTouchesRawBodyTypes(JavaClass controller) {
        for (var method : controller.getMethods()) {
            for (JavaMethodCall call : method.getMethodCallsFromSelf()) {
                if (RAW_BODY_TYPES.contains(call.getTargetOwner().getName())
                        || RAW_BODY_TYPES.contains(call.getTarget().getRawReturnType().getName())) {
                    return true;
                }
            }
            for (var constructorCall : method.getConstructorCallsFromSelf()) {
                if (RAW_BODY_TYPES.contains(constructorCall.getTargetOwner().getName())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean controllerReadsTheReplayViewerPredicate(JavaClass controller) {
        for (var method : controller.getMethods()) {
            for (JavaMethodCall call : method.getMethodCallsFromSelf()) {
                if (call.getTargetOwner().getName().equals(ADVICE) && call.getTarget().getName().equals("isReplayViewer")) {
                    return true;
                }
            }
            for (var access : method.getFieldAccesses()) {
                if (access.getTarget().getName().equals("IS_REPLAY_VIEWER_ATTRIBUTE")) {
                    return true;
                }
            }
        }
        return false;
    }

    // ----------------------------------------------------------------------------------------------- the advice source

    /** Advice branch simple name to the source text of that branch (up to the next branch or the generic path). */
    static Map<String, String> adviceBranches() throws IOException {
        String source = read("service/src/main/java/com/securityexpert/nexus/ui2/service/privacy/PrivacyMaskingResponseBodyAdvice.java");
        Matcher matcher = Pattern.compile("if \\(body instanceof ([\\w.]+) (\\w+)\\) \\{").matcher(source);
        List<int[]> spans = new ArrayList<>();
        List<String> names = new ArrayList<>();
        while (matcher.find()) {
            spans.add(new int[] {matcher.start(), -1});
            String fqn = matcher.group(1);
            names.add(fqn.substring(fqn.lastIndexOf('.') + 1));
        }
        int genericPath = source.indexOf("if (!Boolean.TRUE.equals(isReplayViewer)) {\n            return body;");
        Map<String, String> branches = new LinkedHashMap<>();
        for (int i = 0; i < names.size(); i++) {
            int end = i + 1 < names.size() ? spans.get(i + 1)[0] : genericPath;
            branches.put(names.get(i), source.substring(spans.get(i)[0], end));
        }
        return branches;
    }

    private static boolean hasFailClosedGuard(String branch) {
        return Pattern.compile("if \\(!\\w+\\.masked\\(\\)\\) throw new IllegalStateException\\(").matcher(branch).find();
    }

    /** Records that carry a masked flag and a body: the self-masking wrapper shape. */
    static Set<String> wrapperRecords() {
        Set<String> wrappers = new TreeSet<>();
        for (JavaClass type : Ui2ArchitectureTest.productionClasses()) {
            if (!type.getPackageName().startsWith(PRODUCTION_ROOT) || !type.isRecord()) {
                continue;
            }
            Set<String> components = new TreeSet<>();
            type.getFields().forEach(field -> components.add(field.getName() + ":" + field.getRawType().getName()));
            if (components.contains("masked:boolean") && components.stream().anyMatch(c -> c.startsWith("body:"))) {
                wrappers.add(type.getSimpleName());
            }
        }
        return wrappers;
    }

    // -------------------------------------------------------------------------------------------------- classification

    /** Why a leaf is not covered, or {@code null} when it is covered by (a), (b) or (c). */
    static String uncoveredReason(Class<?> leaf, Map<String, String> branches, Set<String> identityFree,
            Map<String, String[]> genericRegistry, Map<String, String> vocabulary) throws IOException {
        String simple = leaf.getSimpleName();
        if (branches.containsKey(simple)) {
            return null;
        }
        if (genericRegistry.containsKey(simple)) {
            String[] proof = genericRegistry.get(simple);
            String test = read(proof[0]);
            return test.contains("void " + proof[1] + "(") ? null : "registered masking test " + proof[1] + " is missing from " + proof[0];
        }
        if (identityFree.contains(simple)) {
            if (!leaf.isRecord()) {
                return simple + " is allowlisted as identity-free but is not a record";
            }
            for (RecordComponent component : leaf.getRecordComponents()) {
                if (!identityFreeComponent(component.getGenericType()) && !vocabulary.containsKey(simple + "#" + component.getName())) {
                    return simple + "#" + component.getName() + " (" + component.getGenericType().getTypeName()
                            + ") is neither a count, boolean, enum, opaque id nor a listed closed vocabulary";
                }
            }
            return null;
        }
        return simple + " " + UNMAPPED_REASON + ", not a registered generic DTO and not allowlisted identity-free";
    }

    /** The reason text of a response type with no masking of its own: a work item, not a failure (PO 2026-12-15, M-04). */
    static final String UNMAPPED_REASON = "is not a self-masking wrapper";

    private static boolean identityFreeComponent(Type type) {
        if (type instanceof Class<?> clazz) {
            return clazz.isPrimitive() || Number.class.isAssignableFrom(clazz) || clazz.equals(Boolean.class) || clazz.isEnum()
                    || clazz.equals(UUID.class) || Temporal.class.isAssignableFrom(clazz) || clazz.equals(java.time.Duration.class);
        }
        return false;
    }

    /**
     * Whether the advice lets a class through as it is at runtime (scalars, raw bodies, identity-free types). Read by
     * reflection: the service module's Spring dependencies are not on this module's compile classpath.
     */
    static boolean adviceListsType(Class<?> type) throws ReflectiveOperationException {
        return (boolean) Class.forName(ADVICE).getMethod("isListedType", Class.class).invoke(null, type);
    }

    /** The identity-free body classes the advice lists by class (read by reflection, see {@link #adviceListsType}). */
    @SuppressWarnings("unchecked")
    static Set<Class<?>> adviceIdentityFreeBodyTypes() throws ReflectiveOperationException {
        return (Set<Class<?>>) Class.forName(ADVICE).getField("IDENTITY_FREE_BODY_TYPES").get(null);
    }

    /**
     * The response types of every controller handler (not only the aiview-reachable ones) that no masking of the advice
     * lists: leaf class binary name to the routes returning it. A type is listed when the advice has a wrapper branch for
     * it, it is a registered generic DTO, it is identity-free, or the advice lets its class through as a scalar or a raw
     * body ({@code PrivacyMaskingResponseBodyAdvice.isListedType}). Untyped bodies ({@code Map}, {@code Object},
     * {@code JsonNode}, {@code ?}) are masked by the funnel's key-aware pass and are not in this list.
     */
    static java.util.SortedMap<String, java.util.SortedSet<String>> unmappedResponseTypes() throws Exception {
        Map<String, String> branches = adviceBranches();
        java.util.SortedMap<String, java.util.SortedSet<String>> unmapped = new TreeMap<>();
        for (Endpoint endpoint : handlers().values()) {
            for (Class<?> leaf : leaves(endpoint.handler().getGenericReturnType())) {
                if (leaf == null || RAW_BODY_TYPES.contains(leaf.getName())) {
                    continue;
                }
                if (adviceListsType(leaf)) {
                    continue;
                }
                if (uncoveredReason(leaf, branches, IDENTITY_FREE_DTOS, GENERIC_MASKED_DTOS, CLOSED_VOCABULARY_COMPONENTS) == null) {
                    continue;
                }
                unmapped.computeIfAbsent(leaf.getName(), name -> new java.util.TreeSet<>()).add(endpoint.routeKey());
            }
        }
        return unmapped;
    }

    // ------------------------------------------------------------------------------------------------------------ tests

    @Test
    void everyReplayViewerReachableRouteResolvesToAHandler() throws Exception {
        Map<String, String> reachable = reachableRoutes();
        Map<String, Endpoint> handlers = handlers();
        assertTrue(reachable.size() > 200, "reachable routes: " + reachable.size() + " (a vacuous test proves nothing)");
        List<String> missing = new ArrayList<>();
        for (String route : reachable.keySet()) {
            if (!handlers.containsKey(route)) {
                missing.add(route);
            }
        }
        assertEquals(List.of(), missing, "a replay_viewer-reachable route has no resolvable controller handler");
    }

    @Test
    void everyAdviceBranchFailsClosedAndEveryWrapperHasABranch() throws Exception {
        Map<String, String> branches = adviceBranches();
        assertTrue(branches.size() >= 10, "advice branches: " + branches.keySet());
        List<String> problems = new ArrayList<>();
        for (Map.Entry<String, String> branch : branches.entrySet()) {
            if (hasFailClosedGuard(branch.getValue())) {
                continue;
            }
            String proof = BRANCH_MASKED_INSIDE_THE_ADVICE.get(branch.getKey());
            if (proof == null) {
                problems.add(branch.getKey() + ": advice branch with no `if (!x.masked()) throw new IllegalStateException` guard");
            } else if (!read(proof).contains(branch.getKey())) {
                problems.add(branch.getKey() + ": the reviewed masking proof " + proof + " does not mention it");
            }
        }
        for (String wrapper : wrapperRecords()) {
            if (!branches.containsKey(wrapper)) {
                problems.add(wrapper + ": a masked/body wrapper record with no branch in the advice (it would be masked a second time)");
            }
        }
        for (String reviewed : BRANCH_MASKED_INSIDE_THE_ADVICE.keySet()) {
            if (!branches.containsKey(reviewed)) {
                problems.add(reviewed + ": stale entry in BRANCH_MASKED_INSIDE_THE_ADVICE");
            }
        }
        assertEquals(List.of(), problems);
    }

    @Test
    void everyReplayViewerReachableResponseTypeIsCovered() throws Exception {
        Map<String, Endpoint> handlers = handlers();
        Map<String, String> branches = adviceBranches();
        List<String> problems = new ArrayList<>();
        Set<String> typedLeavesSeen = new TreeSet<>();
        int untyped = 0;
        for (String route : reachableRoutes().keySet()) {
            Endpoint endpoint = handlers.get(route);
            if (endpoint == null) {
                continue;
            }
            for (Class<?> leaf : leaves(endpoint.handler().getGenericReturnType())) {
                if (leaf == null) {
                    untyped++;
                    continue;
                }
                if (RAW_BODY_TYPES.contains(leaf.getName())) {
                    continue; // a byte or stream body is covered by rawBodyHandlersReachableByReplayViewerAreReviewedSelfMasking
                }
                typedLeavesSeen.add(leaf.getSimpleName());
                String reason = uncoveredReason(leaf, branches, IDENTITY_FREE_DTOS, GENERIC_MASKED_DTOS, CLOSED_VOCABULARY_COMPONENTS);
                // PO decision 2026-12-15 (M-04): a type with no masking of its own does not block the build. At runtime the
                // advice masks it generically and raises a notification; ResponseTypeMaskingCoverageTest lists it as a work
                // item. A broken registry entry (a missing proof, a free-text component) still fails here.
                if (reason != null && !reason.contains(UNMAPPED_REASON)) {
                    problems.add(route + " -> " + reason);
                }
            }
        }
        assertEquals(List.of(), problems, "a replay_viewer-reachable response type has no masking coverage (contract 7.2)");
        assertTrue(untyped > 100, "untyped bodies: " + untyped);
        // The funnel that masks every untyped body is itself proved by registered tests.
        String funnelTest = read(FUNNEL_TEST);
        for (String method : FUNNEL_TEST_METHODS) {
            assertTrue(funnelTest.contains("void " + method + "("), "the generic funnel's registered test " + method + " is missing");
        }
        // No stale registry entry: every registered or allowlisted type is still reachable.
        Set<String> registered = new TreeSet<>(GENERIC_MASKED_DTOS.keySet());
        registered.addAll(IDENTITY_FREE_DTOS);
        registered.removeAll(typedLeavesSeen);
        assertEquals(Set.of(), registered, "registered types that no replay_viewer-reachable handler returns any more");
    }

    @Test
    void theIdentityFreeAllowlistIsTheListTheAdviceUsesAtRuntime() throws Exception {
        Set<String> runtime = new TreeSet<>();
        for (Class<?> type : adviceIdentityFreeBodyTypes()) {
            runtime.add(type.getSimpleName());
        }
        assertEquals(new TreeSet<>(IDENTITY_FREE_DTOS), runtime,
                "IDENTITY_FREE_DTOS here and IDENTITY_FREE_BODY_TYPES in the advice must list the same types");
    }

    @Test
    void rawBodyHandlersReachableByReplayViewerAreReviewedSelfMasking() throws Exception {
        Map<String, Endpoint> handlers = handlers();
        List<String> problems = new ArrayList<>();
        Set<String> rawRoutes = new TreeSet<>();
        for (String route : reachableRoutes().keySet()) {
            Endpoint endpoint = handlers.get(route);
            if (endpoint == null) {
                continue;
            }
            JavaClass controller = Ui2ArchitectureTest.productionClasses().get(endpoint.controller());
            boolean declared = declaresRawBody(endpoint.handler());
            boolean untypedInRawController = !declared && leaves(endpoint.handler().getGenericReturnType()).contains(null)
                    && controllerTouchesRawBodyTypes(controller);
            if (!declared && !untypedInRawController) {
                continue;
            }
            if (declared) {
                rawRoutes.add(route);
                if (!SELF_MASKING_RAW_ROUTES.containsKey(route)) {
                    problems.add(route + ": reachable raw/stream body bypasses the advice and is not in SELF_MASKING_RAW_ROUTES");
                }
            }
            if (!controllerReadsTheReplayViewerPredicate(controller)) {
                problems.add(route + ": " + controller.getSimpleName() + " can emit a raw body but never reads the replay-viewer predicate");
            }
        }
        for (String reviewed : SELF_MASKING_RAW_ROUTES.keySet()) {
            if (!rawRoutes.contains(reviewed)) {
                problems.add(reviewed + ": stale entry in SELF_MASKING_RAW_ROUTES (no longer a reachable raw-body route)");
            }
        }
        assertEquals(List.of(), problems);
    }

    // ------------------------------------------------------------------------------- the test tests its own rules

    private record SyntheticHostnameDto(String hostname, long count) {
    }

    private record SyntheticCountDto(long total, boolean ok) {
    }

    @Test
    void anUnregisteredTypedDtoWithFreeTextIsReportedAsUncovered() throws Exception {
        Map<String, String> branches = adviceBranches();
        String reason = uncoveredReason(SyntheticHostnameDto.class, branches, Set.of(), Map.of(), Map.of());
        assertTrue(reason != null && reason.contains("not a self-masking wrapper"), reason);
    }

    @Test
    void anAllowlistedIdentityFreeDtoWithAFreeTextComponentIsRejected() throws Exception {
        Map<String, String> branches = adviceBranches();
        String reason = uncoveredReason(SyntheticHostnameDto.class, branches, Set.of("SyntheticHostnameDto"), Map.of(), Map.of());
        assertTrue(reason != null && reason.contains("SyntheticHostnameDto#hostname"), reason);
        assertEquals(null, uncoveredReason(SyntheticHostnameDto.class, branches, Set.of("SyntheticHostnameDto"), Map.of(),
                Map.of("SyntheticHostnameDto#hostname", "synthetic closed vocabulary")));
        assertEquals(null, uncoveredReason(SyntheticCountDto.class, branches, Set.of("SyntheticCountDto"), Map.of(), Map.of()));
    }

    @Test
    void aBranchWithoutTheFailClosedGuardIsRecognisedAsUnguarded() {
        assertFalse(hasFailClosedGuard("if (body instanceof X x) {\n return x.body();\n}"));
        assertTrue(hasFailClosedGuard("if (!x.masked()) throw new IllegalStateException(\"required\");"));
    }

    @Test
    void returnTypesUnwrapToTheirLeaves() throws Exception {
        record Holder(java.util.List<SyntheticCountDto> list, Optional<SyntheticHostnameDto> optional,
                Map<String, Object> map) {
        }
        assertEquals(Set.of(SyntheticCountDto.class), leaves(Holder.class.getDeclaredField("list").getGenericType()));
        assertEquals(Set.of(SyntheticHostnameDto.class), leaves(Holder.class.getDeclaredField("optional").getGenericType()));
        Set<Class<?>> untyped = new LinkedHashSet<>();
        untyped.add(null);
        assertEquals(untyped, leaves(Holder.class.getDeclaredField("map").getGenericType()));
    }
}
