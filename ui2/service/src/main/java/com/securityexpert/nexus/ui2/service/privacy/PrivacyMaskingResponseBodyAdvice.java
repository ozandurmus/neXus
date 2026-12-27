package com.securityexpert.nexus.ui2.service.privacy;

import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.MethodParameter;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.service.api.JobTranscriptController;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobEvent;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

/**
 * Server-side presentation funnel implementing C9 contract §4 and §6.
 * Intercepts outgoing HTTP responses and applies deterministic, relationship-preserving
 * HMAC pseudonymization for sessions holding {@code role:replay_viewer}.
 * Cached and persistent entities in PostgreSQL and background workers remain 100% operational on raw data.
 */
@ControllerAdvice
public class PrivacyMaskingResponseBodyAdvice implements ResponseBodyAdvice<Object> {

    private final SubnetPreservingIpMasker ipMasker;
    private final TopologyNamePseudonymizer topologyPseudonymizer;

    public PrivacyMaskingResponseBodyAdvice(SubnetPreservingIpMasker ipMasker,
            TopologyNamePseudonymizer topologyPseudonymizer) {
        this.ipMasker = Objects.requireNonNull(ipMasker, "ipMasker");
        this.topologyPseudonymizer = Objects.requireNonNull(topologyPseudonymizer, "topologyPseudonymizer");
    }

    private static final System.Logger LOG = System.getLogger(PrivacyMaskingResponseBodyAdvice.class.getName());

    /**
     * The identity-free body types the advice lists by class (counts, booleans, enums, opaque ids, closed vocabularies; the
     * architecture test {@code ReplayViewerResponseMaskingArchTest} proves each component). They reach the replay viewer as
     * they are and never raise the unmapped-body notification.
     */
    public static final Set<Class<?>> IDENTITY_FREE_BODY_TYPES = Set.of(
            com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.Stats.class,
            com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.Facets.class,
            JobTranscriptController.TranscriptHealth.class);

    /** One notification per endpoint and body type per hour (PO decision 2026-12-15, M-04). */
    static final long UNMAPPED_NOTIFICATION_INTERVAL_MS = 60L * 60L * 1000L;

    private volatile ObjectMapper objectMapper;
    private volatile UnmappedBodyListener unmappedBodyListener;
    private volatile GenericBodyMasker genericBodyMasker;
    private volatile Clock clock = Clock.systemUTC();
    private final ConcurrentHashMap<String, Long> lastUnmappedNotification = new ConcurrentHashMap<>();
    private static final ThreadLocal<String> CURRENT_ENDPOINT = new ThreadLocal<>();

    /** The application's own mapper, so the generic pass sees the tree the client would have received. */
    @Autowired(required = false)
    public void setObjectMapper(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.genericBodyMasker = null;
    }

    /** Told once per endpoint and body type per hour about a body the advice does not list. */
    @Autowired(required = false)
    public void setUnmappedBodyListener(UnmappedBodyListener listener) {
        this.unmappedBodyListener = listener;
    }

    /** Test seam: the clock of the once-per-hour limit. */
    void setClock(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    private GenericBodyMasker generic() {
        GenericBodyMasker masker = genericBodyMasker;
        if (masker == null) {
            ObjectMapper mapper = objectMapper;
            if (mapper == null) {
                mapper = new ObjectMapper().findAndRegisterModules()
                        .disable(com.fasterxml.jackson.databind.SerializationFeature.FAIL_ON_EMPTY_BEANS)
                        .disable(com.fasterxml.jackson.databind.SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
            }
            masker = new GenericBodyMasker(topologyPseudonymizer, mapper);
            genericBodyMasker = masker;
        }
        return masker;
    }

    @Override
    public boolean supports(MethodParameter returnType, Class<? extends HttpMessageConverter<?>> converterType) {
        return true;
    }

    public static final String MASKED_HEADER = "X-Nexus-Masked";

    @Override
    public Object beforeBodyWrite(Object body, MethodParameter returnType, MediaType selectedContentType,
            Class<? extends HttpMessageConverter<?>> selectedConverterType, ServerHttpRequest request,
            ServerHttpResponse response) {
        if (body == null) {
            return null;
        }
        if (!(request instanceof ServletServerHttpRequest servletRequest)) {
            return body;
        }
        HttpServletRequest httpRequest = servletRequest.getServletRequest();
        Boolean isReplayViewer = (Boolean) httpRequest.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE);
        if (body instanceof com.securityexpert.nexus.ui2.service.search.IpSearchResponse search) {
            // The IP search service has explicitly projected names, contexts and addresses after matching.
            // Reapplying subnet/VS pseudonymization would produce different identities from other screens.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!search.masked()) throw new IllegalStateException("IP search projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return search.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.api.TargetSummaryController.TargetSummaryResponse targets) {
            // The target summary masks each row itself with the GET /devices record masking (module structure step 2);
            // masking a pseudonym again would give a different one, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!targets.masked()) throw new IllegalStateException("target summary projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return targets.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.accesspath.AccessPathResponse accessPath) {
            // The access path report projects itself (AccessPathService: the policy and trace pseudonyms of addresses,
            // firewalls, rules, objects and query names); masking it again would change the pseudonyms.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!accessPath.masked()) throw new IllegalStateException("access path projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return accessPath.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.policy.SourceReachResponse sourceReach) {
            // The source reach screen projects itself (SourceReachView: the pseudonyms of the SRC-01 report it exports);
            // masking it again would give the screen other names than the file, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!sourceReach.masked()) throw new IllegalStateException("source reach projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return sourceReach.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.label.LabelResponse labels) {
            // Labels project themselves (LabelService: the same device, cluster and policy pseudonyms as the other screens,
            // operator-typed label names replaced, no name part); masking them again would change the pseudonyms.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!labels.masked()) throw new IllegalStateException("label projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return labels.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.changes.ChangeFeedResponse changes) {
            // The change feed masks itself (pseudonyms, USR- tokens, log masking rules); masking a pseudonym again
            // would give a different pseudonym, so the body passes through -- and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!changes.masked()) throw new IllegalStateException("change feed projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return changes.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.estate.EstateAsOfResponse estateAsOf) {
            // Estate Rewind projects device and cluster pseudonyms once inside EstateAsOfService; re-running maskMap on
            // already-masked FW-* labels would hash them into a second pseudonym, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!estateAsOf.masked()) throw new IllegalStateException("estate as-of projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return estateAsOf.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusResponse eventTrigger) {
            // Event trigger status projects unit pseudonyms (FW-*/DOM-*) and source tokens (EVSRC-*) once inside
            // EventTriggerStatusService; re-running maskObject would alter them, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!eventTrigger.masked()) throw new IllegalStateException("event trigger status projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return eventTrigger;
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakePilotResponse pilot) {
            // The pilot measurement projects its source references (EVSRC-* tokens) once inside the service; a second pass
            // would alter them, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!pilot.masked()) throw new IllegalStateException("event intake pilot projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return pilot.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.api.JobLiveResponse jobLive) {
            // The live view builds and masks each line's text itself (IP and name pseudonyms); the body passes through and
            // an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!jobLive.masked()) throw new IllegalStateException("job live projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return jobLive.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.packetanalysis.PacketDeviceEventsResponse deviceEvents) {
            // Packet Analysis > Device events masks itself the same way (device pseudonyms, label pseudonyms, log masking
            // rules on cpwd text); the body passes through and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!deviceEvents.masked()) throw new IllegalStateException("device events projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return deviceEvents.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.device.GenericDeviceResponse generic) {
            // Generic Devices name themselves with the pseudonym the notification mail uses; the body passes through,
            // and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!generic.masked()) throw new IllegalStateException("generic device projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return generic.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.report.ReportResponse report) {
            // Reports R1: the report document was projected once by ReportDocumentMasker before any renderer; the body
            // passes through, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!report.masked()) throw new IllegalStateException("report projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return report.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.policy.CutoverResponse cutover) {
            // Cutover segments and assessments mask themselves (CutoverPrivacy allowlist); the body passes through,
            // and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!cutover.masked()) throw new IllegalStateException("cutover projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return cutover.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigationResponse investigation) {
            // Policy Change Investigation (contract 2026-12-16 section 8, PO PCI-Q2): the service projects itself through its
            // closed PolicyChangeInvestigationPrivacy table (administrator names shown, addresses and device identities masked);
            // the body passes through, is never re-masked here, and an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!investigation.masked()) throw new IllegalStateException("policy change investigation projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return investigation.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.change.RuleChangeJobResponse ruleJob) {
            // Projected by RuleChangeJobView, like the rule list below.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!ruleJob.masked()) throw new IllegalStateException("rule change projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return ruleJob.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.change.RuleListResponse ruleList) {
            // The rule list resolver projects itself (RuleListView: the policy screens' pseudonyms, unmatched pasted text
            // withheld); an unmasked body never reaches aiview.
            if (Boolean.TRUE.equals(isReplayViewer)) {
                if (!ruleList.masked()) throw new IllegalStateException("rule list projection required");
                if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            }
            return ruleList.body();
        }
        if (body instanceof com.securityexpert.nexus.ui2.service.policy.PolicyResponse policy) {
            if (!Boolean.TRUE.equals(isReplayViewer)) return policy.body();
            if (response != null) response.getHeaders().set(MASKED_HEADER, "true");
            return com.securityexpert.nexus.ui2.service.policy.PolicyPrivacy.mask(
                    policy.body(), "", topologyPseudonymizer, ipMasker);
        }
        if (!Boolean.TRUE.equals(isReplayViewer)) {
            return body;
        }

        // Tells the page this response was masked, so the shell can show the mask chip on every screen without
        // the browser ever deciding anything from a role token (UI review 2026-09-23 §4).
        if (response != null) {
            response.getHeaders().set(MASKED_HEADER, "true");
        }
        String previousEndpoint = CURRENT_ENDPOINT.get();
        CURRENT_ENDPOINT.set(endpointOf(returnType, httpRequest));
        try {
            preRegisterSubnets(body);
            return maskObject(body, null);
        } finally {
            if (previousEndpoint == null) {
                CURRENT_ENDPOINT.remove();
            } else {
                CURRENT_ENDPOINT.set(previousEndpoint);
            }
        }
    }

    /** The route pattern ({@code GET /api/v2/x/{id}}) of the handler, never the request path with its values. */
    private static String endpointOf(MethodParameter returnType, HttpServletRequest request) {
        Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        if (pattern instanceof String route && !route.isBlank()) {
            return request.getMethod() + " " + route;
        }
        if (returnType != null && returnType.getMethod() != null) {
            return returnType.getContainingClass().getName() + "#" + returnType.getMethod().getName();
        }
        return "(unknown endpoint)";
    }

    /**
     * True for a value the advice lists: it is masked by {@code maskObject}'s own branches, is a scalar or an identity-free
     * body, or is a raw body that its controller masks itself (reviewed by the architecture test). Anything else is an
     * unlisted body type (PO decision 2026-12-15, M-04) and goes through the generic pass.
     */
    private static boolean isListedValue(Object value) {
        return isListedType(value.getClass());
    }

    /**
     * The classes {@code maskObject} lets through as they are: scalars (a number, a boolean, an enum constant, an
     * identifier, a point in time, an array of primitives such as {@code byte[]}), the raw body types whose controllers mask their own bytes
     * ({@code ReplayViewerResponseMaskingArchTest}) and {@link #IDENTITY_FREE_BODY_TYPES}. The architecture test that
     * enumerates the controllers' response types reads this method, so the runtime and the build agree on what is listed.
     */
    public static boolean isListedType(Class<?> type) {
        return Number.class.isAssignableFrom(type) || type == Boolean.class || type == Character.class || Enum.class.isAssignableFrom(type)
                || java.util.UUID.class.isAssignableFrom(type)
                || java.time.temporal.TemporalAccessor.class.isAssignableFrom(type)
                || java.time.temporal.TemporalAmount.class.isAssignableFrom(type)
                || java.util.Date.class.isAssignableFrom(type)
                || (type.isArray() && type.getComponentType().isPrimitive()) || Resource.class.isAssignableFrom(type)
                || org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody.class.isAssignableFrom(type)
                || org.springframework.web.servlet.mvc.method.annotation.ResponseBodyEmitter.class.isAssignableFrom(type)
                || IDENTITY_FREE_BODY_TYPES.contains(type);
    }

    /**
     * An unlisted value for a replay viewer: serialized to a JSON tree, masked by the ordinary key-aware pass, then by the
     * generic shape pass (hostnames, serials), and reported once per endpoint and type per hour. A value that cannot be
     * serialized answers an empty object: it is never returned as it is.
     */
    private Object maskUnlisted(Object value) {
        String type = value.getClass().getName();
        String endpoint = CURRENT_ENDPOINT.get();
        raiseUnmapped(endpoint == null ? "(outside a response)" : endpoint, type);
        GenericBodyMasker masker = generic();
        Object plain = masker.toPlain(value);
        if (plain == null) {
            return new LinkedHashMap<String, Object>();
        }
        preRegisterSubnets(plain);
        return masker.maskShapes(maskObject(plain, null));
    }

    private void raiseUnmapped(String endpoint, String type) {
        long now = clock.millis();
        boolean[] raise = {false};
        lastUnmappedNotification.compute(endpoint + " " + type, (key, last) -> {
            if (last == null || now - last >= UNMAPPED_NOTIFICATION_INTERVAL_MS) {
                raise[0] = true;
                return now;
            }
            return last;
        });
        if (!raise[0]) {
            return;
        }
        LOG.log(System.Logger.Level.WARNING,
                "[AIVIEW_MASKING_CATCH] unmapped response body type={0} endpoint={1}: generic masking applied; add masking for the type",
                type, endpoint);
        UnmappedBodyListener listener = unmappedBodyListener;
        if (listener != null) {
            try {
                listener.onUnmappedBody(endpoint, type);
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "[AIVIEW_MASKING_CATCH] notifier failed: {0}", e.getClass().getSimpleName());
            }
        }
    }

    private void preRegisterSubnets(Object obj) {
        if (obj instanceof JsonNode jsonNode) {
            preRegisterSubnets(plainFromJsonNode(jsonNode));
            return;
        }
        if (obj instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                Object val = entry.getValue();
                if (val instanceof JsonNode jsonVal) {
                    val = plainFromJsonNode(jsonVal);
                }
                if (("address".equals(key) || "destination".equals(key) || "management_ip".equals(key)
                        || "network".equals(key) || "src".equals(key) || "dst".equals(key)
                        || "client_ip".equals(key) || "server_ip".equals(key)
                        || "pre_nat_src".equals(key) || "pre_nat_dst".equals(key)
                        || "post_nat_src".equals(key) || "post_nat_dst".equals(key)
                        || "translated_src".equals(key) || "translated_dst".equals(key)
                        || "assumed_subnet".equals(key)) && val instanceof String s) {
                    ipMasker.registerSubnet(s);
                } else if (("observed_addresses".equals(key) || "matched_addresses".equals(key)
                        || "interface_addresses".equals(key)) && val instanceof List<?> addrList) {
                    for (Object item : addrList) {
                        if (item instanceof String s) ipMasker.registerSubnet(s);
                    }
                } else if (("hostname".equals(key) || "device".equals(key) || "file".equals(key)
                        || "point_label".equals(key) || "capture_name".equals(key))
                        && val instanceof String s && !s.isBlank()) {
                    topologyPseudonymizer.maskDeviceName(s, null);
                } else if ("name".equals(key) && map.containsKey("inventory") && map.containsKey("checkpoint")
                        && val instanceof String s && !s.isBlank()) {
                    topologyPseudonymizer.maskDeviceName(s, null);
                } else {
                    preRegisterSubnets(val);
                }
            }
        } else if (obj instanceof List<?> list) {
            for (Object item : list) {
                preRegisterSubnets(item);
            }
        }
    }

    /**
     * Runs the replay viewer's projection of a body and drops the result, so that the names it needs are resolved before
     * a reader asks (the Network map after a restart). It does what a masked read of the same body would do, no more.
     */
    public void prepare(Object body) {
        preRegisterSubnets(body);
        maskObject(body, null);
    }

    /** True when the request's session is the replay viewer (AIView), i.e. when a body must be masked. */
    public static boolean isReplayViewer(HttpServletRequest request) {
        return Boolean.TRUE.equals(request.getAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE));
    }

    /** Deterministic labels for stored search fields outside the device/VS identity vocabulary. */
    public String maskSearchLabel(String namespace, String value) {
        return topologyPseudonymizer.maskPolicyName(namespace, value);
    }

    /**
     * Entrypoint for deep-masking arbitrary objects without mutating the inputs.
     */
    public Object maskObject(Object obj, String parentContextRef) {
        if (obj == null) {
            return null;
        }
        if (obj instanceof AlreadyProjected projected) {
            return projected.value();
        }
        if (obj instanceof JsonNode jsonNode) {
            return maskObject(plainFromJsonNode(jsonNode), parentContextRef);
        }
        if (obj instanceof String text) {
            return topologyPseudonymizer.maskText(ipMasker.maskText(text));
        }
        if (obj instanceof JobEvent jobEvent) {
            // The target name first: masking it registers the row's own raw name, so the reason text below cannot
            // carry that name through unmasked on a cold pseudonymizer.
            String maskedTarget = maskJobTargetName(jobEvent);
            String maskedReason = jobEvent.terminalReason() != null
                    ? topologyPseudonymizer.maskText(ipMasker.maskText(jobEvent.terminalReason()))
                    : null;
            return new JobEvent(
                    jobEvent.jobId(),
                    jobEvent.jobType(),
                    jobEvent.targetDeviceId(),
                    maskedTarget,
                    jobEvent.state(),
                    jobEvent.outcome(),
                    maskedReason,
                    jobEvent.submittedAt(),
                    jobEvent.finishedAt(),
                    jobEvent.durationMs(),
                    false,
                    jobEvent.linesStored(),
                    jobEvent.targetKind(),
                    null);
        }
        // The job log page (Operations > Jobs) is a record, not a Map: before 2026-09-25 it passed through unmasked and
        // showed real device names to the aiview persona.
        if (obj instanceof com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage page) {
            List<JobEvent> items = new ArrayList<>(page.items() == null ? 0 : page.items().size());
            if (page.items() != null) {
                for (JobEvent event : page.items()) {
                    items.add((JobEvent) maskObject(event, parentContextRef));
                }
            }
            // withItems keeps target_sortable / search_scope (they tell the masked UI what it may do); a masked page
            // never offers cancellation, as before.
            return page.withItems(items).withCancellationAccess(false);
        }
        if (obj instanceof Map<?, ?> map) {
            return maskMap((Map<?, ?>) map, parentContextRef);
        }
        if (obj instanceof List<?> list) {
            return maskList((List<?>) list, parentContextRef);
        }
        // Jackson writes a Set, any other Collection and an array as a JSON array: they are masked element by element
        // (as a List) instead of passing through raw (tree oracle 2026-11-29).
        if (obj instanceof Collection<?> collection) {
            return maskList(new ArrayList<>(collection), parentContextRef);
        }
        if (obj instanceof Object[] array) {
            return maskList(Arrays.asList(array), parentContextRef);
        }
        if (obj instanceof char[] chars) {
            return maskObject(new String(chars), parentContextRef);
        }
        if (isListedValue(obj)) {
            return obj;
        }
        // PO decision 2026-12-15 (Mythos M-04): a type this method does not list was returned as it was and reached aiview
        // unmasked. It now goes through the generic pass and raises the notification.
        return maskUnlisted(obj);
    }

    /** A value that holds other values: a map, a collection (a Set, a List), an array or a JSON node. */
    private static boolean isContainer(Object value) {
        return value instanceof Map<?, ?> || value instanceof Collection<?> || value instanceof Object[]
                || value instanceof JsonNode;
    }

    /**
     * A multi-word field name: lower snake_case ({@code fortinet_conversion}) or lowerCamelCase ({@code hostName}). A
     * hostname carries no underscore (RFC 952/1123), so such a key is a field name; running it through the text masker
     * would rename it whenever one word of it equals a registered name ({@code root}, {@code lab}) and hide the field.
     */
    private static final java.util.regex.Pattern FIELD_NAME =
            java.util.regex.Pattern.compile("[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+");

    /**
     * A map key that is itself a value (a map keyed by a hostname or an address) goes through the text maskers; a key the
     * switch below spells is a field name and never reaches here, and neither does a multi-word field name
     * ({@link #FIELD_NAME}). A masked key that already exists in {@code taken} (every IPv6 literal redacts to the same
     * text) gets a numbered suffix: an entry is never lost.
     */
    private String maskKey(String key, Map<String, Object> taken) {
        if (FIELD_NAME.matcher(key).matches()) {
            return key;
        }
        String masked = topologyPseudonymizer.maskText(ipMasker.maskText(key));
        if (masked == null || masked.isEmpty()) {
            masked = key;
        }
        if (!taken.containsKey(masked)) {
            return masked;
        }
        int n = 2;
        while (taken.containsKey(masked + "#" + n)) {
            n++;
        }
        return masked + "#" + n;
    }

    /**
     * A value of a branch that masks a String by its kind: a String is masked by {@code kind}; a list, set or array is
     * masked element by element by the same kind; a map and a JSON node are masked as free text; a number, boolean or
     * null stays as it is. Before 2026-11-29 any non-String value under such a key went out raw.
     */
    private Object maskKind(Object value, String clusterRef, UnaryOperator<String> kind) {
        if (value instanceof String text) {
            return kind.apply(text);
        }
        if (value instanceof JsonNode node) {
            return maskKind(plainFromJsonNode(node), clusterRef, kind);
        }
        if (value instanceof Map<?, ?>) {
            return maskObject(value, clusterRef);
        }
        if (value instanceof Collection<?> || value instanceof Object[]) {
            Collection<?> items = value instanceof Collection<?> c ? c : Arrays.asList((Object[]) value);
            List<Object> out = new ArrayList<>(items.size());
            for (Object item : items) {
                out.add(maskKind(item, clusterRef, kind));
            }
            return out;
        }
        return value;
    }

    /**
     * A value under a documented pass-through key (product facts, opaque ids, closed vocabularies): a scalar, and a list
     * of scalars, keep their value (what the Product Owner approved); a map, a set, an array or a list that holds a
     * container is masked as free text instead of passing a nested identity through.
     */
    private Object passThrough(Object value, String clusterRef) {
        if (value instanceof JsonNode node) {
            return passThrough(plainFromJsonNode(node), clusterRef);
        }
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (isContainer(item)) {
                    return maskObject(value, clusterRef);
                }
            }
            return value;
        }
        return isContainer(value) ? maskObject(value, clusterRef) : value;
    }

    /** A list of names: a String by {@code kind}, a container as free text, any other scalar as its text. */
    private List<Object> maskNameList(List<?> items, String clusterRef, UnaryOperator<String> kind) {
        List<Object> out = new ArrayList<>(items.size());
        for (Object item : items) {
            if (item instanceof String name) {
                out.add(kind.apply(name));
            } else if (isContainer(item)) {
                out.add(maskObject(item, clusterRef));
            } else {
                out.add(String.valueOf(item));
            }
        }
        return out;
    }

    private static Object plainFromJsonNode(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isObject()) {
            Map<String, Object> out = new LinkedHashMap<>();
            var fields = node.fields();
            while (fields.hasNext()) {
                var entry = fields.next();
                out.put(entry.getKey(), plainFromJsonNode(entry.getValue()));
            }
            return out;
        }
        if (node.isArray()) {
            List<Object> out = new ArrayList<>(node.size());
            for (JsonNode item : node) {
                out.add(plainFromJsonNode(item));
            }
            return out;
        }
        if (node.isTextual()) {
            return node.textValue();
        }
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isNumber()) {
            return node.numberValue();
        }
        // Fail closed on binary or arbitrary POJO nodes: never pass uninspected node payloads through.
        return null;
    }

    private Map<String, Object> maskMap(Map<?, ?> map, String parentContextRef) {
        Map<String, Object> result = new LinkedHashMap<>();

        // Discover cluster ref in this object if present
        String detectedClusterRef = parentContextRef;
        if (map.get("cluster_member_ref") instanceof String s && !s.isBlank()) {
            detectedClusterRef = s;
        }
        final String clusterRef = detectedClusterRef;
        if (isMemberDiffField(map)) {
            return maskMemberDiffField(map, clusterRef);
        }
        if (isCompareDifferenceItem(map)) {
            return maskCompareDifferenceItem(map, clusterRef);
        }
        if (isLogPeer(map)) {
            return maskLogPeer(map, clusterRef);
        }
        if (isLogAcknowledgement(map)) {
            return maskLogAcknowledgement(map, clusterRef);
        }
        // A device row's own hostname is masked with its device ID, so two devices with the same name (an ASA
        // failover pair) never share a pseudonym (UI review 2026-10-18, F-1).
        final String rowDeviceId = map.get("device_id") instanceof String id && !id.isBlank() ? id : null;
        // Rows a manager lists (FortiManager FortiGates, Management Center ProxySGs, Infoblox grid members) and a
        // manager's list of them are devices, never virtual systems: MD-, not VS- (P2-3B).
        final boolean managedDeviceRow = map.containsKey("grid_master") && map.containsKey("services");
        final boolean managerListing = managedDeviceRow || isManagerListing(map);

        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object value = entry.getValue();

            // A null value goes through the branch of its key like any other value (a map keyed by a name must not keep
            // that name as the key of a null entry); every branch below answers null for null.
            switch (key) {
                // Product facts, never identities (2026-09-25): a four-part version such as "7.4.15.1" read as an address
                // by the IP masker, and a type label equal to a device name ("Reporter") read as that name.
                case "presented_fingerprint", "expected_fingerprint_prefix" -> result.put(key, passThrough(value, clusterRef));
                case "platform", "hardware_type", "hypervisor", "software_version", "model", "platform_family" ->
                    result.put(key, passThrough(value, clusterRef));
                // V148: a link-layer address keeps its vendor prefix (OUI) only; a zone name becomes a stable pseudonym.
                case "mac_address", "observed_macs" -> result.put(key, maskKind(value, clusterRef,
                        PrivacyMaskingResponseBodyAdvice::maskMac));
                case "zone", "source_zone", "destination_zone", "ingress_zone", "egress_zone" ->
                    result.put(key, maskKind(value, clusterRef, zone -> topologyPseudonymizer.maskPolicyName("zone", zone)));
                // V184: an interface's virtual router and a route's table name the same routing instance: one "vrf"
                // pseudonym for both (as the IP search's route_table), so aiview can still relate them and neither
                // field leaks the raw name.
                // The bare virtual-system / virtual-context name of a topology link-override end, graph node or conflict
                // (TopologyView). Keyed on the body shape, not on the key alone: other bodies carry a bare "context"
                // that a controller already masked once (a second pass would give a different pseudonym) or that is a
                // fixed structural plane name the Inventory and Path screens read ("physical"). Same "context" pseudonym
                // kind as the composite element path, so one name has one pseudonym everywhere.
                case "context" -> result.put(key, value instanceof String ctx && isTopologyContextBody(map)
                        ? maskContext(ctx) : maskObject(value, clusterRef));
                case "routing_context", "table" ->
                    result.put(key, maskKind(value, clusterRef, vrf -> topologyPseudonymizer.maskPolicyName("vrf", vrf)));
                case "interface_name", "ingress_interface_name", "egress_interface_name", "vendor_interface",
                        "egress_interface", "egressInterface" ->
                    result.put(key, maskKind(value, clusterRef, iface -> topologyPseudonymizer.maskPolicyName("interface", iface)));
                case "policy_name", "rule_name", "section_name", "route_name", "routeName" ->
                    result.put(key, maskKind(value, clusterRef, r -> topologyPseudonymizer.maskPolicyName("rule", r)));
                case "matched_source_objects", "matched_destination_objects", "matched_service_objects" ->
                    result.put(key, maskKind(value, clusterRef, s -> "any".equalsIgnoreCase(s) ? s
                            : topologyPseudonymizer.maskPolicyName("object", s)));
                case "member_macs", "member_zones" -> {
                    UnaryOperator<String> byMember = "member_macs".equals(key) ? PrivacyMaskingResponseBodyAdvice::maskMac
                            : text -> topologyPseudonymizer.maskPolicyName("zone", text);
                    if (value instanceof Map<?, ?> byMemberMap) {
                        Map<String, Object> masked = new LinkedHashMap<>();
                        byMemberMap.forEach((member, v) -> masked.put(maskKey(String.valueOf(member), masked),
                                maskKind(v, clusterRef, byMember)));
                        result.put(key, masked);
                    } else {
                        result.put(key, maskKind(value, clusterRef, byMember));
                    }
                }
                case "cluster_member_ref" ->
                    result.put(key, maskKind(value, clusterRef, topologyPseudonymizer::maskClusterName));
                // V401: a device's declared name (presentation only) is masked exactly like its hostname, with the row's device ID.
                case "hostname", "declared_name", "subject_cn", "issuer_cn", "device", "point_label", "capture_name",
                        "target_label", "member_label" -> {
                    if (value instanceof String s && ("hostname".equals(key) || "declared_name".equals(key)) && rowDeviceId != null) {
                        // A name equal to the row's own management address is a display fallback, not a hostname.
                        String ownAddress = map.get("management_ip") instanceof String a ? a
                                : map.get("address") instanceof String a2 ? a2 : null;
                        result.put(key, topologyPseudonymizer.maskDeviceName(s, clusterRef, rowDeviceId, ownAddress));
                    } else if (value instanceof String s) {
                        result.put(key, topologyPseudonymizer.maskDeviceName(s, clusterRef));
                    } else {
                        result.put(key, maskObject(value, clusterRef));
                    }
                }
                case "domain", "qname", "sni" -> result.put(key, maskKind(value, clusterRef, s ->
                        // Already a Packet Analysis payload token: masking it again would break "same host" links.
                        com.securityexpert.nexus.ui2.packetanalysis.privacy.PayloadMasker.TOKEN.matcher(s).matches()
                                ? s : topologyPseudonymizer.maskDomainName(s)));
                case "file" -> result.put(key, maskKind(value, clusterRef,
                        s -> topologyPseudonymizer.maskDeviceName(s, clusterRef)));
                case "prefilter_excluded", "prefilter_excluded_by_file" -> {
                    if (value instanceof Map<?, ?> byCapture) {
                        Map<String, Object> masked = new LinkedHashMap<>();
                        byCapture.forEach((capName, v) -> masked.put(
                                maskCaptureKey(String.valueOf(capName), clusterRef, masked),
                                maskObject(v, clusterRef)));
                        result.put(key, masked);
                    } else {
                        result.put(key, maskObject(value, clusterRef));
                    }
                }
                case "folder" -> result.put(key, value == null ? null : "[REDACTED_PATH]");
                case "path" -> {
                    if (value != null && map.containsKey("inventory") && map.containsKey("checkpoint")) {
                        result.put(key, "[REDACTED_PATH]");
                    } else {
                        result.put(key, maskObject(value, clusterRef));
                    }
                }
                case "prefix", "payload_hex" -> result.put(key, null);
                case "virtual_system", "member" -> {
                    // An Infoblox license row (grid summary, or its Lifecycle projection) names the grid member it is
                    // bound to: the same MD- name as the grid member row, so the two can be matched on screen.
                    final boolean licenseRow = map.containsKey("expiry_date") || map.containsKey("expiration_status")
                            || map.containsKey("days_remaining");
                    result.put(key, maskKind(value, clusterRef, s -> {
                        if ("virtual_system".equals(key) && managedDeviceRow) {
                            return topologyPseudonymizer.maskManagedDeviceName(s);
                        }
                        if ("member".equals(key) && !"grid".equals(s) && licenseRow) {
                            return topologyPseudonymizer.maskManagedDeviceName(s);
                        }
                        return "member".equals(key) && ("grid".equals(s)
                                || map.containsKey("checkNo") && s.matches("Member [12]")) ? s
                                : topologyPseudonymizer.maskVirtualSystem(s, clusterRef);
                    }));
                }
                case "serial_number" -> result.put(key, maskKind(value, clusterRef, topologyPseudonymizer::maskSerial));
                case "affected_devices", "target_devices" -> {
                    UnaryOperator<String> deviceName = s -> topologyPseudonymizer.maskDeviceName(s, clusterRef);
                    if (value instanceof List<?> devList) {
                        result.put(key, maskNameList(devList, clusterRef, deviceName));
                    } else {
                        result.put(key, maskKind(value, clusterRef, deviceName));
                    }
                }
                case "virtual_systems" -> {
                    if (managerListing && value instanceof String s) {
                        result.put(key, Arrays.stream(s.split(",\\s*")).filter(item -> !item.isBlank())
                                .map(topologyPseudonymizer::maskManagedDeviceName).collect(Collectors.joining(", ")));
                    } else if (managerListing && value instanceof List<?> listed) {
                        result.put(key, maskNameList(listed, clusterRef, topologyPseudonymizer::maskManagedDeviceName));
                    } else if (value instanceof String s) {
                        String masked = Arrays.stream(s.split(",\\s*"))
                                .filter(item -> !item.isBlank())
                                .map(vs -> topologyPseudonymizer.maskVirtualSystem(vs, clusterRef))
                                .collect(Collectors.joining(", "));
                        result.put(key, masked);
                    } else if (value instanceof List<?> vsList) {
                        result.put(key, maskNameList(vsList, clusterRef, vs -> topologyPseudonymizer.maskVirtualSystem(vs, clusterRef)));
                    } else {
                        result.put(key, maskKind(value, clusterRef, vs -> topologyPseudonymizer.maskVirtualSystem(vs, clusterRef)));
                    }
                }
                case "address", "management_ip", "network", "ip_addresses", "destination", "next_hop",
                        "gateway", "addresses", "secondary_addresses", "alternate_addresses", "ipv6_addresses",
                        "other_addresses", "src", "dst", "client_ip", "server_ip", "client_cidrs", "source_cidr", "answers",
                        "observed_addresses", "matched_addresses", "interface_addresses",
                        "pre_nat_src", "pre_nat_dst", "post_nat_src", "post_nat_dst",
                        "translated_src", "translated_dst", "assumed_subnet",
                        "destination_prefix", "selected_prefix", "next_hop_ip", "representative_host",
                        "selectedPrefix", "nextHopIp", "representativeHost" ->
                    result.put(key, maskAddressValue(value, clusterRef));
                // Path analysis A3 (PO record 2026-11-03 D-8): an override's free-text note is never shown to aiview. The
                // topology controller already leaves it out of a masked body; this is the second, independent barrier.
                case "override_note" -> result.put(key, null);
                case "created_by_actor_fingerprint", "updated_by", "decided_by", "initiatedBy", "approvedBy",
                        // Policy Insights proposals (lane R-4): the principals of the lifecycle steps
                        "createdBy", "submittedBy", "rejectedBy", "withdrawnBy",
                        // V458: who paused the reads of a manager
                        "paused_by" ->
                    // A system actor such as V236's "local-auth-mode-migration" is not a person and stays readable.
                    result.put(key, maskKind(value, clusterRef, s -> !s.isBlank() && !s.startsWith("system:")
                            && !s.startsWith("migration:") && !s.endsWith("-migration") && !s.startsWith("USR-")
                            ? topologyPseudonymizer.identityTokens().user(s.strip()) : s));
                // Path analysis A3: topology ids are keyed hashes under a per-snapshot secret (no address or name
                // inside), and the closed topology vocabularies are product facts, not identities.
                case "snapshot_id", "node_id", "segment_id", "attachment_id", "conflict_id", "override_id",
                        "peer_device_id", "active_member_device_id", "from_node_id", "to_node_id", "node_ids",
                        "member_device_ids", "node_kind", "segment_kind", "conflict_kind", "resolution", "link_kind",
                        "override_action", "reason_code", "override_status", "no_match_reason", "flags" ->
                    result.put(key, passThrough(value, clusterRef));
                // Free text: a String is masked by both text maskers; maskObject does exactly that, and masks a list,
                // map or set of texts the same way.
                case "terminal_reason", "latest_job_terminal_reason", "peer_follow_reason", "observed_value",
                        "observedValue", "message", "command_text", "commandText", "detail" ->
                    result.put(key, maskObject(value, clusterRef));
                case "device_id", "unitId", "unit_id", "clusterId", "cluster_id", "runId", "run_id",
                        "approvalId", "approval_id", "jobId", "job_id", "preview_id", "previewId",
                        "target_device_id", "member_device_id", "memberDeviceId",
                        "case_id", "point_id", "capture_id", "interface_id",
                        "ingress_interface_id", "egress_interface_id",
                        "policy_id", "rule_id", "section_id", "nat_point_a", "nat_point_b",
                        "previous_request_id", "retry_request_id" ->
                    // Opaque internal UUIDs preserved for seamless frontend routing
                    result.put(key, passThrough(value, clusterRef));
                case "status", "inventory_status", "policy_status", "action", "proto", "side",
                        "hold_reasons", "retry_outcome", "not_started_summary", "collection_window_ends_at" ->
                    result.put(key, passThrough(value, clusterRef));
                // V271: a Management Center's managed-device health. The state is a closed vocabulary; the texts are vendor
                // text the worker already scrubbed once (addresses, hostnames, identifiers), masked here a second time.
                case "health_state" -> result.put(key, passThrough(value, clusterRef));
                case "health_messages" -> result.put(key, maskObject(value, clusterRef));
                // Advisory matching (ADVISORY_MATCHING_CONTRACT.md section 8): an advisory row and a device verdict row hold public
                // vendor text and product versions, never identities. The IP masker would read a four-part version such as
                // 9.18.4.50 as an address, so these keys pass through, and only on rows that carry an advisory id (every
                // advisory row and every device verdict row of the advisory read interface does; no other payload has the key).
                case "title", "fixed_text", "version", "source_url", "line", "line_sha256", "proposed_take" -> {
                    if (map.get("advisory_id") instanceof String advisoryId && advisoryId.matches("[a-z_]{1,20}:.{1,200}")) {
                        result.put(key, passThrough(value, clusterRef));
                    } else {
                        result.put(key, maskObject(value, clusterRef));
                    }
                }
                // Any other key: its value is masked as free text, and so is the key itself when the key is a value (a
                // map keyed by a hostname or an address).
                default -> result.put(maskKey(key, result), maskObject(value, clusterRef));
            }
        }
        return result;
    }

    /** A capture file name used as a map key: masked as a device name; a gap ("Unknown" for every address) stays unique. */
    private String maskCaptureKey(String name, String clusterRef, Map<String, Object> taken) {
        String masked = topologyPseudonymizer.maskDeviceName(name, clusterRef);
        if (masked == null || !taken.containsKey(masked)) {
            return masked;
        }
        int n = 2;
        while (taken.containsKey(masked + "#" + n)) {
            n++;
        }
        return masked + "#" + n;
    }

    /**
     * A device row whose {@code virtual_systems} are the devices it manages, not virtual systems: an Infoblox grid
     * master, a FortiManager, a Symantec Management Center (the same vendors the device tree labels "Grid members",
     * "Managed FortiGates" and "Managed devices"), or any body that carries manager-listed {@code grid_members}.
     */
    static boolean isManagerListing(Map<?, ?> map) {
        Object vendor = map.get("vendor_hint");
        if ("infoblox".equals(vendor)) {
            return true;
        }
        if ("management_server".equals(map.get("role")) && ("fortinet".equals(vendor) || "bluecoat".equals(vendor))) {
            return true;
        }
        return map.get("grid_members") instanceof List<?> members && !members.isEmpty();
    }

    /**
     * The three bodies {@code TopologyView} builds with a bare {@code context}: a link-override end ({@code device_id},
     * {@code context}, {@code interface_name} and nothing else), a graph node ({@code node_id} + {@code node_kind}) and a
     * conflict ({@code conflict_id} + {@code conflict_kind}).
     */
    static boolean isTopologyContextBody(Map<?, ?> map) {
        if (map.containsKey("node_id") && map.containsKey("node_kind")) {
            return true;
        }
        if (map.containsKey("conflict_id") && map.containsKey("conflict_kind")) {
            return true;
        }
        return map.size() == 3 && map.containsKey("device_id") && map.containsKey("context")
                && map.containsKey("interface_name");
    }

    /** The report keys whose value is a map keyed by capture file name (CaseSetup), masked by the switch above. */
    private static final List<String> CAPTURE_KEYED = List.of("prefilter_excluded_by_file", "prefilter_excluded");

    /**
     * One entry of the Packet Analysis compare difference list ({@code ReferenceCompare.walkDiff}: {@code metric},
     * {@code before}, {@code after}, {@code status} and nothing else, the metric a {@code $}-rooted report path). Keyed on
     * the body shape, so the static-route or onset {@code metric} fields elsewhere stay untouched.
     */
    static boolean isCompareDifferenceItem(Map<?, ?> map) {
        return map.size() == 4 && map.get("metric") instanceof String metric && metric.startsWith("$")
                && map.containsKey("before") && map.containsKey("after") && map.containsKey("status");
    }

    /**
     * A compare difference item (2026-11-29, aiview_packet_compare_topology_masking_defects). {@code before} and
     * {@code after} are the report values at the {@code metric} path, so a whole per-capture map ({@code $.prefilter_excluded})
     * came back keyed by raw capture file names: such a value is masked as if it stood under its own report key. The metric
     * path is free text, with a capture file name after a capture-keyed segment masked as a capture name, as the map keys
     * are. Everything else is masked exactly as before.
     */
    /**
     * The {@code acknowledgement} object of a log finding ({@code LogFindingReadService#attachAcknowledgements}): exactly
     * {@code at}, {@code by} and {@code note}. Keyed on the body shape, because a bare {@code by} or {@code at} means
     * other things elsewhere.
     */
    private static boolean isLogAcknowledgement(Map<?, ?> map) {
        return map.size() == 3 && map.containsKey("at") && map.containsKey("by") && map.containsKey("note")
                && (map.get("at") == null || map.get("at") instanceof String);
    }

    /**
     * The time passes; the acknowledging principal becomes the user token every other principal of the masked view gets (a
     * system actor stays readable, as under {@code created_by_actor_fingerprint}); the note is operator free text and is
     * masked by both text maskers, like a suppression reason.
     */
    private Map<String, Object> maskLogAcknowledgement(Map<?, ?> map, String clusterRef) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("at", map.get("at"));
        result.put("by", maskKind(map.get("by"), clusterRef, s -> !s.isBlank() && !s.startsWith("system:")
                && !s.startsWith("migration:") && !s.endsWith("-migration") && !s.startsWith("USR-")
                ? topologyPseudonymizer.identityTokens().user(s.strip()) : s));
        result.put("note", maskObject(map.get("note"), clusterRef));
        return result;
    }

    /**
     * The {@code peer} object of a log finding detail (LogFindingPeer): an opaque device ref, the peer's registry name,
     * the cluster reference, closed-vocabulary words and counts. Keyed on the body shape, because a bare {@code label}
     * means other things elsewhere.
     */
    private static boolean isLogPeer(Map<?, ?> map) {
        return map.containsKey("device_ref") && map.containsKey("label") && map.containsKey("state") && map.containsKey("source")
                && map.containsKey("day") && map.containsKey("note");
    }

    /**
     * The peer's name becomes the device pseudonym the devices list gives the same member (same name, cluster reference
     * and device id); the state and reason words pass only from their closed sets, so a word outside them is masked as
     * free text; the counts, day, source and marker are product facts.
     */
    private Map<String, Object> maskLogPeer(Map<?, ?> map, String clusterRef) {
        Map<String, Object> result = new LinkedHashMap<>();
        String deviceRef = map.get("device_ref") instanceof String id && !id.isBlank() ? id : null;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object value = entry.getValue();
            switch (key) {
                case "device_ref", "source", "marker_id", "template_id", "day", "lines" -> result.put(key, passThrough(value, clusterRef));
                case "note" -> result.put(key, com.securityexpert.nexus.ui2.service.logdetect.LogFindingPeer.NOTE.equals(value) ? value
                        : maskObject(value, clusterRef));
                case "label" -> result.put(key, value instanceof String s ? topologyPseudonymizer.maskDeviceName(s, clusterRef, deviceRef)
                        : null);
                case "cluster_member_ref" -> result.put(key, maskKind(value, clusterRef, topologyPseudonymizer::maskClusterName));
                case "state" -> result.put(key, value instanceof String s && ("COUNT".equals(s) || "UNKNOWN".equals(s)) ? s
                        : maskObject(value, clusterRef));
                case "reason" -> result.put(key, value instanceof String s && com.securityexpert.nexus.ui2.service.logdetect
                        .LogFindingPeer.REASONS.contains(s) ? s : maskObject(value, clusterRef));
                default -> result.put(maskKey(key, result), maskObject(value, clusterRef));
            }
        }
        return result;
    }

    private Map<String, Object> maskCompareDifferenceItem(Map<?, ?> map, String clusterRef) {
        String metric = (String) map.get("metric");
        String lastKey = metric.substring(metric.lastIndexOf('.') + 1);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("metric", maskCompareMetricPath(metric, clusterRef));
        for (String side : List.of("before", "after")) {
            Object value = map.get(side);
            result.put(side, CAPTURE_KEYED.contains(lastKey) && value instanceof Map<?, ?>
                    ? maskMap(Map.of(lastKey, value), clusterRef).get(lastKey)
                    : maskObject(value, clusterRef));
        }
        result.put("status", maskObject(map.get("status"), clusterRef));
        return result;
    }

    private String maskCompareMetricPath(String metric, String clusterRef) {
        for (String key : CAPTURE_KEYED) {
            int at = metric.indexOf("." + key + ".");
            if (at >= 0) {
                int nameStart = at + key.length() + 2;
                return topologyPseudonymizer.maskText(ipMasker.maskText(metric.substring(0, nameStart)))
                        + topologyPseudonymizer.maskDeviceName(metric.substring(nameStart), clusterRef);
            }
        }
        return topologyPseudonymizer.maskText(ipMasker.maskText(metric));
    }

    /** {@code aa:bb:cc:dd:ee:ff} to {@code aa:bb:cc:**:**:**}; anything else is withheld entirely. */
    static String maskMac(String mac) {
        return mac.matches("(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}") ? mac.substring(0, 8).toLowerCase(java.util.Locale.ROOT) + ":**:**:**" : "[REDACTED_MAC]";
    }

    /** A field row of {@code GET /clusters/{ref}/member-diff} (ClusterMemberDiff.Field#toMap). */
    private static boolean isMemberDiffField(Map<?, ?> map) {
        return map.size() == 6 && map.get("key") instanceof String && map.containsKey("label") && map.containsKey("note")
                && map.containsKey("status") && map.containsKey("values") && map.containsKey("detail");
    }

    /**
     * Member differences (2026-11-21, nightly full e2e privacy canary on an ASA pair): a differing set-like field lists the
     * raw elements not every member has: context and interface names, route destinations and next hops, policy and
     * virtual system names. Each part is masked by its kind, as on the Interfaces and Routes tabs; counts, statuses,
     * product facts and the short configuration hash stay readable.
     */
    private Map<String, Object> maskMemberDiffField(Map<?, ?> map, String clusterRef) {
        String fieldKey = (String) map.get("key");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("key", fieldKey);
        result.put("label", map.get("label"));
        result.put("note", map.get("note"));
        result.put("status", map.get("status"));
        Map<String, Object> values = new LinkedHashMap<>();
        if (map.get("values") instanceof Map<?, ?> raw) {
            for (Map.Entry<?, ?> e : raw.entrySet()) {
                Object v = e.getValue();
                Object masked = switch (fieldKey) {
                    // Product facts and the short hash: never identities.
                    case "software_version", "model", "ha_cluster_mode", "policy_installed_at", "configuration_hash" -> v;
                    // Set-like fields show a count ("12 routes", "3 sections, 40 entries"); anything else is masked.
                    case "interfaces", "routes", "virtual_systems", "configuration_sections" ->
                        v instanceof String text && text.matches("\\d+ [a-z ]+(, \\d+ entries)?") ? v : maskObject(v, clusterRef);
                    case "policy_installed" -> v instanceof String name ? topologyPseudonymizer.maskPolicyName("rule", name) : v;
                    default -> maskObject(v, clusterRef);
                };
                values.put(maskKey(String.valueOf(e.getKey()), values), masked);
            }
        }
        result.put("values", values);
        List<Object> detail = new ArrayList<>();
        if (map.get("detail") instanceof List<?> items) {
            for (Object item : items) {
                detail.add(item instanceof String text ? maskMemberDiffElement(fieldKey, text, clusterRef) : maskObject(item, clusterRef));
            }
        }
        result.put("detail", detail);
        return result;
    }

    private String maskMemberDiffElement(String fieldKey, String element, String clusterRef) {
        if (element.matches("and \\d+ more")) return element;
        switch (fieldKey) {
            case "interfaces", "configuration_sections" -> {
                int slash = element.indexOf('/');
                String context = slash < 0 ? "" : element.substring(0, slash);
                String rest = slash < 0 ? element : element.substring(slash + 1);
                String maskedRest = "interfaces".equals(fieldKey)
                        ? topologyPseudonymizer.maskPolicyName("interface", rest) : String.valueOf(maskObject(rest, clusterRef));
                return (slash < 0 ? "" : maskContext(context) + "/") + maskedRest;
            }
            case "routes" -> {
                String[] parts = element.split("\\|", -1);
                if (parts.length != 4) return "[REDACTED_ROUTE]";
                return maskContext(parts[0]) + "|" + maskAddressValue(parts[1], clusterRef) + "|"
                        + ("-".equals(parts[2]) ? "-" : maskAddressValue(parts[2], clusterRef)) + "|"
                        + ("-".equals(parts[3]) ? "-" : topologyPseudonymizer.maskPolicyName("interface", parts[3]));
            }
            case "virtual_systems" -> {
                return topologyPseudonymizer.maskVirtualSystem(element, clusterRef);
            }
            case "policy_installed" -> {
                return topologyPseudonymizer.maskPolicyName("rule", element);
            }
            default -> {
                return String.valueOf(maskObject(element, clusterRef));
            }
        }
    }

    /** A routing/VS context name of an inventory read: a stable pseudonym that registers nothing for later free text. */
    private String maskContext(String context) {
        return context == null || context.isBlank() ? context : topologyPseudonymizer.maskPolicyName("context", context);
    }

    private Object maskAddressValue(Object value, String parentContextRef) {
        if (value instanceof String text) {
            // IPv6 has no relationship-preserving masker yet: fail closed, including mixed address lists.
            String masked = ipMasker.mask(text);
            if (!"[REDACTED_IP]".equals(masked) || text.contains(":")) {
                return masked;
            }
            String maskedText = ipMasker.maskText(text);
            // Text with an address in it and a name beside it ("<host> at <address>") keeps no registered name either.
            return maskedText.equals(text) ? masked : topologyPseudonymizer.maskText(maskedText);
        }
        if (value instanceof JsonNode node) {
            return maskAddressValue(plainFromJsonNode(node), parentContextRef);
        }
        if (value instanceof Collection<?> || value instanceof Object[]) {
            Collection<?> items = value instanceof Collection<?> c ? c : Arrays.asList((Object[]) value);
            List<Object> result = new ArrayList<>(items.size());
            for (Object item : items) {
                result.add(maskAddressValue(item, parentContextRef));
            }
            return result;
        }
        return maskObject(value, parentContextRef);
    }

    private String maskJobTargetName(JobEvent jobEvent) {
        String name = jobEvent.deviceName();
        String kind = jobEvent.targetKind();
        String jobType = jobEvent.jobType();
        String deviceId = jobEvent.targetDeviceId() != null && !jobEvent.targetDeviceId().isBlank()
                ? jobEvent.targetDeviceId().strip()
                : null;
        String clusterRef = jobEvent.clusterRef() != null && !jobEvent.clusterRef().isBlank()
                ? jobEvent.clusterRef().strip()
                : null;

        if ("fleet".equals(kind)) {
            return name;
        }
        if (name != null) {
            String trimmed = name.strip();
            if ("No target recorded".equals(trimmed) || trimmed.matches("Fleet \\(\\d+ devices?\\)")) {
                return trimmed;
            }
        }
        if ("cluster".equals(kind)) {
            String rawCluster = name != null && !name.isBlank() ? name : (clusterRef != null ? clusterRef : deviceId);
            return rawCluster != null ? topologyPseudonymizer.maskClusterName(rawCluster) : null;
        }
        if ("failover_unit".equals(kind)) {
            if (clusterRef != null) {
                topologyPseudonymizer.maskClusterName(clusterRef);
            }
            String rawUnit = name != null && !name.isBlank() ? name : (clusterRef != null ? clusterRef : deviceId);
            return rawUnit != null ? topologyPseudonymizer.maskVirtualSystem(rawUnit, clusterRef) : null;
        }
        if ("policy".equals(kind) && name != null) {
            String domain = clusterRef == null ? "" : clusterRef + " / ";
            return !domain.isEmpty() && name.startsWith(domain)
                    ? topologyPseudonymizer.maskDomainName(clusterRef) + " / "
                        + topologyPseudonymizer.maskPolicyName("policy", name.substring(domain.length()))
                    : topologyPseudonymizer.maskPolicyName("policy", name);
        }
        if ("policy_container".equals(kind)) {
            String rawContainer = name != null && !name.isBlank() ? name : (clusterRef != null ? clusterRef : deviceId);
            return rawContainer != null ? topologyPseudonymizer.maskDomainName(rawContainer) : null;
        }
        if ("packet_analysis_case".equals(kind) || "packet_analysis_run".equals(jobType)) {
            String rawCase = name != null && !name.isBlank() ? name : (clusterRef != null ? clusterRef : deviceId);
            return rawCase != null ? topologyPseudonymizer.maskPolicyName("packet_case", rawCase) : null;
        }
        if ("policy_source".equals(kind)) {
            String fallbackId = deviceId != null ? deviceId : clusterRef;
            if (name != null && !name.isBlank()) {
                String masked = topologyPseudonymizer.maskDeviceName(name, null, deviceId);
                if (masked != null && !TopologyNamePseudonymizer.isGap(masked)) {
                    return masked;
                }
                if (fallbackId == null) {
                    return topologyPseudonymizer.maskUnknownHost("source:" + name.strip());
                }
            }
            // No hostname to mask: a keyed gap token for the opaque ID, never an invented FW- name.
            return fallbackId != null ? topologyPseudonymizer.maskUnknownHost(fallbackId) : null;
        }
        if (kind == null && jobType != null
                && com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.FAILOVER_JOB_TYPES.contains(jobType)
                && (clusterRef != null || (name != null && name.startsWith("VSID ")))) {
            if (name != null && name.startsWith("VSID ")) {
                if (clusterRef != null) {
                    topologyPseudonymizer.maskClusterName(clusterRef);
                }
                return topologyPseudonymizer.maskVirtualSystem(name, clusterRef);
            }
            return topologyPseudonymizer.maskClusterName(clusterRef != null ? clusterRef : name);
        }
        if (kind == null && ("cp_policy_collect".equals(jobType) || "pan_policy_collect".equals(jobType))
                && deviceId == null && name != null && !name.isBlank()) {
            return topologyPseudonymizer.maskDomainName(name);
        }
        if (name != null && !name.isBlank()) {
            String masked = topologyPseudonymizer.maskDeviceName(name, clusterRef, deviceId);
            if (masked != null && !TopologyNamePseudonymizer.isGap(masked)) {
                return masked;
            }
            if (deviceId == null) {
                return topologyPseudonymizer.maskUnknownHost("device:" + name.strip());
            }
        }
        if (deviceId != null) {
            return topologyPseudonymizer.maskUnknownHost(deviceId);
        }
        return null;
    }

    private List<Object> maskList(List<?> list, String parentContextRef) {
        List<Object> result = new ArrayList<>(list.size());
        for (Object item : list) {
            result.add(maskObject(item, parentContextRef));
        }
        return result;
    }
}
