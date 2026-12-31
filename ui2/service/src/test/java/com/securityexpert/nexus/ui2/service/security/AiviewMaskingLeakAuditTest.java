package com.securityexpert.nexus.ui2.service.security;

import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;


class AiviewMaskingLeakAuditTest {
    /** The route enumeration lives in the shared test fixture, so the HTTP raw-versus-masked sweep audits the same set. */
    static List<AiviewReachableRoutes.Endpoint> reachableEndpoints() throws Exception {
        return AiviewReachableRoutes.all();
    }

    static boolean aiviewMayCall(String actionId) {
        return AiviewReachableRoutes.aiviewMayCall(actionId);
    }

    static final java.util.regex.Pattern KEY_LITERAL = java.util.regex.Pattern.compile(
            "(?:\\.put|\\bentry|\\bMap\\.of|\\bputIfAbsent)\\(\\s*\"([A-Za-z][A-Za-z0-9_]{2,40})\"\\s*,");

    static java.util.SortedSet<String> harvestKeys() throws Exception {
        java.nio.file.Path root = java.nio.file.Path.of(System.getProperty("user.dir"), "src/main/java");
        java.util.SortedSet<String> keys = new java.util.TreeSet<>();
        try (var files = java.nio.file.Files.walk(root)) {
            for (var f : files.filter(x -> x.toString().endsWith(".java")).toList()) {
                var m = KEY_LITERAL.matcher(java.nio.file.Files.readString(f));
                while (m.find()) keys.add(m.group(1));
            }
        }
        return keys;
    }

    static final java.util.regex.Pattern IDENTITY_NAMED = java.util.regex.Pattern.compile(
            "(?i)host|serial|user|owner|actor|email|fqdn|login|principal|(_|^)by$|[a-z]By$|(^|_)sn(_|$)|device_?name|display_?name|(^|_)label$|vs_?name|zone_?name");

    static final byte[] KEY = String.join("-", "synthetic", "leak", "audit", "key", "0001")
            .getBytes(java.nio.charset.StandardCharsets.UTF_8);

    static com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice freshAdvice(String registeredHost) {
        var topo = new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(KEY);
        topo.setDeviceDirectory(() -> List.of(
                new com.securityexpert.nexus.ui2.service.privacy.MaskingDeviceDirectory.Entry("dev-1", registeredHost, null)));
        return new com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice(
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(KEY), topo);
    }

    /** Seeds are generated per run: host-, address-, serial- and user-shaped, never literals that look real. */
    record Seeds(String host, String ip, String serial, String user) {
        static Seeds generate() {
            var r = new java.util.Random();
            return new Seeds("qx" + Long.toHexString(r.nextLong() >>> 8) + "-edge",
                    (11 + r.nextInt(100)) + "." + r.nextInt(250) + "." + r.nextInt(250) + "." + (1 + r.nextInt(250)),
                    "ZQ" + Long.toHexString(r.nextLong() >>> 16).toUpperCase(java.util.Locale.ROOT),
                    "uq" + Long.toHexString(r.nextLong() >>> 24));
        }
    }

    static String json(Object o) throws Exception {
        return new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules().writeValueAsString(o);
    }

    /** Declared return types an aiview-reachable handler may have, and why each is safe. */
    static final java.util.Set<String> FUNNEL_TYPES = java.util.Set.of("Map", "List", "Object", "?", "void",
            // advice special cases that project themselves and refuse an unmasked body for aiview
            "IpSearchResponse", "ChangeFeedResponse", "PacketDeviceEventsResponse", "ReportResponse", "PolicyResponse",
            "JobPage",
            // Live view of a running job (reviewed 2026-12-26): each line's text is masked (addresses, then names) in
            // JobLiveController; job id opaque, state and kind closed words; the advice refuses an unmasked body
            "JobLiveResponse",
            // Estate Rewind as-of (reviewed 2026-11-21): hostnames and cluster refs projected to FW-/CLS- pseudonyms in
            // EstateAsOfService, cluster_id opaque, reasons are closed stop codes; the advice refuses an unmasked body
            "EstateAsOfResponse",
            // Event trigger operator status (reviewed 2026-12-03): unit names and source ids projected to FW-/DOM-/EVSRC-
            // pseudonyms/tokens in EventTriggerStatusService, no address/key fields; the advice refuses an unmasked body
            "EventTriggerStatusResponse",
            // Target summary (module structure step 2, reviewed 2026-12-08): each row's name and cluster reference go
            // through the GET /devices record masking in TargetSummaryController, no address/serial/model fields; the
            // advice refuses an unmasked body
            "TargetSummaryResponse",
            // Firewall and policy labels (reviewed 2026-12-23): device, cluster and policy names are the pseudonyms of the
            // other screens, operator-typed group and label names are replaced by opaque ones, no name part is in the
            // answer (LabelService); the advice refuses an unmasked body
            "LabelResponse",
            // Access path report (reviewed 2026-12-23): addresses, firewalls, hops, rules, objects and query names are
            // pseudonymised by AccessPathService; the connection row is never answered to aiview; the advice refuses an
            // unmasked body
            "AccessPathResponse",
            // Generic Devices list (reviewed 2026-12-24): the name is the device pseudonym for the replay viewer, no address,
            // serial or user field, vendor and check results are closed vocabularies (GenericDeviceController); the advice
            // refuses an unmasked body
            "GenericDeviceResponse",
            // Rule list resolver (2026-12-26): manager, domain or device group, policy, section and rule names are the
            // pseudonyms of the policy screens, an unmatched pasted line is withheld (RuleListView); the advice refuses an
            // unmasked body
            "RuleListResponse",
            // Rule change jobs (2026-12-26): the same pseudonyms, object names and free text withheld (RuleChangeJobView);
            // the advice refuses an unmasked body
            "RuleChangeJobResponse",
            // counts and closed vocabularies only (no names, addresses, serials or users)
            "Stats", "Facets", "TranscriptHealth");

    /** Byte and stream bodies bypass the advice; each is masked by its own handler (reviewed 2026-11-15). */
    static final java.util.Set<String> SELF_MASKED_BODIES = java.util.Set.of(
            "GET /api/v2/jobs/export.csv", "GET /api/v2/packet-analysis/cases/*/export/expert-report",
            "GET /api/v2/policy/changes.csv", "GET /api/v2/reports/runs/*/download",
            "GET /api/v2/policy/policies/*/hygiene.csv", "GET /api/v2/policy/policies/*/insights.csv",
            "GET /api/v2/policy/policies/*/risky-rules.csv", "GET /api/v2/policy/policies/*/rule-decisions.csv",
            "GET /api/v2/policy/policies/*/rules.csv", "GET /api/v2/policy/domains/*/objects.csv",
            "GET /api/v2/policy/export.zip",
            "GET /api/v2/policy/risky-months.xlsx");

    static String simpleType(java.lang.reflect.Type t) {
        if (t instanceof ParameterizedType p) {
            String raw = ((Class<?>) p.getRawType()).getSimpleName();
            if (raw.equals("ResponseEntity")) return simpleType(p.getActualTypeArguments()[0]);
            return raw;
        }
        if (t instanceof java.lang.reflect.WildcardType) return "?";
        if (t instanceof Class<?> c) return c.getSimpleName();
        return t.getTypeName();
    }

    @Test
    void everyAiviewReachableRouteHasAMaskedBodyType() throws Exception {
        List<String> reachable = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        for (var e : reachableEndpoints()) {
            if (e.actionId() == null || !aiviewMayCall(e.actionId())) continue;
            reachable.add(e.key());
            String type = simpleType(e.handler().getGenericReturnType());
            boolean ok = FUNNEL_TYPES.contains(type)
                    || (type.equals("StreamingResponseBody") || type.equals("byte[]")) && SELF_MASKED_BODIES.contains(e.key());
            if (!ok) problems.add(e.key() + " returns " + type);
        }
        org.assertj.core.api.Assertions.assertThat(reachable.size()).as("aiview-reachable routes").isGreaterThan(100);
        org.assertj.core.api.Assertions.assertThat(problems)
                .as("a new body type or byte/stream body reaches aiview without review").isEmpty();
        System.out.println("AIVIEW_REACHABLE_ROUTES " + reachable.size());
    }

    @Test
    void identityKeysTheFunnelHandlesNeverLetSeededValuesThrough() throws Exception {
        var s = Seeds.generate();
        Map<String, String> byKey = new java.util.LinkedHashMap<>();
        for (String k : List.of("hostname", "device", "subject_cn", "issuer_cn", "point_label", "capture_name", "file"))
            byKey.put(k, s.host());
        for (String k : List.of("address", "management_ip", "network", "src", "dst", "client_ip", "server_ip", "next_hop",
                "gateway", "destination", "pre_nat_src", "post_nat_dst", "assumed_subnet"))
            byKey.put(k, s.ip());
        byKey.put("serial_number", s.serial());
        byKey.put("virtual_system", s.host());
        for (var entry : byKey.entrySet()) {
            for (int nest = 0; nest < 3; nest++) {
                Object body = Map.of(entry.getKey(), entry.getValue());
                if (nest == 1) body = Map.of("items", List.of(body));
                if (nest == 2) body = List.of(Map.of("rows", List.of(body)));
                String out = json(freshAdvice(s.host()).maskObject(body, null));
                org.assertj.core.api.Assertions.assertThat(out).as(entry.getKey() + " nest " + nest)
                        .doesNotContain(entry.getValue());
            }
        }
    }

    /** The live lines of a rule change job carry rule, object, layer, domain and account names in their target. */
    @Test
    void theLiveLinesOfARuleChangeJobCarryNoNameOfTheEstate() throws Exception {
        var s = Seeds.generate();
        String rule = "allow-" + s.user() + "-app";
        String object = "srv-" + s.user() + "_" + s.ip();
        String layer = "layer-" + s.serial();
        String domain = "domain-" + s.host();
        String account = "svc-" + s.user();
        List<List<String>> spoken = List.of(List.of("read the narrowed rule", rule),
                List.of("check the lock of the narrowed rule", rule), List.of("disable the rule", rule),
                List.of("compare with what the job wanted and what it was", rule),
                List.of("create the object", object), List.of("read an object", object),
                List.of("look for the name", object), List.of("an existing object is used", object),
                List.of("prove the new rules against the narrowed rule", object),
                List.of("read the rulebase of a layer", layer), List.of("read the policy package", layer),
                List.of("publish the changes of our session", domain), List.of("sign in to the domain", domain),
                List.of("sign in to Panorama", account), List.of("a step added later", rule));
        List<com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository.Line> lines =
                new ArrayList<>();
        var at = java.time.OffsetDateTime.parse("2026-12-28T10:00:00Z");
        for (var one : spoken) {
            lines.add(new com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository.Line(
                    lines.size() + 1, at, "sent", one.get(0), one.get(1), null, null, null, null));
            lines.add(new com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository.Line(
                    lines.size() + 1, at, "answer", one.get(0), one.get(1), "accepted", null, 5L, null));
        }
        var events = org.mockito.Mockito.mock(
                com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository.class);
        String job = "00000000-0000-4000-8000-000000000009";
        org.mockito.Mockito.when(events.jobState(job)).thenReturn(java.util.Optional.of("EXECUTING"));
        org.mockito.Mockito.when(events.ruleChangeJob(job)).thenReturn(true);
        org.mockito.Mockito.when(events.after(org.mockito.ArgumentMatchers.eq(job),
                org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.anyInt())).thenReturn(lines);
        var controller = new com.securityexpert.nexus.ui2.service.api.JobLiveController(events, null, null,
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(KEY),
                new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(KEY),
                java.time.Clock.systemUTC());
        var viewer = new org.springframework.mock.web.MockHttpServletRequest();
        viewer.setAttribute(GateChainInterceptor.IS_REPLAY_VIEWER_ATTRIBUTE, true);

        String masked = json(controller.live(job, 0, viewer).getBody());
        String unmasked = json(controller.live(job, 0, new org.springframework.mock.web.MockHttpServletRequest())
                .getBody());

        for (String name : List.of(rule, object, layer, domain, account)) {
            org.assertj.core.api.Assertions.assertThat(masked).doesNotContain(name);
            org.assertj.core.api.Assertions.assertThat(unmasked).contains(name);
        }
    }

    @Test
    void freeTextNamingARegisteredDeviceIsMaskedOnAColdProcess() throws Exception {
        var s = Seeds.generate();
        // Fresh pseudonymizer: no response has masked this host as a name yet (a restarted pod, or the first row of a page).
        for (String k : List.of("terminal_reason", "message", "observed_value", "reason", "detail", "failedCheck", "note")) {
            String out = json(freshAdvice(s.host()).maskObject(
                    Map.of(k, "ssh to " + s.host() + " at " + s.ip() + " failed"), null));
            org.assertj.core.api.Assertions.assertThat(out).as(k).doesNotContain(s.host(), s.ip());
        }
        var event = new com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobEvent("job-1", "inventory_collect",
                "dev-1", s.host(), "FAILED", "FAILED", "timeout talking to " + s.host(), java.time.Instant.EPOCH, null, 1L,
                false, 0L, "device", null);
        org.assertj.core.api.Assertions.assertThat(json(freshAdvice(s.host()).maskObject(event, null))).doesNotContain(s.host());
    }

    /**
     * Identity-named keys the funnel does not rewrite by itself. Each was reviewed on 2026-11-15: the producing handler
     * either omits or tokenises the value for aiview, the route is never aiview-reachable, or the value was registered
     * earlier in the same body. A NEW identity-named key fails here until someone reviews it and adds it with a reason.
     */
    static final Map<String, String> REVIEWED = Map.ofEntries(
            Map.entry("actor", "ZoneMatrixService tokenises; DiagnosticService maskSerial; ChangeEvent self-masks"),
            Map.entry("excludedUserRules", "access path report: an integer count of the user rules left out of a result, no identity"),
            Map.entry("actor_filter", "ChangeFeedService coverage note: fixed product text naming the closed filter value (unknown or known), no identity"),
            Map.entry("actorCandidates", "PolicyPrivacy.mask projects it (policy bodies)"),
            Map.entry("actorState", "PolicyPrivacy closed vocabulary"),
            Map.entry("actorReason", "PolicyPrivacy closed vocabulary (ACTOR_REASONS, else UNCLASSIFIED)"),
            Map.entry("actor_reason", "ChangeEvent closed attribution-reason vocabulary"),
            Map.entry("actor_state", "ChangeEvent closed attribution-state vocabulary"),
            Map.entry("actorName", "PolicyPrivacy tokenises it through maskPolicyName"),
            // Policy Change Investigation (reviewed 2026-12-16): its body is self-projected by the closed
            // PolicyChangeInvestigationPrivacy table and passed through by the advice; administrator values are shown to aiview
            // by PO decision PCI-Q2 (PO_DECISION_RECORD_2026_12_16_POLICY_CHANGE_INVESTIGATION.md), never ambiguous candidates
            Map.entry("actorPicker", "PolicyChangeInvestigationPrivacy: attributed administrator values shown to aiview by PO decision PCI-Q2, plus a count"),
            Map.entry("actors", "PolicyChangeInvestigationPrivacy: the exact selected administrator values, shown to aiview by PO decision PCI-Q2"),
            Map.entry("selectedActors", "PolicyChangeInvestigationPrivacy: a count of the selected administrator values"),
            Map.entry("actor_fingerprint", "audit log and notification text only (security_admin)"),
            Map.entry("attached_by", "PathMiddleService: the closed words NETWORK and DEFAULT_GATEWAY or null, not an actor"),
            Map.entry("asa_show_failover_this_host", "diagnostic catalogue title, not data"),
            Map.entry("changedBy", "security_admin screens only"),
            // Cleanup runs (cleanup step 7): the run header is a policy body projected by PolicyCleanupRunPrivacy
            Map.entry("createdBy", "PolicyCleanupRunPrivacy tokenises it (policy bodies)"),
            Map.entry("closedBy", "PolicyCleanupRunPrivacy tokenises it (policy bodies)"),
            // Cleanup step 9: the source users of a consolidation group, inside cleanupRun bodies only
            Map.entry("users", "PolicyCleanupRunPrivacy tokenises each value (policy bodies)"),
            Map.entry("mergedUsers", "PolicyCleanupRunPrivacy tokenises each value (policy bodies)"),
            Map.entry("changed_by", "ScheduledJobSwitches passes the principal function (masked for aiview)"),
            Map.entry("created_by", "PacketAnalysisController and TopologyView omit it when masked"),
            Map.entry("deleted_by", "SupportBundleController omits it (with requested_by, reason, case_ref) for the replay viewer"),
            Map.entry("device_name", "PacketDeviceEventsService, ChangeEvent self-mask; JobEvent has its own branch"),
            Map.entry("destination_host", "SupportBundleUploadController: a vendor host is a fixed product constant; a typed generic host is omitted for the replay viewer"),
            Map.entry("display_name", "capture and telemetry names go through maskPolicyName; credential admin is security_admin"),
            Map.entry("ended_by_actor_fingerprint", "session administration, security_admin"),
            Map.entry("host", "upload destination catalogue: fixed vendor host constants, null for the generic server"),
            Map.entry("support_bundle_upload_host_key", "audit presentation allowlist table name, not a response key"),
            Map.entry("failover_actor_authority", "audit presentation allowlist table name (V260), not a response key"),
            Map.entry("host_key_changed", "boolean flag on an upload row"),
            Map.entry("host_key_fingerprint", "SupportBundleUploadController omits it for the replay viewer (with remote_user, reason, case_ref)"),
            Map.entry("hop_label", "PacketDeviceEventsService self-masks"),
            Map.entry("imported_by", "LifecycleProjection redacts when masked"),
            Map.entry("label", "Overview/Report/PacketDeviceEvents label pseudonyms; schedule labels and the zone-matrix summary threshold label are product text"),
            Map.entry("login_security", "settings flag name"),
            Map.entry("owner", "SystemStatusService workload name (platform, not estate)"),
            Map.entry("owner_kind", "closed vocabulary"),
            Map.entry("owner_live", "boolean"),
            Map.entry("owner_name", "SystemStatusService workload name (platform, not estate)"),
            Map.entry("packet_analysis_host_telemetry", "audit event name"),
            Map.entry("published_by", "ZoneMatrixService tokenises actors"),
            Map.entry("remote_user", "SupportBundleUploadController omits it for the replay viewer (the vendor case number or account)"),
            Map.entry("requested_by", "PacketAnalysisController omits it when masked"),
            Map.entry("serial", "GlobalSearch is onboarding_admin only; policy firewall names use PolicyPrivacy key serial"),
            Map.entry("ssh_host_key_observation", "audit event name"),
            Map.entry("updated_by", "system-log settings, security_admin only"),
            Map.entry("uploaded_by", "PacketAnalysisController omits it when masked"),
            Map.entry("user", "device configuration category label"),
            Map.entry("username", "credential administration, security_admin only"),
            Map.entry("vs_name", "InventoryController: one of the body's own virtual_systems, masked earlier in the body"),
            Map.entry("zone_name", "zone-matrix lookup, never aiview"),
            Map.entry("cohort_label", "LogSuppressionRules.cohortLabel: vendor display words and a closed log source key, no device or host identity"),
            Map.entry("labelled_by", "ReviewSampleService: closed refs LABELLER_1 and LABELLER_2, never an actor fingerprint"),
            Map.entry("log_review_label", "audit presentation allowlist table name (V331), not a response key"),
            Map.entry("may_label", "boolean the controller computes from the caller's own role"),
            Map.entry("my_label", "one of the four closed label words (ACTIONABLE, INFORMATIVE, NOISE, CANNOT_TELL); aiview never labels, so it reads null"),
            Map.entry("other_label", "one of the four closed label words, shown only to a caller who labelled the item; aiview never labels, so it reads null"),
            Map.entry("per_label", "counts per closed label word in the review sample result"),
            Map.entry("confirmed_by", "zone-matrix cell confirmation, tokenised by actors.token, never aiview"),
            Map.entry("two_factor", "ADM-01 closed flag (YES, NO, UNKNOWN) of a stored administrator account; 'actor' in 'factor' is not an identity, "
                    + "and the account name beside it is tokenised in ConfigurationController"),
            // Source reach: rows of rules that also need a user; numbers and a flag, never who the user is
            Map.entry("needsUser", "SourceReachView: boolean on a row"),
            Map.entry("userCounts", "SourceReachView: row numbers and fixed reason phrases"),
            Map.entry("userMoreRows", "SourceReachView: a count"),
            Map.entry("userEntryRules", "SourceReachView: a count"),
            Map.entry("userDestinationAnyRules", "SourceReachView: a count"),
            Map.entry("userDestinationsNotComputed", "SourceReachView: a count"),
            // F5 logins on the Generic Devices list: an ordinal, flags and a time, never the account or its reference
            Map.entry("login_account", "GenericDeviceController: an ordinal of this answer for units that share an account"),
            Map.entry("login_held", "GenericDeviceController: boolean"),
            Map.entry("login_refused", "GenericDeviceController: boolean"),
            Map.entry("last_login_at", "GenericDeviceController: a timestamp"),
            // Splunk integration card: the controller refuses every caller but security_admin, aiview included
            Map.entry("userName", "SplunkConnectionController: security_admin only, aiview refused"),
            Map.entry("userMatches", "SplunkConnectionController: a boolean, security_admin only"),
            // Read-only API accounts: the controller refuses every caller but security_admin, aiview included
            Map.entry("revoked_by", "ApiAccountController: security_admin only, aiview refused"));

    @Test
    void identityNamedKeysThatPassThroughAreReviewed() throws Exception {
        var s = Seeds.generate();
        java.util.SortedSet<String> unreviewed = new java.util.TreeSet<>();
        for (String k : harvestKeys()) {
            if (!IDENTITY_NAMED.matcher(k).find() || REVIEWED.containsKey(k)) continue;
            if (json(freshAdvice(s.host()).maskObject(Map.of(k, s.user()), null)).contains(s.user())) unreviewed.add(k);
        }
        org.assertj.core.api.Assertions.assertThat(unreviewed).as("identity-named response keys the masking funnel leaves raw").isEmpty();
    }

    @Test
    void resumeHistoryPrincipalsAreTokenisedOnceByTheFunnel() throws Exception {
        var s = Seeds.generate();
        var advice = freshAdvice(s.host());
        String once = json(advice.maskObject(Map.of("initiatedBy", s.user(), "approvedBy", s.user()), null));
        org.assertj.core.api.Assertions.assertThat(once).doesNotContain(s.user()).contains("USR-");
        // A controller-tokenised value passes through unchanged (never hashed twice).
        String token = "USR-" + "ab12cd34";
        org.assertj.core.api.Assertions.assertThat(json(advice.maskObject(Map.of("initiatedBy", token, "approvedBy", token), null)))
                .contains(token);
    }
}
