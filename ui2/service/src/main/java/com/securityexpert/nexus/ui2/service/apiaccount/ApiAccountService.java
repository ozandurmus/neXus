package com.securityexpert.nexus.ui2.service.apiaccount;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.StoredUsage;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository.UsageQuery;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Account;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Key;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.NewKey;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Outcome;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository.Settings;
import com.securityexpert.nexus.ui2.service.security.ReadOnlyApiRoutes.Feature;

/**
 * Administration of the read-only API accounts (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md) and the reader of their usage
 * record. A key is in exactly one answer, the one that made it. What a key opens is decided by {@link ReadOnlyApiFilter}.
 */
public final class ApiAccountService {

    static final int MAX_NAME = 120;
    static final int MAX_PERSON = 200;
    static final int MAX_TEXT = 500;
    static final int MAX_NETWORKS = 1000;
    static final int MAX_VALIDITY_DAYS = 3650;
    static final int MIN_RETENTION_DAYS = 30;
    static final int MAX_RETENTION_DAYS = 730;
    static final int USAGE_PAGE = 200;

    static final int DEFAULT_REQUESTS = 600;
    static final int DEFAULT_DEVICE_LISTS = 30;
    static final int DEFAULT_PARALLEL = 4;

    /** What a person typed; {@code null} where the field was not sent. A change without {@code features} keeps the stored ones. */
    public record Entry(String displayName, String purpose, String responsiblePerson, String names,
            List<String> allowedAddresses, List<String> features, Integer requestsPerMinute, Integer deviceListsPerMinute,
            Integer parallelRequests) {
        @Override
        public String toString() {
            return "Entry[redacted]";
        }
    }

    /** A request that is refused, with a closed code, the words for the person and never the value that was typed. */
    public static final class Refusal extends RuntimeException {
        private final int status;
        private final String code;

        Refusal(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        public int status() {
            return status;
        }

        public String code() {
            return code;
        }
    }

    private static final ObjectMapper JSON = new ObjectMapper();

    private final ApiAccountRepository repository;
    private final ApiAccessRepository usage;
    private final Function<String, String> personName;

    /** {@code personName}: the sign-in name behind an actor fingerprint, or the fingerprint itself. */
    public ApiAccountService(ApiAccountRepository repository, ApiAccessRepository usage, Function<String, String> personName) {
        this.repository = repository;
        this.usage = usage;
        this.personName = personName;
    }

    public Map<String, Object> view() {
        Map<String, String> names = new HashMap<>();
        Function<String, String> person = actor -> actor == null ? null : names.computeIfAbsent(actor, personName);
        var access = repository.access();
        Map<String, Object> product = new LinkedHashMap<>();
        product.put("enabled", access.enabled());
        product.put("key_validity_days", access.keyValidityDays());
        product.put("usage_retention_days", access.usageRetentionDays());
        product.put("usage_table_bytes", usage.usageTableBytes());
        product.put("reason", access.reason());
        product.put("changed_by", person.apply(access.changedBy()));
        product.put("changed_at", text(access.changedAt()));
        Map<String, Instant> lastUses = new HashMap<>();
        usage.lastUses().forEach(use -> lastUses.put(use.keyId(), use.at()));
        Map<String, Long> limitHits = new HashMap<>();
        usage.limitHitsOfTheLastDay().forEach(hits -> limitHits.put(hits.accountId(), hits.requests()));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access", product);
        body.put("accounts", repository.accounts().stream().map(account -> account(account, person, lastUses, limitHits)).toList());
        return body;
    }

    /**
     * One page of the usage record, newest first. {@code accountId} null: every account and every refusal without one.
     * {@code before} and {@code beforeId}: the last row of the page before.
     */
    public Map<String, Object> usage(String accountId, String before, Long beforeId) {
        Instant end = null;
        if (before != null && !before.isBlank()) {
            try {
                end = Instant.parse(before);
            } catch (DateTimeParseException noTime) {
                throw new Refusal(400, "BEFORE_INVALID", "Send the time of the last row you have.");
            }
        }
        String account = accountId == null || accountId.isBlank() ? null : accountId;
        List<StoredUsage> rows = usage.usage(new UsageQuery(account, end, beforeId, USAGE_PAGE + 1));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", rows.stream().limit(USAGE_PAGE).map(ApiAccountService::usageRow).toList());
        body.put("more", rows.size() > USAGE_PAGE);
        return body;
    }

    private static Map<String, Object> usageRow(StoredUsage stored) {
        var row = stored.usage();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("usage_id", stored.usageId());
        body.put("occurred_at", text(row.occurredAt()));
        body.put("duration_ms", row.durationMillis());
        body.put("account_id", row.accountId());
        body.put("key_id", row.keyId());
        body.put("client_address", row.clientAddress());
        body.put("method", row.method());
        body.put("route", row.route());
        body.put("route_ids", row.routeIds());
        try {
            body.put("parameters", JSON.readValue(row.parametersJson(), Map.class));
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("a usage row holds no JSON object");
        }
        body.put("result", row.result());
        body.put("status", row.status());
        body.put("rows", row.rows());
        body.put("bytes", row.bytes());
        body.put("requests", row.requests());
        return body;
    }

    /** The answer holds the key, once. The account starts switched off. */
    public Map<String, Object> create(String actor, Entry entry, String reason) {
        String why = reason(reason);
        Settings settings = settings(entry, true);
        String accountId = UUID.randomUUID().toString();
        ApiKeys.Minted minted = ApiKeys.mint();
        repository.create(actor, accountId, settings, new NewKey(minted.keyId(), minted.digest()), why);
        return withKey(accountId, minted);
    }

    /** {@code revision} is the one the values were read at. Masked to real names revokes the keys of the account. */
    public Map<String, Object> change(String actor, String accountId, Entry entry, Integer revision, String reason) {
        if (revision == null) throw new Refusal(400, "REVISION_REQUIRED", "Send the revision the values were read at.");
        done(repository.change(actor, accountId, revision, settings(entry, false), reason(reason)));
        return view();
    }

    public Map<String, Object> switchAccount(String actor, String accountId, Boolean enabled, String reason) {
        done(repository.switchAccount(actor, accountId, onOrOff(enabled), reason(reason)));
        return view();
    }

    /** A second key; the answer holds it, once. The old key works until it is revoked or ends. */
    public Map<String, Object> rotate(String actor, String accountId, String reason) {
        ApiKeys.Minted minted = ApiKeys.mint();
        done(repository.rotate(actor, accountId, new NewKey(minted.keyId(), minted.digest()), reason(reason)));
        return withKey(accountId, minted);
    }

    public Map<String, Object> revokeKey(String actor, String keyId, String reason) {
        done(repository.revokeKey(actor, keyId, reason(reason)));
        return view();
    }

    /** Ends every key of the account and switches it off. */
    public Map<String, Object> revokeAccount(String actor, String accountId, String reason) {
        done(repository.revokeAccount(actor, accountId, reason(reason)));
        return view();
    }

    /**
     * The product switch, the validity of keys made from now on (existing keys keep their end) and how long usage rows are kept
     * ({@code usageRetentionDays} null: as it is).
     */
    public Map<String, Object> saveAccess(String actor, Boolean enabled, Integer keyValidityDays, Integer usageRetentionDays,
            String reason) {
        if (usageRetentionDays != null && (usageRetentionDays < MIN_RETENTION_DAYS || usageRetentionDays > MAX_RETENTION_DAYS)) {
            throw new Refusal(400, "USAGE_RETENTION_INVALID", "Enter how many days API usage is kept: " + MIN_RETENTION_DAYS
                    + " to " + MAX_RETENTION_DAYS + ".");
        }
        repository.saveAccess(actor, onOrOff(enabled), number(keyValidityDays, null, MAX_VALIDITY_DAYS, "KEY_VALIDITY_INVALID",
                "how many days a new key is valid"), usageRetentionDays, reason(reason));
        return view();
    }

    /** For a suspected leak: ends every key for good and turns the product switch off. */
    public Map<String, Object> revokeAll(String actor, String reason) {
        int revoked = repository.revokeAll(actor, reason(reason));
        Map<String, Object> body = view();
        body.put("revoked_keys", revoked);
        return body;
    }

    private Map<String, Object> withKey(String accountId, ApiKeys.Minted minted) {
        Map<String, Object> body = view();
        body.put("account_id", accountId);
        body.put("key_id", minted.keyId());
        body.put("key", minted.key());
        return body;
    }

    private static Map<String, Object> account(Account account, Function<String, String> person, Map<String, Instant> lastUses,
            Map<String, Long> limitHits) {
        Settings s = account.settings();
        Map<String, Object> limits = new LinkedHashMap<>();
        limits.put("requests_per_minute", s.requestsPerMinute());
        limits.put("device_lists_per_minute", s.deviceListsPerMinute());
        limits.put("parallel_requests", s.parallelRequests());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("account_id", account.accountId());
        body.put("display_name", s.displayName());
        body.put("purpose", s.purpose());
        body.put("responsible_person", s.responsiblePerson());
        body.put("names", s.realNames() ? "REAL" : "MASKED");
        body.put("allowed_addresses", s.allowedAddresses());
        body.put("features", s.allowedFeatures());
        body.put("limits", limits);
        body.put("enabled", account.enabled());
        body.put("revision", account.revision());
        body.put("reason", account.reason());
        body.put("created_by", person.apply(account.createdBy()));
        body.put("created_at", text(account.createdAt()));
        body.put("changed_by", person.apply(account.changedBy()));
        body.put("changed_at", text(account.changedAt()));
        body.put("warnings", warnings(s));
        body.put("last_used_at", text(account.keys().stream().map(key -> lastUses.get(key.keyId())).filter(Objects::nonNull)
                .max(Instant::compareTo).orElse(null)));
        body.put("limit_refusals_last_day", limitHits.getOrDefault(account.accountId(), 0L));
        body.put("keys", account.keys().stream().map(key -> key(key, person, lastUses)).toList());
        return body;
    }

    private static Map<String, Object> key(Key key, Function<String, String> person, Map<String, Instant> lastUses) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("key_id", key.keyId());
        body.put("state", key.state().name());
        body.put("reason", key.reason());
        body.put("created_by", person.apply(key.createdBy()));
        body.put("created_at", text(key.createdAt()));
        body.put("expires_at", text(key.expiresAt()));
        body.put("last_used_at", text(lastUses.get(key.keyId())));
        body.put("revoked_by", person.apply(key.revokedBy()));
        body.put("revoked_at", text(key.revokedAt()));
        body.put("revoke_reason", key.revokeReason());
        return body;
    }

    /** Told, never refused: no address at all, nothing chosen to read, and networks that are very wide. */
    private static List<Map<String, Object>> warnings(Settings settings) {
        List<Map<String, Object>> warnings = new ArrayList<>();
        if (settings.allowedAddresses().isEmpty()) {
            warnings.add(Map.of("code", "NO_ADDRESS", "message", "No address is entered, so nobody can use this account."));
        }
        if (settings.allowedFeatures().isEmpty()) {
            warnings.add(Map.of("code", "NO_FEATURE", "message", "Nothing is chosen, so this account may read nothing."));
        }
        for (String network : settings.allowedAddresses()) {
            AllowedNetwork read = AllowedNetwork.read(network);
            if (read != null && read.wide()) {
                warnings.add(Map.of("code", "WIDE_NETWORK", "message", "This network is very wide.", "network", network));
            }
        }
        return warnings;
    }

    private static Settings settings(Entry entry, boolean defaults) {
        String displayName = typed(entry.displayName(), MAX_NAME, "DISPLAY_NAME_INVALID", "a name");
        String purpose = typed(entry.purpose(), MAX_TEXT, "PURPOSE_INVALID", "the purpose");
        String person = typed(entry.responsiblePerson(), MAX_PERSON, "RESPONSIBLE_PERSON_INVALID", "the responsible person");
        String names = entry.names() == null && defaults ? "MASKED" : entry.names();
        if (!"MASKED".equals(names) && !"REAL".equals(names)) {
            throw new Refusal(400, "NAMES_INVALID", "Choose masked or real names (MASKED or REAL).");
        }
        return new Settings(displayName, purpose, person, "REAL".equals(names), networks(entry.allowedAddresses(), defaults),
                features(entry.features(), defaults),
                number(entry.requestsPerMinute(), defaults ? DEFAULT_REQUESTS : null, 6000, "REQUESTS_PER_MINUTE_INVALID",
                        "requests a minute"),
                number(entry.deviceListsPerMinute(), defaults ? DEFAULT_DEVICE_LISTS : null, 600,
                        "DEVICE_LISTS_PER_MINUTE_INVALID", "whole device lists a minute"),
                number(entry.parallelRequests(), defaults ? DEFAULT_PARALLEL : null, 8, "PARALLEL_REQUESTS_INVALID",
                        "requests at the same time"));
    }

    /** Null for a change that does not name them: the stored ones stay. A word that is not in the closed set is not repeated. */
    private static List<String> features(List<String> chosen, boolean defaults) {
        if (chosen == null) return defaults ? List.of() : null;
        Set<Feature> features = EnumSet.noneOf(Feature.class);
        for (String word : chosen) {
            features.add(Feature.named(word).orElseThrow(() -> new Refusal(400, "FEATURE_UNKNOWN",
                    "Choose what the account may read from: "
                            + String.join(", ", Arrays.stream(Feature.values()).map(Feature::name).toList()) + ".")));
        }
        return features.stream().map(Feature::name).toList();
    }

    private static List<String> networks(List<String> typed, boolean defaults) {
        if (typed == null && !defaults) {
            throw new Refusal(400, "ALLOWED_ADDRESSES_REQUIRED", "Send the list of addresses; an empty list means no access.");
        }
        Set<String> networks = new LinkedHashSet<>();
        int line = 0;
        for (String one : typed == null ? List.<String>of() : typed) {
            line++;
            String text = Objects.toString(one, "").strip();
            if (text.isEmpty()) continue;
            AllowedNetwork network = AllowedNetwork.read(text);
            if (network == null) {
                throw new Refusal(400, "ADDRESS_NOT_READABLE", "Line " + line + " is no address or network.");
            }
            networks.add(network.text());
        }
        if (networks.size() > MAX_NETWORKS) {
            throw new Refusal(400, "TOO_MANY_ADDRESSES", "At most " + MAX_NETWORKS + " addresses or networks can be stored.");
        }
        return List.copyOf(networks);
    }

    private static int number(Integer value, Integer fallback, int most, String code, String what) {
        Integer number = value == null ? fallback : value;
        if (number == null || number < 1 || number > most) {
            throw new Refusal(400, code, "Enter " + what + ": 1 to " + most + ".");
        }
        return number;
    }

    private static boolean onOrOff(Boolean enabled) {
        if (enabled == null) throw new Refusal(400, "ENABLED_REQUIRED", "Say whether to switch on or off.");
        return enabled;
    }

    private static String reason(String reason) {
        return typed(reason, MAX_TEXT, "REASON_REQUIRED", "a reason");
    }

    /** A text without a key in it: what is typed here is stored and audited. */
    private static String typed(String value, int most, String code, String what) {
        String text = value == null ? "" : value.strip();
        if (text.isEmpty() || text.length() > most || text.chars().anyMatch(Character::isISOControl)) {
            throw new Refusal(400, code, "Enter " + what + " on one line, at most " + most + " characters.");
        }
        if (ApiKeys.isIn(text)) {
            throw new Refusal(400, "TEXT_HOLDS_A_KEY", "This text holds an API key. Remove it; a key is never stored.");
        }
        return text;
    }

    private static void done(Outcome outcome) {
        switch (outcome) {
            case DONE -> { }
            case NOT_FOUND -> throw new Refusal(404, "NOT_FOUND", "This account or key does not exist.");
            case CHANGED_MEANWHILE -> throw new Refusal(409, "CHANGED_MEANWHILE",
                    "The account was changed meanwhile. Read it again and repeat the change.");
            case TWO_LIVE_KEYS -> throw new Refusal(409, "TWO_LIVE_KEYS",
                    "The account already has two valid keys. Revoke one first.");
        }
    }

    private static String text(Instant at) {
        return at == null ? null : at.toString();
    }
}
