package com.securityexpert.nexus.ui2.persistence.policy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The rule uids of one stored Check Point policy and each rule's own {@code last-modified} time (publish trial and read at
 * publish, PO 2026-12-28). The document is walked token by token, one rule at a time; no name or cell is kept.
 */
public final class CpPolicyRuleTimes {
    /**
     * @param uids every rule uid of the policy
     * @param modified the newest readable {@code last-modified} instant per uid; a uid without one is absent here
     * @param complete false when the snapshot records a failure that leaves rules out, so an absent uid proves nothing
     */
    public record Result(Set<String> uids, Map<String, Instant> modified, boolean complete) {}

    private static final ObjectMapper JSON = new ObjectMapper();

    private CpPolicyRuleTimes() {}

    /** Empty when the document is not a readable snapshot. */
    public static Optional<Result> of(String document) {
        Set<String> uids = new HashSet<>();
        Map<String, Instant> modified = new HashMap<>();
        boolean sections = false, objects = false, complete = true;
        try (JsonParser parser = JSON.getFactory().createParser(document)) {
            expect(parser.nextToken(), JsonToken.START_OBJECT);
            while (parser.nextToken() == JsonToken.FIELD_NAME) {
                String field = parser.currentName();
                JsonToken value = parser.nextToken();
                switch (field) {
                    case "sections" -> {
                        expect(value, JsonToken.START_ARRAY);
                        while (parser.nextToken() == JsonToken.START_OBJECT) section(parser, uids, modified);
                        expect(parser.currentToken(), JsonToken.END_ARRAY);
                        sections = true;
                    }
                    case "objects" -> {
                        expect(value, JsonToken.START_OBJECT);
                        parser.skipChildren();
                        objects = true;
                    }
                    case "failures" -> {
                        JsonNode failures = parser.readValueAsTree();
                        for (JsonNode f : failures) {
                            var failure = new PolicySnapshot.CollectionFailure(f.path("layerRef").asText(), f.path("reason").asText(),
                                    f.path("layerName").asText(), f.path("offset").asInt());
                            if (!PolicySnapshot.unknownPart(failure) && !PolicySnapshot.ADVISORY_REASONS.contains(failure.reason()))
                                complete = false;
                        }
                    }
                    default -> parser.skipChildren();
                }
            }
            expect(parser.currentToken(), JsonToken.END_OBJECT);
        } catch (IOException | IllegalArgumentException unreadable) {
            return Optional.empty();
        }
        return sections && objects ? Optional.of(new Result(uids, modified, complete)) : Optional.empty();
    }

    private static void section(JsonParser parser, Set<String> uids, Map<String, Instant> modified) throws IOException {
        while (parser.nextToken() == JsonToken.FIELD_NAME) {
            String field = parser.currentName();
            JsonToken value = parser.nextToken();
            if (!field.equals("rules")) {
                parser.skipChildren();
                continue;
            }
            expect(value, JsonToken.START_ARRAY);
            while (parser.nextToken() == JsonToken.START_OBJECT) {
                JsonNode rule = parser.readValueAsTree();
                String uid = rule.path("uuid").asText("");
                if (uid.isEmpty()) continue;
                uids.add(uid);
                Instant at = instant(rule.path("extras").path("last-modified").path(0).asText(""));
                if (at != null) modified.merge(uid, at, (a, b) -> b.isAfter(a) ? b : a);
            }
            expect(parser.currentToken(), JsonToken.END_ARRAY);
        }
        expect(parser.currentToken(), JsonToken.END_OBJECT);
    }

    /** The collector stores an instant; any other text (a bare date) is no time to compare with. */
    private static Instant instant(String text) {
        try {
            return text.isEmpty() ? null : Instant.parse(text);
        } catch (DateTimeParseException notAnInstant) {
            return null;
        }
    }

    private static void expect(JsonToken actual, JsonToken wanted) {
        if (actual != wanted) throw new IllegalArgumentException("CP_POLICY_RULE_TIMES_DOCUMENT");
    }
}
