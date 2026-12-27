package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/** What {@link RuleComparison} compares, filled from a {@code show-access-rule} answer in full details. */
final class CpComparison {

    private CpComparison() {
    }

    static Optional<RuleComparison.Content> of(CpRule rule) {
        JsonNode answer;
        try {
            answer = CpParsers.JSON.readTree(rule.stored().json());
        } catch (JsonProcessingException unreadable) {
            return Optional.empty();
        }
        // As the collector reads it: a caller of an inline layer may carry no named action.
        Optional<String> action = name(answer.path("action"))
                .or(() -> rule.inlineLayer().map(layer -> "Apply Layer"));
        Optional<RuleComparison.Cell> source = cell(answer, "source");
        Optional<RuleComparison.Cell> destination = cell(answer, "destination");
        Optional<RuleComparison.Cell> service = cell(answer, "service");
        Optional<List<String>> log = log(answer.path("track"));
        Optional<List<String>> installOn = names(answer.path("install-on"));
        Optional<List<String>> time = names(answer.path("time"));
        if (action.isEmpty() || source.isEmpty() || destination.isEmpty() || service.isEmpty() || log.isEmpty()
                || installOn.isEmpty() || time.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new RuleComparison.Content(rule.uid(), rule.name() == null ? "" : rule.name(), rule.enabled(),
                action.get(), source.get(), destination.get(), service.get(),
                new RuleComparison.Cell(false, List.of()), List.of(), List.of(), rule.comments(), log.get(),
                installOn.get(), time.get()));
    }

    /** The track in full details; empty when the answer leaves out one of its settings. */
    private static Optional<List<String>> log(JsonNode track) {
        Optional<String> type = name(track.path("type"));
        JsonNode accounting = track.path("accounting");
        JsonNode alert = track.path("alert");
        JsonNode perConnection = track.path("per-connection");
        JsonNode perSession = track.path("per-session");
        JsonNode firewallSession = track.path("enable-firewall-session");
        if (type.isEmpty() || !accounting.isBoolean() || !alert.isTextual() || !perConnection.isBoolean()
                || !perSession.isBoolean() || !firewallSession.isBoolean()) {
            return Optional.empty();
        }
        return Optional.of(StoredRuleContent.cpLog(type.get(), accounting.asText(), alert.asText(), perConnection.asText(),
                perSession.asText(), firewallSession.asBoolean()));
    }

    /** A list of objects every rule has (install-on, time); empty when it is not given or an object has no name. */
    private static Optional<List<String>> names(JsonNode list) {
        if (!list.isArray() || list.isEmpty()) {
            return Optional.empty();
        }
        List<String> names = new ArrayList<>();
        for (JsonNode one : list) {
            Optional<String> name = name(one);
            if (name.isEmpty()) {
                return Optional.empty();
            }
            names.add(name.get());
        }
        return Optional.of(names);
    }

    private static Optional<RuleComparison.Cell> cell(JsonNode answer, String field) {
        JsonNode list = answer.path(field);
        if (!list.isArray()) {
            return Optional.empty();
        }
        List<String> names = new ArrayList<>();
        for (JsonNode one : list) {
            Optional<String> name = name(one);
            if (name.isEmpty()) {
                return Optional.empty();
            }
            names.add(name.get());
        }
        return Optional.of(new RuleComparison.Cell(answer.path(field + "-negate").asBoolean(false), names));
    }

    private static Optional<String> name(JsonNode object) {
        JsonNode name = object.path("name");
        return name.isTextual() ? Optional.of(name.asText()) : Optional.empty();
    }
}
