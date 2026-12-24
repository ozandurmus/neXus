package com.securityexpert.nexus.ui2.service.ipam;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Field;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Mapping;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository;
import com.securityexpert.nexus.ui2.persistence.label.LabelRepository.Suggestion;

/**
 * What the stored mapping says about a network's zone, role and environment: which labels they suggest, which values need a
 * person's decision, and where the comment names another value. Pure; the mapping is data, not code. An empty value, the
 * unconfirmed zone {@code 10.0.0.0} and a value the mapping does not list suggest nothing.
 */
public final class IpamRules {

    /** An IPAM zone value whose meaning is not confirmed: it reads as no zone, never a guess. */
    static final String UNCONFIRMED_ZONE = "10.0.0.0";

    private static final Pattern WORD = Pattern.compile("\\p{L}+");
    private static final int MAX_CONFLICT = 500;
    private static final int MAX_MATCHED = 30;

    private final Map<Field, Map<String, Mapping>> byValue = new LinkedHashMap<>();

    /** {@code activeLabels}: a mapping to a removed label suggests nothing. */
    public IpamRules(List<Mapping> mapping, Set<String> activeLabels) {
        for (Field field : Field.values()) {
            byValue.put(field, new LinkedHashMap<>());
        }
        for (Mapping entry : mapping) {
            String label = entry.labelId() != null && activeLabels.contains(entry.labelId()) ? entry.labelId() : null;
            byValue.get(entry.attribute()).put(key(entry.value()), new Mapping(entry.attribute(), entry.value(), label));
        }
    }

    /** The IPAM zone as the product reads it: the unconfirmed value and an absent one are no zone. */
    static String ipamZone(String zone) {
        return UNCONFIRMED_ZONE.equals(zone) ? null : zone;
    }

    /** The label a network's value suggests; empty for no value, an unlisted one and a removed label. */
    public Optional<String> label(Field field, String value) {
        if (value == null) {
            return Optional.empty();
        }
        Mapping entry = byValue.get(field).get(key(value));
        return entry == null ? Optional.empty() : Optional.ofNullable(entry.labelId());
    }

    boolean needsDecision(Field field, String value) {
        return label(field, value).isEmpty();
    }

    /** One suggestion per label: Role before Zone when both give the same label. */
    List<Suggestion> suggestions(String networkId, String zone, String role, String environment) {
        Map<String, Suggestion> out = new LinkedHashMap<>();
        suggest(out, networkId, Field.ROLE, role);
        suggest(out, networkId, Field.ZONE, zone);
        suggest(out, networkId, Field.ENVIRONMENT, environment);
        return new ArrayList<>(out.values());
    }

    private void suggest(Map<String, Suggestion> out, String networkId, Field field, String value) {
        label(field, value).ifPresent(labelId -> out.putIfAbsent(labelId, new Suggestion(labelId, LabelRepository.NETWORK,
                networkId, "NETWORK_" + field.name(), value.length() > MAX_MATCHED ? value.substring(0, MAX_MATCHED) : value)));
    }

    /**
     * {@code "ZONE:Dmz,ROLE:Db"} when the comment holds a listed single-word value of an attribute that differs from the
     * network's own value (a different label, or none for the own value) and does not also name the own value; null when
     * there is no contradiction, or the network has no value of that attribute to contradict.
     */
    String conflict(String comment, String zone, String role, String environment) {
        if (comment == null) {
            return null;
        }
        Set<String> words = new java.util.HashSet<>();
        Matcher matcher = WORD.matcher(comment);
        while (matcher.find()) {
            words.add(key(matcher.group()));
        }
        List<String> found = new ArrayList<>();
        conflicts(found, words, Field.ZONE, zone);
        conflicts(found, words, Field.ROLE, role);
        conflicts(found, words, Field.ENVIRONMENT, environment);
        String text = String.join(",", found);
        return found.isEmpty() ? null : text.length() > MAX_CONFLICT ? text.substring(0, MAX_CONFLICT) : text;
    }

    private void conflicts(List<String> found, Set<String> words, Field field, String own) {
        if (own == null || words.contains(key(own))) {
            return;
        }
        String ownLabel = label(field, own).orElse(null);
        byValue.get(field).forEach((word, entry) -> {
            if (words.contains(word) && (ownLabel == null || !Objects.equals(ownLabel, entry.labelId()))) {
                found.add(field.name() + ":" + entry.value());
            }
        });
    }

    private static String key(String value) {
        return value.toLowerCase(Locale.ROOT);
    }
}
