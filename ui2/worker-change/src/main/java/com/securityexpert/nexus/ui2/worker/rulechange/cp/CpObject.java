package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * One object as {@code show-objects} or {@code show-object} answers it. {@code json} is the object as given, kept in memory
 * only, for reading its value; it is never stored or shown.
 */
public record CpObject(String uid, String name, String type, ObjectNode json) {

    public CpObject {
        Objects.requireNonNull(uid, "uid");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(json, "json");
    }

    @Override
    public String toString() {
        return "CpObject[" + type + "]";
    }
}
