package com.securityexpert.nexus.ui2.service.privacy;

import com.fasterxml.jackson.annotation.JsonValue;

/**
 * One text inside an otherwise ordinary response body that its builder has already projected for the replay viewer (a
 * pseudonym, a numbered label, an opaque id). The advice writes it as it is: masking a pseudonym again could give a
 * second name. Used only in a masked body.
 */
public record AlreadyProjected(@JsonValue String value) {
}
