package com.securityexpert.nexus.ui2.service.device;

import java.util.Map;
import java.util.Objects;

/**
 * A Generic Devices body that projected itself: {@code masked} says the names are pseudonyms. The masking advice passes it
 * through (masking a pseudonym twice gives another one, and the mail names the device with the first), and never lets an
 * unmasked one reach the replay viewer.
 */
public record GenericDeviceResponse(boolean masked, Map<String, Object> body) {

    public GenericDeviceResponse {
        Objects.requireNonNull(body, "body");
    }
}
