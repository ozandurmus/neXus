package com.securityexpert.nexus.ui2.service.eventtrigger;

import java.util.Map;

/**
 * The pilot measurement answer ({@code GET /api/v2/event-trigger/pilot-measurement}). {@code masked} is true when the source
 * references were projected once for the {@code aiview} persona; the privacy advice then lets {@code body} pass without a second
 * pass (a second pass would turn a token into another token), and an unmasked body never reaches that persona.
 */
public record EventIntakePilotResponse(boolean masked, Map<String, Object> body) {
}
