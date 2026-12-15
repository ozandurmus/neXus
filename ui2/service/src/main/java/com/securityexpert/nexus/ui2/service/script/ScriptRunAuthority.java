package com.securityexpert.nexus.ui2.service.script;

import java.time.Instant;

/**
 * Whether an actor holds the {@code script_run} permission now (PO 2026-12-15, Mythos M-01): {@code role:script_executor}
 * or {@code role:security_admin}, the same decision the route gate makes for a manual run. A scheduled run has no caller,
 * so {@link ScriptRunDispatchService#start} asks this for the actor who set the schedule; an answer that is not a clear
 * yes (the permission was removed, the actor is gone, the directory group set cannot be read) is a no.
 */
@FunctionalInterface
public interface ScriptRunAuthority {

    /** True only when the actor, identified by its gate actor fingerprint, is permitted to run a script at {@code now}. */
    boolean permits(String actorFingerprint, Instant now);
}
