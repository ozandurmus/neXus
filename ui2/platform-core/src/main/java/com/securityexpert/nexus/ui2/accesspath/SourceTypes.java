package com.securityexpert.nexus.ui2.accesspath;

import java.util.Optional;

/**
 * The stored object type of a name a firewall's rule carries, read from the Overwatch policy collection of that firewall's
 * management domain (for example {@code access-role}, {@code host}, {@code service-tcp}). Empty: not known, never guessed
 * from the name.
 */
@FunctionalInterface
public interface SourceTypes {
    String ACCESS_ROLE = "access-role";

    SourceTypes NONE = (firewall, objectName) -> Optional.empty();

    Optional<String> typeOf(String firewall, String objectName);
}
