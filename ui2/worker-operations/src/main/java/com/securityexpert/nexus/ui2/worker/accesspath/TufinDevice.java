package com.securityexpert.nexus.ui2.worker.accesspath;

/** One entry of the SecureTrack device list; {@code null} where the server gives nothing. Ids stay opaque. */
record TufinDevice(String id, String name, String vendor, String model, String virtualType, String domain, String parentId,
        String installedPolicy) {
}
