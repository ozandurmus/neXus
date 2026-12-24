package com.securityexpert.nexus.ui2.worker.accesspath;

/**
 * One entry of the SecureTrack device list; {@code null} where the server gives nothing. Ids stay opaque.
 *
 * @param address the management address the list carries; compared with Overwatch's own, never stored or shown
 */
record TufinDevice(String id, String name, String vendor, String model, String virtualType, String domain, String parentId,
        String installedPolicy, String address) {

    TufinDevice {
        address = address == null || address.isBlank() ? null : address.strip();
    }

    @Override
    public String toString() {
        return "TufinDevice[id=" + id + "]";
    }
}
