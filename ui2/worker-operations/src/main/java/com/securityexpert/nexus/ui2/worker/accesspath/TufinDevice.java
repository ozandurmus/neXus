package com.securityexpert.nexus.ui2.worker.accesspath;

/**
 * One entry of the SecureTrack device list; {@code null} where the server gives nothing. Ids stay opaque.
 *
 * @param address the management address the list carries; compared with Overwatch's own, and stored and shown only in the
 *        result of a device list run, masked for aiview (PO 2026-12-25)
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
