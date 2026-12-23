# PO Decision Record — 2026-12-23 — Citrix ADC: pin the certificate on first contact

## Status

**RATIFIED -- PO APPROVED 2026-12-23** (chat, "Evet, sabitle"). Successor amendment to
`PO_DECISION_RECORD_2026_12_23_F5_APIC_CERTIFICATE_PINNING.md`, extending its rules CP-1 to CP-4 to the vendor token
`citrix_adc` only. For that vendor it replaces answer Q4 of `PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md`
(certificates are validated against the bank CA, not trusted on first use). Every other line of both records stands.

This record approves **no request** and **no frequency**. It changes no gate row and no server setting default.

## 1. The decision

The certificate seen on the first connection to a NetScaler is stored against the endpoint (`address:port`) in the
existing `https_endpoint_cert_trust` store (CP-1). A later, different certificate stops the connection before any
request is sent, whatever the device's strict setting says, and the job ends `CERTIFICATE_CHANGED` (CP-2). Replacing a
pin is the existing audited `security_admin` acceptance (CP-3). Bank-CA validation can replace the pin later by its own
build (CP-4). No second trust mechanism.

## 2. The stated drawback

The first connection does **not** prove the device's identity. A machine in the path at that moment would have its own
certificate pinned and would receive the read account's password. The PO was told this and decided.

The order of events and its one limit are those of section 4 of the F5 / APIC record.
