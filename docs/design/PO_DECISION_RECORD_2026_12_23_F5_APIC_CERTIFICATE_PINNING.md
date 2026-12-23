# PO Decision Record — 2026-12-23 — F5 BIG-IP and Cisco APIC: pin the certificate on first contact

## Status

**RATIFIED -- PO APPROVED 2026-12-23** (chat, "Evet, sabitle"). Successor amendment to
`PO_DECISION_RECORD_2026_11_14_TOPOLOGY_SOURCES.md` answer Q4 (certificates are validated against the bank CA, not
trusted on first use), confined to the two vendor tokens `f5_bigip` and `cisco_apic`. Every other line of that record,
and Q4 for Citrix ADC, stands.

This record approves **no request** and **no frequency**. It changes no gate row and no server setting default.

## 1. Why

The bank CA certificate that Q4 depends on has not been provided, so both measurement jobs were refused before any
contact.

## 2. The decision

- **CP-1. The certificate seen on the first connection is stored** against the endpoint (`address:port`), in the
  existing `https_endpoint_cert_trust` store that the other HTTPS appliances use
  (`PO_DECISION_RECORD_2026_09_30_HTTPS_APPLIANCE_CERTIFICATE_PINNING.md`). No second trust mechanism.
- **CP-2. A later, different certificate stops the connection** before any request is sent. For these two vendors this
  holds whatever the device's strict setting says; the "warn and proceed" default of the 2026-09-30 record does not
  apply to them. The job ends `CERTIFICATE_CHANGED`.
- **CP-3. Replacing a pin is an explicit, audited `security_admin` action**: the existing acceptance of the pending
  certificate (`POST /devices/{deviceId}/https-certificate/accept`).
- **CP-4. Bank-CA validation can replace this later** by its own build; the pin is not the end state.

## 3. The stated drawback

The first connection does **not** prove the device's identity. A machine in the path at that moment would have its own
certificate pinned and would receive the read account's password. The PO was told this and decided.

## 4. What happens, in order

1. The worker reads the credential from the store into memory.
2. TLS handshake. When the server's certificate arrives, its fingerprint is written (first contact) or compared (later
   contacts), and the write is committed, before the handshake can finish.
3. Only after a finished handshake is the login request, with the password, written to the connection.

One limit: the fingerprint is written when the certificate message is read, before the server has proven that it holds
the key. A first handshake that fails after that message can leave a pin behind; the next, different certificate then
waits for the CP-3 acceptance.
