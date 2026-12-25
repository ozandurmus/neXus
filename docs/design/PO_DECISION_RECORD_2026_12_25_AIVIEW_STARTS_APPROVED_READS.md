# PO decision record - 2026-12-25: aiview may start the approved device reads and the stored path comparison

**Status: RATIFIED - PO DECISION (chat, 2026-12-25).** It amends `PO_DECISION_RECORD_2026_11_11_AIVIEW_CONFIGURATION_AND_DISCOVERY.md`
(the list of what the aiview persona may start).

## PO answer (verbatim)

Question: "Onayladığın cihaz okumalarını senin girişin olmadan ben başlatabileyim mi?" ("May I start the device reads you
approved without your login?"). The explanation named F5, ACI, NetScaler, the Cisco switch and the Tufin path comparison,
"from my own masked session ... only the approved read commands run, nothing changes on a device".

Answer: "Evet, aç" ("Yes, open it").

## 1. Decision

The aiview persona (`role:replay_viewer`), including its machine session, may also start:

- **the F5 BIG-IP (HTTPS and SSH), Cisco ACI APIC and Citrix ADC command measurements** - `fmg_diagnostic_run`, which it
  already held; the diagnostic controller no longer refuses the masked persona for these typed job types;
- **the identity confirm and the regular read of a Cisco switch or APIC** - `generic_device_read_run`
  (`POST /api/v2/generic-device-reads/{deviceId}`);
- **the comparison of a finished Tufin run's stored results with our own path engine** - `access_path_comparison_run`
  (`POST /api/v2/access-path-reports/runs/{runId}/comparisons`); it contacts neither Tufin nor a device.

## 2. What does not change

- No device command is added. The measurement server settings still name the allowed rows, and without them nothing is sent.
- The switch's configuration text read now has its own action, `generic_device_configuration_read_run`, for
  `security_admin` only.
- The Cisco Nexus and Check Point hit-count retention measurements stay refused to aiview.
- Starting, cancelling and retiring Tufin runs stay `access_path_report_run`, never aiview.
- The view stays masked; the answer of a comparison started by aiview is the same masked projection as its read.
- Audit rows name the aiview actor as they name any other.
- aiview submissions stay job-window gated: it gets no manual-submission grant, so the business-hours acknowledgement
  does not open a closed window for it (`PO_DECISION_RECORD_2026_10_20_ADMIN_MANUAL_JOBS_AND_BUSINESS_HOURS.md`).

## 3. Enforcement

- `ActionRegistry`: `GENERIC_DEVICE_READ_RUN` and `ACCESS_PATH_COMPARISON_RUN` list `REPLAY_VIEWER`;
  `GENERIC_DEVICE_CONFIGURATION_READ_RUN` does not.
- `GateChain.isReadOnlyPost` adds the two actions for machine sessions.
- `DiagnosticController` admits the masked persona for the F5, APIC and Citrix ADC measurements only.
- `PathComparisonController` checks `access_path_comparison_run` and passes the masked flag to the answer.
- `AiviewDiagnosticReadOnlyTest` pins the exact allow-list; `MachineGateTest` pins the machine guard; the measurement,
  comparison and route authorization tests pin the rest.
