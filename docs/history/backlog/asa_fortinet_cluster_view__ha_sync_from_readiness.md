# ASA/FortiGate HA pair line shows config sync from readiness

status: planned · target: HaPairView sync from stored readiness check

Shipped: the Cisco ASA and FortiGate HA pair line (HaPairView, summary haView) now shows the configuration sync state from the latest stored readiness run: ASA check 5 and FortiGate check 4, both titled Configuration sync, read as IN_SYNC, NOT_IN_SYNC or UNKNOWN with the check's own reason code, the run's observedAt and a basis word (ASA BOTH_MEMBERS, FortiGate PRIMARY_REPORT). No new read, command, check or reason code; the role-based pair-state verdict and the failover refusal are unchanged. Automated validation only (HaPairViewTest, CpFailoverControllerTest, HaPairLineSync.test.tsx); the real-environment look at an ASA pair and a FortiGate cluster is the PO's.
