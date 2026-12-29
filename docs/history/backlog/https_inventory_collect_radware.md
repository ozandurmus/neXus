# Radware Collect: https_inventory_collect for the Cyber Controller (managed device list as inventory) and DefensePro (observed facts via the controller's list); DefensePro interfaces/routes/policies need new gated REST reads -- propose to the PO

status: planned · target: docs/design/RADWARE_CYBER_CONTROLLER_BACKUP_API_GATE_ENTRIES.md

2026-09-25 ~04:05: built for the Cyber Controller -- https_inventory_collect logs in, reads alldevices (gates radware_cc_login/alldevices/logout, already SIGNED_OFF) and records the managed device names as the controller's inventory run (names only; the list's field shape is logged as names/counts, MEASURE FIRST). A DefensePro appliance is still refused with VENDOR/ROLE rules? No: it is admitted on the same capability but the executor answers 'no HTTPS inventory read for vendor radware' -> the job fails honestly until the PO approves DefensePro reads. PROPOSAL for the PO: DefensePro REST reads worth gating for inventory -- interfaces/addresses (rsIfIndexTable or /mgmt/device/byip/<ip>/config/getcfg parsed as a configuration run), software/signature versions via /monitor?prop=, policies rsIDSNewRulesTable and profiles. Each needs a gate entry (action_class read) and a measured first run; none implemented.

2026-09-25 07:24: Cyber Controller Collect real-environment validated -- login, alldevices, logout in 381 ms, 4 managed devices recorded as the controller's inventory names. Measured alldevices field names: children, deleted, deviceVersion, formFactor, highAvailabilityPriorityEnum, managementIp, name, ormId, parentOrmId, status, supportTemplate, treeType, type. Next (same gate, no new read): a DefensePro appliance's Collect takes its version, form factor, status and HA priority from the controller's list entry that names its address.

2026-09-25 ~10:55: the Cyber Controller has a name. Measured: alldevices lists only the 4 DefensePros (types {DefensePro=4}); the controller is absent from its own list. Its name now comes from the TLS certificate it presents on the login connection (first DNS SAN, else CN) -- no new request; recorded by the Collect as the device's observed hostname (31-char FQDN). Managed devices are the tree's nodes with a management address (sites and deleted entries skipped).

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Radware Collect: https_inventory_collect for the Cyber Controller (managed device list as inventory) and DefensePro (observed facts via the controller's list); DefensePro interfaces/routes/policies need new gated REST reads -- propose to the PO

Target (full): docs/design/RADWARE_CYBER_CONTROLLER_BACKUP_API_GATE_ENTRIES.md

2026-11-14 backlog truth: still open (P3, size M). Today: Controller and DefensePro basic facts work; interfaces and policies of DefensePro still unread. Evidence: Controller+DefensePro-via-list built (6ba0904e, 9f0a5299, validated 09-25); DefensePro interfaces/routes/policy reads never approved/gated

2026-12-24 backlog truth: waits for PO decision. DefensePro reads need gate approval.

2026-12-29 backlog truth audit: PARTLY. Missing: DefensePro interface, route and policy reads are not gated. On main: commits 6ba0904e14, 9f0a52999c; HttpsVendorExecutorTest. See docs/reference/BACKLOG_TRUTH_AUDIT_2026_12_29.md.
