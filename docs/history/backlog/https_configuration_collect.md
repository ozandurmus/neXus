# Configuration reads for HTTPS vendors, separate from backup: DefensePro getcfg text as a configuration run (Configuration screen, deviation) while backup stays backup; Infoblox grid/member configuration via WAPI reads to be measured

status: planned · target: docs/design/VENDOR_BACKUP_CONTRACTS_2026_09_22.md

## 2026-10-17 -- project JSON compacted (size budget)

Title (full): Configuration reads for HTTPS vendors, separate from backup: DefensePro getcfg text as a configuration run (Configuration screen, deviation) while backup stays backup; Infoblox grid/member configuration via WAPI reads to be measured

Target (full): docs/design/VENDOR_BACKUP_CONTRACTS_2026_09_22.md

2026-11-14 backlog truth: still open (P2, size M). Today: DefensePro and Infoblox have no configuration view or deviation check. Evidence: No radware/infoblox configuration run: only backup artefacts exist for radware; HttpsVendorExecutor inventory refuses other reads

2026-12-24 backlog truth: waits for device access. Infoblox WAPI configuration reads must be measured; the DefensePro getcfg configuration run is not built.
