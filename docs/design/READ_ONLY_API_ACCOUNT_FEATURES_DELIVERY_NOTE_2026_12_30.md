# Read-only API account: choose which features an account may read

## Status

Delivery note, 2026-12-30. Not an authority. It delivers Amendment A-2026-12-30 of `READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md`
(`FROZEN`). The API port, the product switch and every account stay as they are.

**After this ships every existing account may read nothing** until a `security_admin` chooses features for it.

## What was built

| Part | Where |
|---|---|
| The five features; each route names one | `security/ReadOnlyApiRoutes` (`Feature`, `Route.feature`) |
| Check after the route, before the query; reason `FEATURE_NOT_ALLOWED` | `apiaccount/ReadOnlyApiFilter.decide` |
| Second check, from the request attribute | `security/RouteActionGate.decideReadOnlyApi`, `security/ReadOnlyApiCaller.mayRead` |
| Stored set `api_account.allowed_features`, closed by a check | migration `V505__read_only_api_account_features.sql` |
| Administration API: field `features`, warning `NO_FEATURE`, refusal `400 FEATURE_UNKNOWN` | `apiaccount/ApiAccountService`, `ApiAccountController` |
| Screen: check boxes "What this account may read", "May read: ..." in the list | `ApiAccountsPanel.tsx` |
| Command line: `features=ipam,firewalls,other_devices,network_map,policy` for add and set | `ApiAccountsCli` |

- **V505** is one column with a default. The audit trigger and the table grants of V502 cover a new column, so the grant function is
  not replaced; the next lane that replaces it still starts from V504. The column holds words of a closed set and is audited in full.
- **In a change** a `features` field that is not sent keeps the stored set; `[]` takes everything away. The command line sends it
  only when it is named.
- **Limits come before the route** in the contract, so a request for a feature that is not chosen counts against the limits of the
  account, `/devices` also against its whole lists.

## Does an answer of one feature carry data of another?

Yes, for all but the two IPAM lists. Read from the code and from `read-only-api-fields.txt` for the 20 routes. **Nothing was cut.**

| Route | Facts that another feature also shows |
|---|---|
| **IPAM** `/api/v2/ipam/networks` | none found |
| `/api/v2/ipam/dc-networks` | none found |
| `/api/v2/ipam/dc-networks/lookup` | POLICY: the id of the policy the network is mapped to (`policy.id`). Not its name: the controller asks for the policy right, which an API account does not have. |
| **FIREWALLS** `/devices` | POLICY: name and install time of the installed policy (`policy_name`, `policy_installed_at`, `policy_read_at`) |
| `/devices/*` | POLICY: the same. **OTHER_DEVICES: with the id of a switch, router, ACI or load balancer this route answers that device's name, model, version and state too.** The list `/devices` does not name those ids. |
| `/devices/*/inventory` | NETWORK_MAP: interfaces, addresses, zones and routes, from which the map is built. IPAM: for an Infoblox manager its grid members, counts and most used networks (`grid_summary.top_networks`). For another device's id: an empty inventory. |
| `/clusters/*/inventory` | NETWORK_MAP: interfaces, addresses, zones and routes |
| **OTHER_DEVICES** `/api/v2/generic-devices` | none found |
| `/api/v2/generic-devices/*` | NETWORK_MAP: interfaces, addresses and routes, from which the map is built |
| **NETWORK_MAP** `/api/v2/topology` | FIREWALLS and OTHER_DEVICES: names of the members, HA role, interface names, addresses, zones |
| `/api/v2/topology/map` | FIREWALLS and OTHER_DEVICES: the same, and names and links of the switches and routers in the middle (`middle.devices`, `middle.other_switches`). **IPAM: the site of a unit or device is the location stored in the IPAM** (`middle.*.site`; numbered, not named, for a masked account). |
| `/api/v2/topology/exits` | FIREWALLS and OTHER_DEVICES: next-hop addresses and networks out of their routes; no device name |
| `/api/v2/topology/map/nodes/*/routes` | **FIREWALLS and OTHER_DEVICES: the stored routes of one firewall, router or load balancer context** |
| **POLICY** `/api/v2/policy/tree` | FIREWALLS: names, ids and serial numbers of the firewalls of a policy (`devices`, `policies.targets`) |
| `/api/v2/policy/policies/*` | FIREWALLS: the same (`metadata.targets`, `targetDevices`, firewall names in `hitCounts.firewalls`). Address objects hold networks and addresses that the IPAM may hold too. |
| `/api/v2/policy/policies/*/rules` | the same as the line above, for one rule |
| `/api/v2/policy/devices/*` | the same as for `/api/v2/policy/policies/*` |
| `/api/v2/policy/domains/*/objects` | addresses and networks of the objects, which the IPAM may hold too |
| `/api/v2/policy/domains/*/gateways` | FIREWALLS: names and addresses of the firewalls, interface addresses of virtual systems |
| `/api/v2/policy/objects/*` | addresses and networks of the object, which the IPAM may hold too |

**For the Product Owner to decide.** The two that go furthest: an account with only NETWORK_MAP gets the routes and interface
addresses of firewalls and other devices, and an account with only FIREWALLS can read the header of another device when it knows its
id. The first is what a map is; the second is closed since 2026-12-31 (contract, Amendment A-2026-12-31). Until he decides, choose
NETWORK_MAP only for a system that may know the devices as well.

## Tests

| What | Test |
|---|---|
| every route has the feature of the contract; one without fails | `ReadOnlyApiAllowListTest` |
| per feature its routes open, all others are answered like an unknown route; empty set; unknown word; next request; before the query | `ReadOnlyApiFeatureTest` |
| the second check in the gate, `GET` and `HEAD` | `ReadOnlyApiGateTest` |
| the same over HTTP with the running application, usage rows, key stays | `ReadOnlyApiPortTest` |
| stored, kept when not sent, audited, closed set, rights, accounts from before V505 | `ReadOnlyApiAccountStoreTest`, `AuditRedactionPolicyTest` |
| administration, screen, command line | `ApiAccountServiceTest`, `ApiAccountsPanel.test.tsx`, `ApiAccountsCliTest` |
