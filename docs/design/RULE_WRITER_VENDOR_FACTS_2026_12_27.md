# Vendor API facts for a rule-writing engine

## Status

DRAFT. Research from public pages; not authority, no request rests on it.

Collected 2026-12-27 from public pages, no sign-in.

Certainty: **documented** = official vendor page. **documented (module)** = vendor-published Ansible collection or Terraform provider docs, not the API reference itself.
**documented (excerpt)** = official page seen only through a search summary; open the link before freezing it. **hint** = community or third party. **UNKNOWN** = not settled.

The Check Point API reference (sc1.checkpoint.com/documents/latest/APIs/) is script-rendered and could not be read. Every Check Point field-level fact below is therefore indirect.

Link keys: `A:x` = https://docs.ansible.com/projects/ansible/latest/collections/check_point/mgmt/cp_mgmt_x_module.html

## Table 1. Check Point

| Vendor | Question | Fact | Link | Certainty |
|---|---|---|---|---|
| CP | 1 search by IP | `show-objects` takes `type`, `filter`, `ip-only` (IP match only, no text match; IPv6 not supported; R80.10+) | A:objects_facts | documented (module) |
| CP | 1 is `ip-only` exact | No page says it is an exact match. Compare the returned address yourself | A:objects_facts | UNKNOWN |
| CP | 1 one `type` per call | Only one type can be given per call | https://community.checkpoint.com/t5/API-CLI-Discussion/Filtering-objects-using-show-objects-by-several-types/m-p/200636 | hint |
| CP | 1 paging | `limit` default 50, range 1-500; step with `offset` | https://community.checkpoint.com/t5/API-CLI-Discussion/Any-curl-command-for-pagination/td-p/161219 | hint |
| CP | 1 typed show-* (hosts, networks, ranges, services, groups, times) paging and filter | Not read per command | - | UNKNOWN |
| CP | 1 global domain in results | `domains-to-process` = CURRENT_DOMAIN or ALL_DOMAINS_ON_THIS_SERVER (R81+), only from System Domain, not with details-level full, needs ignore-warnings | A:objects_facts | documented (module) |
| CP | 1 global objects in a local domain | Visible read-only in local domains; editable only in Global Domain | https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_Multi-DomainSecurityManagement_AdminGuide/Content/Topics-MDSG/Global-Domain.htm | documented |
| CP | 1 global objects returned by default, and the field that marks them | Not found (expected `domain.domain-type`, unconfirmed) | - | UNKNOWN |
| CP | 2 `ignore-warnings` | Boolean; applies the change despite warnings (all of them) | A:host | documented (module) |
| CP | 2 `ignore-errors` | Applies despite errors, but such changes cannot be published | A:host | documented (module) |
| CP | 2 ignore one warning only | No per-warning selector found | A:host | UNKNOWN |
| CP | 2 `set-if-exists` | Updates the existing object with the same identifier, overwriting with sent fields; matches by name, not IP | https://community.checkpoint.com/t5/API-CLI-Discussion/set-if-exists-example/td-p/53637 | hint |
| CP | 2 `set-if-exists` per command | Not listed in module docs for host or service-tcp | A:service_tcp | UNKNOWN |
| CP | 2 add-host | name, ip-address (or ipv4/ipv6-address), comments, tags, groups | A:host | documented (module) |
| CP | 2 add-address-range | name, ip-address-first/last, comments, tags, groups, nat-settings | A:address_range | documented (module) |
| CP | 2 add-network | fields (subnet, mask) not read | - | UNKNOWN |
| CP | 2 add-service-tcp | name, port (single or `44-55`), source-port, protocol, match-for-any, session-timeout, use-default-session-timeout, override-default-settings, sync-connections-on-cluster, keep-connections-open-after-policy-installation, aggressive-aging, tags, groups | A:service_tcp | documented (module) |
| CP | 2 add-service-udp | port (same range form), match-for-any, accept-replies, keep-connections-open..., override-default-settings | A:service_udp | documented (module) |
| CP | 2 service defaults | Module pages give no defaults for match-for-any, accept-replies etc. Read back from an existing object | A:service_udp | UNKNOWN |
| CP | 2 match-for-any meaning | Whether this service applies when the rule service is Any and several services share port and protocol | A:service_udp | documented (module) |
| CP | 2 add-group | name, members (name or UID), ignore flags; add/remove of members on set-group not documented there | A:group | documented (module) |
| CP | 3 add-time | start-now, start, end-never, end; date `dd-MMM-yyyy`, time `HH:mm` (module prints `HH,mm`), or iso-8601 (time zone ignored), or posix ms; recurrence Daily/Weekly/Monthly; hours-ranges | A:time | documented (module) |
| CP | 3 which clock | The enforcing gateway's time zone | https://sc1.checkpoint.com/documents/R80.20/SmartConsole_OLH/EN/NZWusyHm6c__hj6NSFa-VQ2.htm | documented |
| CP | 3 end of window | Only new connections are matched; running connections continue | same | documented |
| CP | 3 time object name length | 11 characters maximum | https://github.com/CactuseSecurity/firewall-orchestrator/issues/6083 | hint |
| CP | 3 expired rules | Rule whose time objects all expired 2+ days ago is left out of install; install can fail if a whole layer is such rules | https://support.checkpoint.com/results/sk/sk155253 | documented (excerpt) |
| CP | 4 position | top, bottom, above/below a rule or section by name or UID; `layer` required | https://raw.githubusercontent.com/CheckPointSW/terraform-provider-checkpoint/master/website/docs/r/checkpoint_management_access_rule.html.markdown | documented (module) |
| CP | 4 rule fields | comments, custom-fields field-1..3, track (type, accounting, alert, per-connection, per-session), install-on, vpn, content, content-direction, action-settings, time (list) | A:access_rule | documented (module) |
| CP | 4 several time objects | Allowed; each works independently (OR), so day-and-hour limits must be in one object | https://sc1.checkpoint.com/documents/R80.20/SmartConsole_OLH/EN/NZWusyHm6c__hj6NSFa-VQ2.htm | documented |
| CP | 4 set-access-rule add/remove members | `source.add` / `destination.remove` form works | https://community.checkpoint.com/t5/API-CLI-Discussion/API-set-access-rule-Adding-removing-Source-or-destination/td-p/81145 | hint |
| CP | 4 set-access-rule new-position, time, comments | Parameter names on set not read from the reference | - | UNKNOWN |
| CP | 5 refused characters in object names | Space, tab and `+ * ( ) { } [ ] ? ! # < > = , : ; ' " \ / @ $ % ^ \| & ~` and backtick | https://support.checkpoint.com/results/sk/sk40179 | documented |
| CP | 5 reserved names | No `<text>-<reserved word>`, no SR0-SR15 prefix, no day/month/colour names, no CPM/Global/Web, many INSPECT words; list is partial | same | documented |
| CP | 5 object name maximum | 100 characters (dbedit reference, not the API) | https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_CLI_ReferenceGuide/Topics-CLIG/MDSG/dbedit.htm | documented (excerpt) |
| CP | 5 rule name and comment maximum | Not documented anywhere found | - | UNKNOWN |
| CP | 5 comment/name whitespace | Leading/trailing whitespace or line breaks in rule name or comment raise a validation error | https://support.checkpoint.com/results/sk/sk153833 | documented (excerpt) |
| CP | 5 tags | Objects (host, range, service, session) accept `tags` | A:host | documented (module) |
| CP | 5 tags on access rules | No tag parameter in the access-rule module; a community thread says not supported, with a contradictory later line (R81.20 JHF 26) | https://community.checkpoint.com/t5/API-CLI-Discussion/Tags-on-Rules-and-Sections/td-p/169017 | hint / UNKNOWN |
| CP | 6 where-used | `where-used` by name, `indirect`, `indirect-max-depth`, `domains-to-process` | A:where_used | documented (module) |
| CP | 6 delete-host etc. when used | Refusal behaviour not read | - | UNKNOWN |
| CP | 6 changes per session | Recommended 100 or fewer; more than 500 possible; not a hard limit | https://sc1.checkpoint.com/documents/R82/WebAdminGuides/EN/CP_R82_RN/Content/Topics-RN/Maximum-Supported-Items.htm | documented |
| CP | 6 session and size limits | 100 active read-write sessions per administrator per domain; 12,000 objects per group (hard); 28,000 access rules per policy (hard) | same | documented |
| CP | 6 locks | Edited objects and rules are locked to other sessions until publish or discard | https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_SecurityManagement_AdminGuide/Topics-SECMG/Session-flow-for-Administrators.htm | documented |
| CP | 6 dead session | Take over, or disconnect (keeps changes), or discard & disconnect (Manage Sessions permission); API `discard` accepts another session `uid` | same ; A:discard | documented |
| CP | 6 API idle timeout | Default 600 s; login `session-timeout` 10-3600 | https://registry.terraform.io/providers/CheckPointSW/checkpoint/latest/docs | documented (excerpt) |
| CP | 6 batch add | Rules batch (R81.10 JHF+): ignores errors and warnings, no set-if-exists/ignore flags, not idempotent; check `show-validations` before publish | https://raw.githubusercontent.com/CheckPointSW/CheckPointAnsibleMgmtCollection/master/plugins/modules/cp_mgmt_add_rules_batch.py | documented (module) |

## Table 2. Panorama / PAN-OS

| Vendor | Question | Fact | Link | Certainty |
|---|---|---|---|---|
| PAN | 7 rule xpath | `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='DG']/pre-rulebase/security/rules/entry[@name='R']` (also post-rulebase) | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000PNutCAG | documented (excerpt) |
| PAN | 7 xpaths for address, address-group, service, service-group, schedule, tag in a device group | No official page read that gives them. Take from the API browser or `debug cli on` on a real system | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/explore-the-api/use-the-cli-to-find-xml-api-syntax | UNKNOWN |
| PAN | 7 static group element | `<static><member>abc</member></static>` with `action=set` adds a member | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api | documented |
| PAN | 7 literal IPs in rules | Source/destination accept IP addresses and subnets without an object | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy/components-of-a-security-policy-rule | documented (excerpt) |
| PAN | 7 name precedence | By default the descendant device group's object wins over ancestors and Shared | https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-device-groups/manage-precedence-of-inherited-objects | documented |
| PAN | 7 reversal | Setting "Objects defined in ancestors will take higher precedence" (default off) flips it; read it before resolving names | same | documented |
| PAN | 7 local firewall clash | A firewall-local object with the same name as a pushed one fails the commit | same | documented |
| PAN | 7 full lookup algorithm across several parents | Not spelled out beyond precedence | - | UNKNOWN |
| PAN | 8 set and move | `action=set` creates the rule; `action=move&where=before\|after\|top\|bottom&dst=<rule>`; example passes a bare rule name; `edit` replaces a whole node | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api | documented |
| PAN | 8 partial set on a rule member list | `set` merges a member in address groups (documented); same for rule source/destination/service is by analogy | same | documented for groups; UNKNOWN for rules |
| PAN | 8 description, tag, schedule elements | Rule has these fields; exact XML not read | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy/components-of-a-security-policy-rule | UNKNOWN (XML) |
| PAN | 8 UUID on set | A UUID is assigned when a rule is newly created; Panorama generates it and pushes it | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/enumeration-of-rules-within-a-rulebase | documented (API timing not stated) |
| PAN | 9 schedule forms | Daily, weekly, non-recurring (start date+time, end date+time); 24 h HH:MM | https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-web-interface-help/objects/objects-schedules.html | documented |
| PAN | 9 XML/CLI date string | `YYYY/MM/DD@hh:mm-YYYY/MM/DD@hh:mm` not confirmed by any page read | - | UNKNOWN |
| PAN | 9 range across midnight | One non-recurring/daily range cannot wrap past midnight; split it | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClZOCA0 | documented (excerpt) |
| PAN | 9 clock | The firewall's system time zone (not Panorama's) | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000CmAxCAK | documented |
| PAN | 9 end of schedule | Only new sessions are affected; existing sessions are not | https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/schedules | documented (excerpt) |
| PAN | 10 address name | 63 chars, case-sensitive, unique; letters, numbers, space, hyphen, underscore; description 1023 | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-web-interface-help/objects/objects-addresses | documented (no period listed) |
| PAN | 10 service name | Same rule, 63 chars; ports comma list and ranges | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-web-interface-help/objects/objects-services | documented |
| PAN | 10 schedule name | 31 chars, same character set | https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-web-interface-help/objects/objects-schedules.html | documented |
| PAN | 10 rule name | 63 chars; unique within device group and its ancestors and descendants; description 1024 | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy/components-of-a-security-policy-rule | documented (excerpt) |
| PAN | 10 tag name | 127 chars; up to 64 tags per object | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-tags-to-group-and-visually-distinguish-objects/create-and-apply-tags | documented (excerpt) |
| PAN | 10 audit comment length | 256 chars, stated on other rule types' pages | https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-web-interface-help/policies/policies-authentication/building-blocks-of-an-authentication-policy-rule | documented (excerpt); security rule assumed only |
| PAN | 10 require description/tag/audit comment | Device > Setup > Management > Policy Rulebase Settings; off by default; applies on add or modify; comment may be forced to a regex | https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-rules/enforce-policy-rule-description-tag-and-audit-comment | documented |
| PAN | 10 audit comment via API | CLI `set audit-comment xpath <xpath> comment <text>`; XML `type=op` form not published on pages read | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA14u000000HCduCAG | UNKNOWN (XML) |
| PAN | 10 partial commit | `type=commit&action=partial` with `<commit><partial><admin><member>NAME</member></admin></partial></commit>`; may add `<shared-object>excluded</shared-object>`, `<device-and-network>excluded</device-and-network>` | https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-panorama-api/pan-os-xml-api-request-types/commit-configuration-api/commit | documented |
| PAN | 10 partial commit by device group | XML element not on that page | same | UNKNOWN |
| PAN | 10 new objects carried with the rule | Admin-scoped commit is by admin and location; dependencies left out cause validation errors. No page says referenced objects are pulled in automatically | https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-web-interface-help/panorama-web-interface/panorama-commit-operations | UNKNOWN (auto-inclusion) |
| PAN | 10 shared rulebase across admins | Committing a device group must include all admins who added, deleted or moved rules in that rulebase | same | documented (excerpt) |
| PAN | 10 push | `commit-all` `<shared-policy><device-group><entry name=.../>`; API does not include child device groups by default; `include-template`, `validate-only` | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit-all | documented |
| PAN | 11 group members | 2,500 per address group on the models checked; platform dependent; Panorama itself sets no cap | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClFvCAK | documented (excerpt) |
| PAN | 11 members per rule cell | No fixed cap; platform object limits apply | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000CljECAS | documented (excerpt) |
