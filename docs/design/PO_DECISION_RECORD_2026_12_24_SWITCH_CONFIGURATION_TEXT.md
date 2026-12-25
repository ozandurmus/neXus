# PO Decision Record — 2026-12-24 — Switch configuration text read and shown

## Status

**RATIFIED -- PO APPROVED 2026-12-24** (chat). Approves one more read-only literal for the one registered Cisco NX-OS
switch and the storing and showing of its answer. It amends section 6 of
`SWITCH_AND_ACI_REGULAR_READ_CONTRACT_2026_12_24.md` ("nothing raw is stored") for this text only.

## 1. The approval

The Product Owner's goal: "I also want to go into these devices I add as Generic Device and look at their configs. If
that does not work there, maybe we can do it in the topology screen we will design, like the map tab in Tufin."

Asked "should the full configuration text also be read on the registered switch with `show running-config`", with the
conditions "the command only reads, the text is stored encrypted, password and key lines are shown on no screen", the
Product Owner answered on 2026-12-24 (chat): "Evet, okunsun" (yes).

| Scope | Value |
| --- | --- |
| Literal | `show running-config` |
| Target | the one registered switch |
| Start | by hand only; no schedule |
| Class | 0 (read) |
| Not approved | a schedule, another switch, another vendor, another command; each needs its own approval |

## 2. The read

| Gate field | Value |
| --- | --- |
| Gate row | `nxos_config_c1`, scope `cisco_nxos_switch_config`, migration V445 |
| Job | `nxos_configuration_read`, its own job: a failure of it never touches the eight-command read |
| Channel | the same SSH interactive shell, pinned host key and credential reference; EXEC, no enable, no terminal setting |
| Session | one session, the literal sent once; the pager is answered with a space |
| Limits | 300 s; 32 MiB |
| Retry, frequency | none; only when a `security_admin` starts it |
| Incomplete answer | refused, timed out, session lost, over the limit or not recognisable as a configuration: the job fails and nothing stored is replaced |
| Secret-output risk | the whole answer holds secrets; section 3 |
| Safe telemetry | outcome, closed reason code, byte count, line count |

- "The one registered switch" is enforced: with more than one registered NX-OS switch, whatever its state, nothing is
  queued or sent (`APPROVAL_COVERS_ONE_SWITCH`).
- No identity command is added, because one literal is approved. The read requires an enrolled switch and its pinned
  host key.

## 3. Storage and showing

- The text is stored only in the encrypted artefact store, one artefact per version. The newest ten versions that differ
  are kept; the same text read again adds no version. The header lines NX-OS writes anew on every read do not count as a
  difference. No line of the text is in a log, a job transcript, an audit row or a table column, and no backup artefact
  is made of it.
- Every line is masked inside the service before it leaves. Secret values are replaced by a fixed mark: local users and
  their password hashes and keys, enable secrets, SNMP communities and users, TACACS+, RADIUS and LDAP keys, routing
  protocol, HSRP and VRRP keys, NTP keys, tunnel and MACsec keys. Certificate chains, private key blocks and banner
  bodies are withheld. vPC lines that name a key or password fall under the same rules.
- The rules work by command, not by the shape of a value: a line that names something of a kind that can hold a secret
  and is not understood is withheld whole. No role and no parameter returns the unmasked text. The number of withheld
  values and lines is shown.
- The masked text and the comparison of two versions are read with the right for a stored firewall configuration's text
  (`device_configuration_text_read`). aiview gets no text, only the section names with line counts, until a masking of
  names and addresses in free text exists.
- The access lists are text to read. They feed no path verdict and no policy view.

### 3.1 What the rules were checked against

On 2026-12-25 these forms were compared with search extracts of Cisco's Nexus 9000 NX-OS documents (security, SNMP, NTP,
OSPF, BGP, MACsec and password encryption guides, and the NX-API reference for HSRP): SNMP user keys, TACACS+ and RADIUS
keys, RADIUS server test credentials, NTP keys, OSPF and BGP passwords, HSRP authentication and MACsec key strings. Not
checked against a vendor document: local users, enable secrets, SNMP communities and trap hosts, LDAP, TACACS+ server
test credentials, EIGRP, IS-IS, PIM, MSDP, BFD, VRRP, vPC, tunnel keys, certificates and banners. No full command
reference was read, so the list is not proven complete: a secret on a line that names none of the trigger words would be
shown.

## 4. State

Built and automatically tested against a synthetic switch (`AUTOMATED_VALIDATED`). No read of a real switch is part of
this record; the masking rules are not yet verified against a real switch's output.
