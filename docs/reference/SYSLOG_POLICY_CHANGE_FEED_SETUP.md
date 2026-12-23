# Sending policy and configuration change logs to Overwatch by syslog

For the firewall administrator. **Overwatch never configures a device**; every device step below is done by you, under
your own change process. The rules behind this feed are in
`../design/PO_DECISION_RECORD_2026_12_23_SYSLOG_FEED_FOUR_VENDORS.md` (DRAFT) and the 2026-12-02 record it amends.

**NOT SETTLED** marks a step or a statement that the official documentation read on 2026-12-23 does not settle. Check
it on your release before you rely on it.

Placeholders: `<OVERWATCH_ADDRESS>` is the address of the Overwatch node; `<SENDER_ADDRESS>` is the address your
device's log packets arrive from.

## Before you start

- **Send only change logs.** Overwatch drops and counts everything else, but unwanted logs use up the rate caps and
  can push a wanted change event out.
- **Plain syslog:** no encryption and no sender authentication. Keep the path inside the data centre.
- **Port 5514**, UDP or TCP. Overwatch listens on **one** transport at a time, so every source uses the same one. Use
  UDP unless you have a reason not to.
- **No address translation** between the device and Overwatch. A source is recognised by its address alone.
- A firewall and its manager are separate sources. An HA pair or cluster may send from each member's own address:
  enroll each address (**NOT SETTLED** which address each vendor uses in HA).

## In Overwatch (security_admin)

1. Set the receiver: screen "Event trigger", "Edit receiver", or
   `event-trigger-receiver transport=UDP port=5514 reason=<why>`.
2. Enroll each sender: "Enroll source", or
   `event-trigger-source-add <SOURCE_ID> <SENDER_ADDRESS> vendor=<VENDOR> reason=<why>`, where `<VENDOR>` is
   `CHECK_POINT`, `PALO_ALTO`, `PANORAMA`, `FORTIGATE`, `FORTIMANAGER` or `CISCO_ASA`.
3. Leave the kill switch OFF. Events are recorded and shown; nothing is collected because of them.

## Check Point (management / log server)

1. Create an exporter (Log Exporter guide, "Appendix A: Deployment - CLI"):

   ```
   cp_log_export add name <EXPORTER_NAME> domain-server <DOMAIN_SERVER> target-server <OVERWATCH_ADDRESS> target-port 5514 protocol udp format syslog
   ```

   `domain-server` is required on a Multi-Domain Server.
2. **NOT SETTLED:** how to export audit logs only. The guide says an exporter sends security logs, audit logs or both,
   and lists `filter-action-in`, `filter-origin-in` and `filter-blade-in`, but the pages read give no audit-only
   setting. Do not enable the exporter toward Overwatch until you have confirmed that no traffic logs leave it.
3. Apply and check: `cp_log_export restart name <EXPORTER_NAME>`, then `cp_log_export show` and
   `cp_log_export status`.

Accepted: policy install operations (7, 39, 40, 41). **NOT SETTLED:** that a real line in `format syslog` is read as
expected; confirm with one install and the source's counts.

## Palo Alto firewall

1. Device > Server Profiles > Syslog > Add: server `<OVERWATCH_ADDRESS>`, transport UDP, port 5514, format BSD (the
   default) or IETF, facility as default. Keep the default log format (no custom format).
2. Device > Log Settings > **Config**: add that server profile. Do not add it to System, Traffic, Threat or any other
   log type. **NOT SETTLED:** a filter that forwards commits only; without one, other configuration commands are sent,
   dropped and counted.
3. Commit.

The logs leave from the management interface by default. **NOT SETTLED:** the effect of service routes on the sender
address. Accepted: command `commit`. Enroll as `PALO_ALTO`.

## Panorama

1. Panorama > Server Profiles > Syslog > Add, with the same values as above.
2. Panorama > Log Settings: forward the logs Panorama itself generates, choosing the Config log only. **NOT SETTLED:**
   the documentation read describes this page but does not name the Config log type on it.
3. Commit on Panorama.

Accepted: `commit` and `commit-all`. **NOT SETTLED:** that a push appears as `commit-all`; confirm with one push.
Enroll as `PANORAMA`, separately from any firewall.

## FortiGate

1. Server (CLI reference, `config log syslogd setting`):

   ```
   config log syslogd setting
       set status enable
       set server "<OVERWATCH_ADDRESS>"
       set port 5514
       set mode udp
       set format default
   end
   ```

2. Filter (`config log syslogd filter`, and the administration guide's free-style filter page):

   ```
   config log syslogd filter
       set severity information
       set forward-traffic disable
       set local-traffic disable
       set anomaly disable
       config free-style
           edit 1
               set category event
               set filter "logid 0100044546 0100044547"
               set filter-type include
           next
       end
   end
   ```

   **NOT SETTLED:** that the include entry stops every other log. Disable every other traffic and security log switch
   your release lists under this filter, then confirm with the source's counts.

`set source-ip <SENDER_ADDRESS>` fixes the sender address if needed. **NOT SETTLED:** behaviour with several VDOMs,
and the exact line format on the wire. Enroll as `FORTIGATE`.

## FortiManager

1. Server (`config system syslog`):

   ```
   config system syslog
       edit <SERVER_NAME>
           set ip "<OVERWATCH_ADDRESS>"
           set port 5514
       next
   end
   ```

2. Send local logs (`config system locallog syslogd setting`). The default severity `notification` would **not** send
   21023, which is level Information:

   ```
   config system locallog syslogd setting
       set status enable
       set severity information
       set syslog-name <SERVER_NAME>
   end
   ```

3. `config system locallog syslogd filter` has the switches `event`, `dvm`, `dm`, `devcfg` and `devops`. **NOT
   SETTLED:** which of them carries log ids 21023, 21024 and 21015, and whether single ids can be chosen. Start with
   `event` and `dvm`, confirm with one install, and disable what is not needed.

Enroll as `FORTIMANAGER`, separately from any FortiGate.

## Cisco ASA

**Read this first.** `logging trap` sets what is sent to syslog servers. **NOT SETTLED:** whether it applies to every
configured server; assume it does. If this firewall already sends logs to another collector or SIEM, the steps below
would cut that feed down to three messages. In that case do not apply them; agree a different way with the owner of
that collector.

1. ```
   logging enable
   logging list OVERWATCH_CHANGES message 111004
   logging list OVERWATCH_CHANGES message 111005
   logging list OVERWATCH_CHANGES message 111010
   logging trap OVERWATCH_CHANGES
   logging host <INTERFACE_NAME> <OVERWATCH_ADDRESS> udp/5514
   ```

2. Save the configuration as your process requires.

Do **not** use TCP: an ASA that cannot reach a TCP syslog server blocks new connections unless
`logging permit-hostdown` is set. Do not add `format emblem`. In multiple context mode each context has its own
logging configuration (at most four servers per context). The interface named in `logging host` decides the sender
address. Enroll as `CISCO_ASA`.

## Checking a source (the pilot)

Make one change and install or commit it, then look at the source on the "Event trigger" screen:

| What you see | What it means |
|---|---|
| "Last received" has a fresh age and `ACCEPTED` counts up | The feed works. |
| "Last received" has an age but only `NOT_ALLOWLISTED` | Frames arrive, but none is a change message: check the filter. |
| `VENDOR_MISMATCH` | The source was enrolled with another vendor than the one sending. |
| `UNPARSABLE` | The line format is not the one expected: report it (do not send the line itself). |
| "none since the pod started", and the card "Refused and unenrolled traffic" counts up | The packets arrive from another address than the enrolled one (translation, another interface). |
| Nothing counts anywhere | The packets do not reach Overwatch: receiver transport and port, routing, firewall rules. |

No log line is stored; the screen shows counts, outcome words and times.
