import { describe, expect, it } from "vitest";

import { filterProjection, projectAsa, projectCheckPoint, projectCluster, projectFortiGate, projectPaloAlto, projectProxySg } from "../src/product-modules/inventory/configurationProjection";

describe("FortiGate projection", () => {
  it("closes a final VDOM with one end and restores global context", () => {
    const text = `config vdom\nedit root\nnext\nend\nconfig global\nconfig system global\nset timezone 04\nend\nend\nconfig vdom\nedit root\nconfig system settings\nset opmode nat\nend\nconfig router bgp\nset as 65001\nend\nend\nconfig system dns\nset primary 192.0.2.53\nend\n`;
    const rows = projectFortiGate(text).sections.flatMap((section) => section.rows);
    expect(rows.find((row) => row.setting === "Settings › Opmode")?.context).toBe("root");
    expect(rows.find((row) => row.setting === "BGP › As")?.context).toBe("root");
    expect(rows.find((row) => row.setting === "DNS › Primary")?.context).toBeNull();
  });

  it("groups approved sections and hides excluded blocks from older runs", () => {
    const text = `config global
config system global
set hostname FW-TANGO-04
end
config log syslogd setting
set server 192.0.2.10
end
config firewall policy
set name invented
end
end
config vdom
edit root
config system interface
edit port1
set ip 192.0.2.1 255.255.255.0
next
end
config user ldap
set server 192.0.2.20
end
config firewall address
set comment "first
end
config system dns
second"
end
next
end
`;
    const p = projectFortiGate(text);
    expect(p.sections.map((s) => s.label)).toEqual(["System", "Authentication", "Logging", "Interfaces"]);
    expect(p.sections.find((s) => s.label === "Logging")?.rows[0]).toMatchObject({ setting: "Syslogd Setting › Server", value: "192.0.2.10" });
    expect(p.sections.find((s) => s.label === "Interfaces")?.rows[0]).toMatchObject({ context: "root", setting: "Interface › port1 › IP" });
    expect(p.settingCount).toBe(4);
    expect(p.sections.flatMap((s) => s.rows).some((r) => r.value.includes("invented") || r.value.includes("second"))).toBe(false);
  });
});

describe("ProxySG projection", () => {
  it("groups BEGIN blocks and withheld values", () => {
    const p = projectProxySg("!- BEGIN network\ninterface 192.0.2.1\npassword [withheld]\n!- END network\n!- BEGIN policy\nallow 192.0.2.0/24\n!- END policy\n");
    expect(p.vendor).toBe("bluecoat");
    expect(p.sections.map((s) => s.label)).toEqual(["Network", "Policy"]);
    expect(p.sections[0].rows[1]).toMatchObject({ value: "[withheld]", context: "single" });
    expect(p.withheldCount).toBe(1);
    expect(p.settingCount).toBe(3);
  });

  it("falls back to top-level keywords", () => {
    const p = projectProxySg("interface 192.0.2.1\n address 192.0.2.2\npolicy allow\n");
    expect(p.sections.map((s) => s.label)).toEqual(["Interface", "Policy"]);
  });
});

describe("Cisco ASA projection", () => {
  it("groups allowed families and filters older policy blocks with their children", () => {
    const p = projectAsa(`ASA Version 9.22\ninterface GigabitEthernet0/0\n nameif outside\n ip address 192.0.2.1 255.255.255.0\nobject network WEB\n host 192.0.2.10\naccess-list OUTSIDE permit ip any any\nusername [withheld]\n`);
    expect(p.vendor).toBe("cisco_asa");
    expect(p.sections.find((s) => s.label === "Interfaces")?.rows[0]).toMatchObject({
      setting: "interface GigabitEthernet0/0 › nameif outside", value: "nameif outside", context: "single",
    });
    expect(p.sections.map((s) => s.label)).toEqual(["System", "Management access", "Interfaces"]);
    expect(p.withheldCount).toBe(1);
    expect(p.settingCount).toBe(4);
  });

  it("skips ASA comment and marker lines", () => {
    const p = projectAsa(": Saved\ninterface GigabitEthernet0/0\n nameif outside\n: end\n");
    expect(p.sections.map((section) => section.label)).toEqual(["Interfaces"]);
    expect(p.sections.some((section) => section.label === ":")).toBe(false);
  });

  it("keeps all curated groups, negative commands, and masked children", () => {
    const p = projectAsa(`ASA Version 9.22\ndns domain-lookup outside\nntp server 192.0.2.54\nno http server enable\n username [withheld]\nsnmp-server community [withheld]\nno logging timestamp\nno failover\ninterface GigabitEthernet0/0\n nameif outside\nroute outside 0.0.0.0 0.0.0.0 192.0.2.254\nobject-group network INVENTED\n secret [withheld]\ncrypto map INVENTED\n certificate [withheld]\n`);
    expect(p.sections.map((s) => s.label)).toEqual(["System", "DNS", "NTP", "Management access", "SNMP", "Logging", "Failover", "Interfaces", "Routing"]);
    expect(p.sections.find((s) => s.label === "Management access")?.rows[0].setting).toContain("username [withheld]");
    expect(p.withheldCount).toBe(2);
    expect(p.settingCount).toBe(9);
  });
});

const CP_A = `# SecurityExpert Check Point Gaia configuration evidence (redacted)
# secret-bearing-lines-withheld=2
set hostname FW-TANGO-01
set domainname example.test
set timezone Europe / Istanbul
set dns primary 192.0.2.53
set dns secondary 192.0.2.54
# [SECURITYEXPERT SECRET-BEARING CONFIGURATION LINE WITHHELD]
set ntp active on
set ntp server primary 192.0.2.10 version 4
set ntp server secondary 192.0.2.11 version 4
set inactivity-timeout 720
set management interface Mgmt
set password-controls min-password-length 14
set message banner on
set syslog filename /var/log/messages
set cluster member mvc off
set interface eth1-01 state on
set interface eth1-01 ipv4-address 192.0.2.1 mask-length 28
set static-route default nexthop gateway address 192.0.2.254 on
set snmp agent on
set aaa tacacs-servers state off
set user admin shell /bin/bash
set lcd screensaver mode model
`;

const CP_B = CP_A.replace("FW-TANGO-01", "FW-TANGO-02").replace("192.0.2.1 mask-length 28", "192.0.2.2 mask-length 28")
  .replace("set ntp server secondary 192.0.2.11 version 4", "set ntp server secondary 192.0.2.99 version 4");

describe("Check Point projection", () => {
  it("files every set line under its section with a readable setting and the value, and counts withheld lines", () => {
    const p = projectCheckPoint(CP_A);
    const labels = p.sections.map((s) => s.label);
    expect(labels).toEqual(["System", "DNS", "NTP", "Management", "Password Policy", "Login Banner", "Logging",
      "High Availability", "Interfaces", "Routing", "SNMP", "AAA", "Users", "Other Gaia Configuration"]);
    const dns = p.sections.find((s) => s.label === "DNS")!.rows.map((r) => [r.setting, r.value]);
    expect(dns).toEqual([["Primary DNS", "192.0.2.53"], ["Secondary DNS", "192.0.2.54"]]);
    const ntp = p.sections.find((s) => s.label === "NTP")!.rows.map((r) => [r.setting, r.value]);
    expect(ntp).toEqual([["NTP · Active", "on"], ["Primary NTP Server", "192.0.2.10 version 4"], ["Secondary NTP Server", "192.0.2.11 version 4"]]);
    const iface = p.sections.find((s) => s.label === "Interfaces")!.rows;
    expect(iface[1]).toMatchObject({ setting: "Interface eth1-01 · IPv4 Address", value: "192.0.2.1 mask-length 28", origin: "MEMBER" });
    expect(p.sections.find((s) => s.label === "System")!.rows[0]).toMatchObject({ setting: "Hostname", origin: "MEMBER" });
    expect(p.withheldCount).toBe(2);
    expect(p.settingCount).toBe(21);
    expect(p.snapshot.map((t) => t.label)).toEqual(["Hostname", "Domain", "Timezone", "Primary DNS", "Secondary DNS", "Primary NTP Server", "Secondary NTP Server", "Management Interface", "Cluster Member"]);
  });

  it("a cluster view marks a real difference DIFF and a member-specific difference as expected", () => {
    const c = projectCluster([{ id: "m1", projection: projectCheckPoint(CP_A) }, { id: "m2", projection: projectCheckPoint(CP_B) }]);
    const ntp = c.sections.find((s) => s.label === "NTP")!.rows.find((r) => r.setting === "Secondary NTP Server")!;
    expect(ntp.diff).toBe(true);
    expect(ntp.values).toEqual({ m1: "192.0.2.11 version 4", m2: "192.0.2.99 version 4" });
    const host = c.sections.find((s) => s.label === "System")!.rows.find((r) => r.setting === "Hostname")!;
    expect(host.diff).toBe(false);
    expect(host.memberSpecific).toBe(true);
    const ip = c.sections.find((s) => s.label === "Interfaces")!.rows.find((r) => r.setting === "Interface eth1-01 · IPv4 Address")!;
    expect(ip.diff).toBe(false);
    expect(c.diffCount).toBe(1);
  });

  it("interface physical settings are member-specific: shown as an expected difference, never counted (PO 2026-09-23)", () => {
    const phys = (speed: string, mtu: string) => `set hostname FW-TANGO-01
set interface eth1-03 auto-negotiation ${speed === "auto" ? "on" : "off"}
set interface eth1-03 link-speed ${speed}
set interface eth1-03 mtu ${mtu}
set interface eth1-03 rx-ringsize 1024
set interface eth1-03 state on
`;
    const c = projectCluster([{ id: "m1", projection: projectCheckPoint(phys("auto", "1500")) }, { id: "m2", projection: projectCheckPoint(phys("1000M/full", "9000")) }]);
    const rows = c.sections.find((s) => s.label === "Interfaces")!.rows;
    for (const setting of ["Interface eth1-03 · Auto Negotiation", "Interface eth1-03 · Link Speed", "Interface eth1-03 · MTU"]) {
      const r = rows.find((x) => x.setting === setting)!;
      expect(r.memberSpecific).toBe(true);
      expect(r.memberDiff).toBe(true);
      expect(r.diff).toBe(false);
    }
    expect(rows.find((x) => x.setting === "Interface eth1-03 · Rx Ringsize")!.memberDiff).toBe(false);
    expect(rows.find((x) => x.setting === "Interface eth1-03 · State")!.memberSpecific).toBe(false);
    expect(c.diffCount).toBe(0);
    expect(c.memberDiffCount).toBe(3);
  });

  it("a member-specific setting present on one member only is a real DIFF (PO 2026-09-23)", () => {
    const a = projectCheckPoint("set hostname FW-TANGO-01\nset interface bond1 mtu 1500\n");
    const b = projectCheckPoint("set hostname FW-TANGO-02\n");
    const c = projectCluster([{ id: "m1", projection: a }, { id: "m2", projection: b }]);
    const mtu = c.sections.find((s) => s.label === "Interfaces")!.rows.find((r) => r.setting === "Interface bond1 · MTU")!;
    expect(mtu.diff).toBe(true);
    expect(mtu.memberDiff).toBe(false);
    expect(c.diffCount).toBe(1);
    expect(c.memberDiffCount).toBe(1); // the hostname
  });

  it("filters by setting, value or section", () => {
    const p = projectCheckPoint(CP_A);
    expect(filterProjection(p.sections, "ntp").map((s) => s.label)).toEqual(["NTP"]);
    expect(filterProjection(p.sections, "192.0.2.53")[0].rows[0].setting).toBe("Primary DNS");
  });
});

describe("Palo Alto projection", () => {
  const XML = `<response status="success"><result><config>
    <devices><entry name="localhost.localdomain">
      <deviceconfig><system>
        <hostname>FW-TANGO-01</hostname><timezone>Europe/Istanbul</timezone>
        <dns-setting><servers><primary>192.0.2.53</primary><secondary>192.0.2.54</secondary></servers></dns-setting>
        <ntp-servers><primary-ntp-server><ntp-server-address>192.0.2.10</ntp-server-address></primary-ntp-server></ntp-servers>
        <permitted-ip><entry name="192.0.2.0/24"/></permitted-ip>
      </system>
      <high-availability><enabled>yes</enabled><group><group-id>20</group-id></group></high-availability>
      </deviceconfig>
      <network><interface><ethernet><entry name="ethernet1/1"><layer3/></entry><entry name="ethernet1/2"><layer3/></entry></ethernet></interface>
        <virtual-router><entry name="default"/></virtual-router></network>
      <vsys><entry name="vsys1"><zone><entry name="trust"/><entry name="untrust"/></zone></entry></vsys>
    </entry></devices>
    <mgt-config><users><entry name="admin"><phash>[REDACTED]</phash><permissions><role-based><superuser>yes</superuser></role-based></permissions></entry></users></mgt-config>
  </config></result></response>`;

  it("flattens leaves into sections, redacts secrets as withheld, and counts network objects", () => {
    const p = projectPaloAlto(XML);
    const byLabel = Object.fromEntries(p.sections.map((s) => [s.label, s.rows.map((r) => [r.setting, r.value])]));
    expect(byLabel["DNS"]).toEqual([["Primary DNS", "192.0.2.53"], ["Secondary DNS", "192.0.2.54"]]);
    expect(byLabel["NTP"][0]).toEqual(["Primary NTP Server", "192.0.2.10"]);
    expect(byLabel["High Availability"]).toEqual([["High Availability · Enabled", "yes"], ["High Availability · Group · Group ID", "20"]]);
    expect(byLabel["Network Configuration"]).toEqual([["VSYS", "1"], ["Virtual Routers", "1"], ["Zones", "2"], ["Interfaces", "2"]]);
    expect(byLabel["Users"]).toEqual([["Permissions · Role Based · Superuser · admin", "yes"]]);
    expect(p.withheldCount).toBe(1);
    expect(p.snapshot.find((t) => t.label === "Hostname")?.value).toBe("FW-TANGO-01");
    expect(p.snapshot.find((t) => t.label === "Group ID")?.value).toBe("20");
  });
});

describe("Palo Alto cluster member-specific settings", () => {
  const member = (host: string, ip: string, ha1: string, ntp: string) => `<response status="success"><result><config>
    <devices><entry name="localhost.localdomain">
      <deviceconfig><system><hostname>${host}</hostname><ip-address>${ip}</ip-address>
        <ntp-servers><primary-ntp-server><ntp-server-address>${ntp}</ntp-server-address></primary-ntp-server></ntp-servers></system>
      <high-availability><enabled>yes</enabled><interface><ha1><ip-address>${ha1}</ip-address><port>ha1-a</port></ha1></interface></high-availability>
      </deviceconfig>
    </entry></devices></config></result></response>`;

  it("marks hostname, management address and HA link address MEMBER, and a real difference DIFF", () => {
    const a = projectPaloAlto(member("FW-ZULU-05-M1", "192.0.2.10", "192.0.2.101", "192.0.2.53"));
    const b = projectPaloAlto(member("FW-ZULU-05-M2", "192.0.2.11", "192.0.2.102", "192.0.2.54"));
    const c = projectCluster([{ id: "m1", projection: a }, { id: "m2", projection: b }]);
    const rows = c.sections.flatMap((s) => s.rows);
    expect(rows.find((r) => r.setting.endsWith("Hostname"))?.memberSpecific).toBe(true);
    expect(rows.find((r) => r.setting === "System · IP Address")?.memberSpecific).toBe(true);
    expect(rows.find((r) => r.setting === "Interface · Ha1 · IP Address")?.memberSpecific).toBe(true);
    expect(rows.find((r) => r.setting === "Primary NTP Server")?.diff).toBe(true);
    expect(c.diffCount).toBe(1);
  });
});

describe("projectAsa member-specific and withheld lines", () => {
  it("treats the failover unit role as member-specific and withholds SNMPv3 user keys", () => {
    const p = projectAsa("failover lan unit primary\nsnmp-server user INVENTED grp v3 engineID 8000 encrypted auth sha 7c:b0 priv aes 128 8d:26\n: end\n");
    const rows = p.sections.flatMap((s) => s.rows);
    expect(rows.find((r) => r.setting === "failover lan unit")).toMatchObject({ value: "primary", origin: "MEMBER" });
    expect(JSON.stringify(p)).not.toContain("7c:b0");
    expect(p.withheldCount).toBe(1);
  });
});

describe("projectFortiGate interfaces", () => {
  it("lists only the operator fields of each interface", () => {
    const p = projectFortiGate("config system interface\nedit \"port1\"\nset vdom \"root\"\nset ip 192.0.2.1 255.255.255.0\nset dhcp-relay-service disable\nconfig ipv6\nset ip6-mode static\nend\nnext\nend\n");
    const settings = p.sections.flatMap((s) => s.rows).map((r) => r.setting);
    expect(settings).toHaveLength(2); // vdom and ip; dhcp-relay-service and the nested ipv6 block are not listed
    expect(settings.some((x) => /dhcp|ip6/i.test(x))).toBe(false);
  });
});
