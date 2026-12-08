import type { DeviceSummary } from "../auth/adminApi";

export function extractMemberBase(hostname: string): string {
  let name = hostname.trim();
  name = name.replace(/[-._](?:0?[1-9]|active|passive|standby|pri|sec|[a-b])$/i, "");
  name = name.replace(/[-._]+$/, "");
  return name;
}

export function deriveClusterTitle(clusterRef: string, members: readonly Pick<DeviceSummary, "hostname">[]): string {
  const isRawUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(clusterRef.trim());
  if (!clusterRef.includes("|") && !isRawUuid && clusterRef.trim().length > 0) {
    return clusterRef;
  }

  const names = members
    .map((m) => m.hostname?.trim())
    .filter((h): h is string => Boolean(h && h.length > 0));

  if (names.length === 0) {
    return clusterRef;
  }

  const bases = names.map(extractMemberBase);
  if (bases.every((b) => b === bases[0]) && bases[0].length >= 3) {
    const base = bases[0];
    return base.toUpperCase().endsWith("-CLS") || base.toUpperCase().endsWith("_CLS")
      ? base
      : `${base}-CLS`;
  }

  let prefix = bases[0];
  for (let i = 1; i < bases.length; i++) {
    while (!bases[i].startsWith(prefix)) {
      prefix = prefix.slice(0, -1);
      if (!prefix) break;
    }
  }
  prefix = prefix.replace(/[-._]+$/, "").trim();

  if (prefix.length >= 3) {
    return prefix.toUpperCase().endsWith("-CLS") || prefix.toUpperCase().endsWith("_CLS")
      ? prefix
      : `${prefix}-CLS`;
  }

  if (names.length <= 2) {
    return `${names.join(" / ")}-CLS`;
  }

  return clusterRef;
}
