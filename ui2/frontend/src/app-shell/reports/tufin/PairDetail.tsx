import { Box, Stack, Typography } from "@mui/material";

import type { AccessMembers, AccessPair, AccessRule } from "../../../modules/reporting/accessPathApi";
import { StatusChip } from "../../../ui-kit/M3Widgets";
import { m3 } from "../../../theme/m3Theme";
import { noteWords, reasonWords, ruleWords, valueWords } from "./accessModel";

const FIREWALL_WORDS: Readonly<Record<string, string>> = {
  BLOCKS: "blocks", PERMITS_SPECIFIC: "permits some services", PERMITS_ALL_EXCEPT: "permits all but some services",
  PERMITS_ALL: "permits everything", UNKNOWN: "UNKNOWN",
};

const ROUTE_WORDS: Readonly<Record<string, string>> = { BLOCKED: "BLOCKED", OPEN: "OPEN", UNKNOWN: "UNKNOWN" };

/** A pair's rules, firewall by firewall in path order; with several routes each route is shown on its own. */
export function PairDetail({ pair }: { readonly pair: AccessPair }) {
  const onRoute = new Set(pair.routes.flatMap(r => r.firewalls.map(f => f.name)));
  const elsewhere = pair.rules.filter(r => !onRoute.has(r.firewall));
  return (
    <Stack spacing={2} data-pair-detail={pair.pairNo} sx={{ py: 1, minWidth: 0 }}>
      {pair.routes.length === 0 && <Typography variant="body2">
        {pair.verdict === "NO_ROUTE" ? "Tufin found no route between these addresses." : "No route is stored for this pair."}</Typography>}
      {pair.routes.map((route, index) => (
        <Box key={index} data-route={index + 1}>
          <Typography variant="subtitle2">
            {pair.routes.length > 1 ? `Route ${index + 1} of ${pair.routes.length}` : "Route"}: {ROUTE_WORDS[route.verdict] ?? route.verdict}
            {route.reason ? ` · ${reasonWords(route.reason)}` : ""}
          </Typography>
          {route.verdict === "OPEN" && <Typography variant="body2">
            {(route.commonServices ?? []).length > 0 ? `Services that pass every firewall: ${(route.commonServices ?? []).join(", ")}` : "No common service was read"}
            {route.commonServicesComplete === false ? " (some definitions not read)" : ""}
          </Typography>}
          <Stack spacing={1} sx={{ mt: 1 }}>
            {route.firewalls.map((firewall, at) => (
              <Box key={`${firewall.name}-${at}`} data-firewall={firewall.name} sx={{ borderLeft: `3px solid ${m3.outlineVar}`, pl: 1.5 }}>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {at + 1}. {firewall.name}{firewall.vendor ? ` (${firewall.vendor})` : ""}: {FIREWALL_WORDS[firewall.verdict] ?? firewall.verdict}
                  {firewall.unknownReason ? ` · ${reasonWords(firewall.unknownReason)}` : ""}
                  {firewall.mandatory ? "" : " · not on every branch of this route"}
                </Typography>
                <RuleList rules={pair.rules.filter(r => r.firewall === firewall.name)} />
              </Box>
            ))}
          </Stack>
        </Box>
      ))}
      {elsewhere.length > 0 && <Box>
        <Typography variant="subtitle2">Rules of firewalls outside the listed routes</Typography>
        <RuleList rules={elsewhere} named />
      </Box>}
      {pair.excludedUserRules > 0 && <Typography variant="caption">Excluded user rules on this pair: {pair.excludedUserRules}</Typography>}
    </Stack>
  );
}

function RuleList({ rules, named = false }: { readonly rules: readonly AccessRule[]; readonly named?: boolean }) {
  if (rules.length === 0) return <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No rule was returned for this firewall.</Typography>;
  return (
    <Stack spacing={1} sx={{ mt: 0.5 }}>
      {rules.map(rule => (
        <Box key={rule.order} data-rule-role={rule.role}
          sx={{ p: 1, border: `1px solid ${rule.role === "BLOCKING" ? m3.error : m3.outlineVar}`, borderRadius: 1, bgcolor: m3.scLowest, minWidth: 0 }}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <StatusChip dense tone={rule.role === "BLOCKING" ? "bad" : "neutral"} label={rule.role} />
            <Typography variant="body2" sx={{ fontWeight: 600, overflowWrap: "anywhere" }}>
              {named ? `${rule.firewall}: ` : ""}{ruleWords(rule)} · {rule.action ?? "action UNKNOWN"}
            </Typography>
            <Typography variant="caption">{noteWords(rule.note)}</Typography>
          </Stack>
          <Typography variant="caption" display="block" sx={{ overflowWrap: "anywhere" }}>
            Rule uid {rule.uid || "not read"} · Tufin id {rule.tufinRuleId || "not read"}{rule.listName ? ` · List ${rule.listName}` : ""}
          </Typography>
          <Box component="dl" sx={{ m: 0, mt: 0.5, display: "grid", gridTemplateColumns: "max-content minmax(0, 1fr)", columnGap: 1.5 }}>
            <Term name="Sources" value={valueWords(rule.sources, rule.sourceNegated)} />
            <Term name="Destinations" value={valueWords(rule.destinations, rule.destinationNegated)} />
            <Term name="Services" value={valueWords(rule.services, rule.serviceNegated)} />
            {rule.applications.length > 0 && <Term name="Applications" value={valueWords(rule.applications, false)} />}
          </Box>
          {rule.detailUnreadable && <Typography variant="caption" display="block">The rule detail was not fully read: {reasonWords(rule.detailUnreadable)}.</Typography>}
          {rule.sourceTypeNotVerified && <Typography variant="caption" display="block">The source type of this rule is not verified.</Typography>}
          <Members label="source" members={rule.sourceMembers} />
          <Members label="destination" members={rule.destinationMembers} />
          <Members label="service" members={rule.serviceMembers} />
        </Box>
      ))}
    </Stack>
  );
}

function Term({ name, value }: { readonly name: string; readonly value: string }) {
  return (
    <>
      <Typography component="dt" variant="caption" sx={{ color: m3.onSurfaceVar }}>{name}</Typography>
      <Typography component="dd" variant="body2" sx={{ m: 0, overflowWrap: "anywhere" }}>{value}</Typography>
    </>
  );
}

/** The members of a rule's objects, closed until asked for. A cut list says how many more there are. */
function Members({ label, members }: { readonly label: string; readonly members: AccessMembers | null }) {
  if (!members || members.total === 0) return null;
  const more = members.total - members.members.length;
  return (
    <Box component="details" data-members={label} sx={{ mt: 0.5 }}>
      <Box component="summary" sx={{ cursor: "pointer", fontSize: 12 }}>Group members, {label} ({members.total})</Box>
      <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
        {members.members.map((m, index) => (
          <Typography component="li" variant="caption" key={index} sx={{ overflowWrap: "anywhere" }}>
            {m.path.length > 0 ? `${m.path.join(" > ")} > ` : m.group ? `${m.group} > ` : ""}{m.member}: {m.value ?? "not read"}
          </Typography>
        ))}
        {more > 0 && <Typography component="li" variant="caption">+{more} more</Typography>}
      </Box>
    </Box>
  );
}
