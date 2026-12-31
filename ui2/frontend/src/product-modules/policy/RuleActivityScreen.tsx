import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Box, Button, IconButton, TextField, ToggleButton, ToggleButtonGroup, Tooltip, Typography } from "@mui/material";

import { getRuleActivityList, type RuleActivityList, type RuleActivityPolicy, type RuleActivityRule } from "../../auth/ruleActivityApi";
import { navigateTo, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { DetailDrawer } from "../../ui-kit/DetailDrawer";
import { Icon } from "../../ui-kit/Icon";
import { plural } from "../../ui-kit/plural";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { Timestamp } from "../../ui-kit/Timestamp";
import { m3 } from "../../theme/m3Theme";
import { policyFailureText } from "./PolicyRuleViewer";
import { RuleAccesses, ruleKey, useRuleAccesses } from "./RuleActivityAccesses";
import { TypedInstallDialog, readTypedInstalls, typedInstallValues, writeTypedInstalls } from "./RuleActivityTypedInstall";

const PAGE = 50;
const MIN_TEXT = 2;
const LAST_COMMIT_WORDS = "This is the last commit on the firewall.";

type Show = "all" | "enabled" | "disabled";
type Use = "all" | RuleActivityRule["usage"];

const USAGE_WORDS: Record<RuleActivityRule["usage"], string> = { USED: "Used", NO_HIT_SEEN: "No hit seen", UNKNOWN: "Unknown" };

/** The server's UID test: the first 8 hex digits and the dash, up to a full UID. */
const foundByUid = (rule: RuleActivityRule, typed: string) => {
  const wanted = typed.toLowerCase();
  return /^[0-9a-f]{8}-[0-9a-f-]*$/.test(wanted) && Boolean(rule.uid?.toLowerCase().startsWith(wanted));
};

const inState = (rule: RuleActivityRule, show: Show) => show === "all" || rule.enabled === (show === "enabled");
const inUse = (rule: RuleActivityRule, use: Use) => use === "all" || rule.usage === use;

/** One character to one character, so a place found in the folded comment is the same place in the comment. */
const fold = (text: string) => Array.from({ length: text.length }, (_, index) => {
  const letter = text[index];
  const plain = "ıİIi".includes(letter) ? "i" : "şŞ".includes(letter) ? "s" : "ğĞ".includes(letter) ? "g"
    : "üÜ".includes(letter) ? "u" : "öÖ".includes(letter) ? "o" : "çÇ".includes(letter) ? "c" : letter.toLowerCase();
  return plain.length === 1 ? plain : letter;
}).join("");

function Marked({ text, typed }: { readonly text: string; readonly typed: string }) {
  const haystack = fold(text), needle = fold(typed);
  const parts: ReactNode[] = [];
  let done = 0;
  for (let at = needle ? haystack.indexOf(needle) : -1; at >= 0; at = haystack.indexOf(needle, done)) {
    parts.push(text.slice(done, at), <Box component="mark" key={at} sx={{ bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer }}>{text.slice(at, at + needle.length)}</Box>);
    done = at + needle.length;
  }
  parts.push(text.slice(done));
  return <>{parts}</>;
}

function InstallTime({ policy, held, onType }: { readonly policy: RuleActivityPolicy; readonly held: boolean; readonly onType: () => void }) {
  const { lastInstall, basis, crossChecked, warning, typed } = policy.install;
  // A typed time says so in words beside it; the warning sign is for what was read.
  const warned = !typed && !crossChecked && Boolean(warning);
  const note = [warned ? warning : "", basis === "LAST_COMMIT" ? LAST_COMMIT_WORDS : ""].filter(Boolean).join(" ");
  return <>
    <Box sx={{ display: "flex", alignItems: "flex-start", gap: 0.5 }}>
      <Timestamp at={lastInstall} stacked />
      {note && <Tooltip title={note}>
        <IconButton size="small" aria-label={note} data-install-note={warned ? "warning" : "info"} onClick={event => event.stopPropagation()}
          sx={{ p: 0.25, color: warned ? m3.error : m3.onSurfaceVar }}>
          <Icon name={warned ? "warning" : "info"} size={16} />
        </IconButton>
      </Tooltip>}
    </Box>
    {typed && <Box sx={{ color: m3.onSurfaceVar }}>Typed in by hand</Box>}
    <Button size="small" onClick={event => { event.stopPropagation(); onType(); }} sx={{ textTransform: "none", p: 0, minWidth: 0 }}>
      {held ? "Change install time" : "Set install time"}
    </Button>
  </>;
}

const ruleTitle = (rule: RuleActivityRule) => [rule.number, rule.name].filter(part => part !== null && part !== "").join(" · ") || "Unnamed rule";

/**
 * Rule activity, under Policy: every rule of the stored policies whose comment contains a text or whose UID starts with
 * it, the last install of its policy, whether it was used since, and, for one rule, the accesses that passed on it. The text is in the address.
 */
export function RuleActivityScreen() {
  const [text, setText] = useState(() => (urlParam("text") ?? "").trim());
  const [typed, setTyped] = useState(text);
  const [again, setAgain] = useState(0);
  const [list, setList] = useState<RuleActivityList | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);
  const [show, setShow] = useState<Show>("all");
  const [use, setUse] = useState<Use>("all");
  const [offset, setOffset] = useState(0);
  const { view, open, close, askAgain, cancel } = useRuleAccesses();
  const [initialTimes] = useState(readTypedInstalls);
  const times = useRef(initialTimes);
  const [typing, setTyping] = useState<RuleActivityPolicy | null>(null);
  // The list asked again after a typed time keeps the chosen groups and the page.
  const keep = useRef(false);

  useUrlParamSync("text", value => { const next = (value ?? "").trim(); setText(next); setTyped(next); });

  useEffect(() => {
    let current = true;
    setList(null); setFailure(null);
    if (!keep.current) { setOffset(0); setShow("all"); setUse("all"); }
    keep.current = false;
    if (text.length < MIN_TEXT) { setLoading(false); return; }
    setLoading(true);
    getRuleActivityList(text, typedInstallValues(times.current))
      .then(result => { if (current) setList(result); })
      .catch(error => { if (current) setFailure(error); })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [text, again]);

  const search = (event: FormEvent) => {
    event.preventDefault();
    const next = typed.trim();
    if (next.length < MIN_TEXT) return;
    if (next === text) setAgain(count => count + 1);
    else {
      setText(next);
      writeUrlParams({ text: next }, "push");
    }
  };

  const holdTimes = (next: Record<string, string>) => {
    times.current = next;
    writeTypedInstalls(next);
    setTyping(null);
    setAgain(count => count + 1);
  };
  const typeTime = (policy: string, at?: string) => {
    const { [policy]: _before, ...others } = times.current;
    keep.current = true;
    holdTimes(at ? { ...others, [policy]: at } : others);
  };

  const policies = useMemo(() => new Map((list?.policies ?? []).map(policy => [policy.policyId, policy])), [list]);
  const rules = list?.rules ?? [];
  // Each group counts over what the other group lets through, so a button's number is the rows a click on it shows.
  const ofUse = rules.filter(rule => inUse(rule, use));
  const ofState = rules.filter(rule => inState(rule, show));
  const shown = ofState.filter(rule => inUse(rule, use));
  const listed = [...new Set(shown.map(rule => rule.policyId))];
  const unchecked = listed.filter(id => { const install = policies.get(id)?.install; return install && !install.typed && !install.crossChecked && install.warning; }).length;

  const openRule = (rule: RuleActivityRule) => {
    const policy = policies.get(rule.policyId);
    if (policy) void open({ rule, policy });
  };

  const columns: ReadonlyArray<DataColumn<RuleActivityRule>> = [
    { key: "policy", header: "Policy", width: 160, wrap: true, render: rule => {
      const policy = policies.get(rule.policyId);
      return <>{policy?.name ?? rule.policyId}{policy?.containerName && <Box component="span" sx={{ display: "block", color: m3.onSurfaceVar }}>{policy.containerName}</Box>}</>;
    } },
    { key: "rule", header: "Rule", width: 180, wrap: true, render: rule => <>
      <Button size="small" aria-label={`Show accesses of rule ${ruleTitle(rule)}`} onClick={event => { event.stopPropagation(); openRule(rule); }}
        sx={{ textAlign: "left", justifyContent: "flex-start", textTransform: "none", p: 0, minWidth: 0 }}>{ruleTitle(rule)}</Button>
      {foundByUid(rule, text) && <Box data-rule-uid sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}><Marked text={rule.uid ?? ""} typed={text} /></Box>}
    </> },
    { key: "comment", header: "Comment", wrap: true, render: rule => rule.comment
      ? <Marked text={rule.comment} typed={text} />
      : <Box component="span" title="The rule carries no comment" sx={{ color: m3.onSurfaceVar }}>—</Box> },
    { key: "state", header: "State", width: 90, render: rule => rule.enabled === null ? "UNKNOWN" : rule.enabled ? "Enabled" : "Disabled" },
    { key: "install", header: "Last install", width: 220, wrap: true, render: rule => {
      const policy = policies.get(rule.policyId);
      return policy ? <InstallTime policy={policy} held={Boolean(times.current[policy.policyId])} onType={() => setTyping(policy)} /> : "UNKNOWN";
    } },
    { key: "usage", header: "Since the install", width: 190, wrap: true, render: rule => <Box title={rule.usageReason ?? undefined}>
      <Box component="span" sx={{ fontWeight: 600 }}>{USAGE_WORDS[rule.usage]}</Box>
      <Box sx={{ color: m3.onSurfaceVar }}>{rule.lastHit ? <>Last hit <Timestamp at={rule.lastHit} age={false} /></> : "Last hit unknown"}</Box>
      {rule.usage === "UNKNOWN" && rule.usageReason && <Box sx={{ color: m3.onSurfaceVar }}>{rule.usageReason}</Box>}
    </Box> },
    { key: "read", header: "Policy read", width: 170, wrap: true, render: rule => <Timestamp at={policies.get(rule.policyId)?.collectedAt} stacked /> },
  ];

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title="Rule activity"
        subtitle="Find every rule whose comment contains a text, or a rule by its UID, see whether it was used since the last install, and choose a rule to see the accesses that passed on it." />
      <Box component="form" role="search" onSubmit={search} sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
        <TextField size="small" label="Comment text or rule UID" value={typed} onChange={event => setTyped(event.target.value)}
          inputProps={{ maxLength: 100 }} sx={{ flex: "1 1 320px", maxWidth: 480 }} />
        <Button type="submit" variant="contained" disabled={typed.trim().length < MIN_TEXT}>Search</Button>
      </Box>
      {loading && <StatePanel variant="empty" title="Searching the stored policies…" announce="status" />}
      {Boolean(failure) && (isRestricted(failure)
        ? <RestrictedPanel area="Rule activity" />
        : <StatePanel variant="error" title="The rules could not be searched"
            body={(failure as { body?: { message?: string } }).body?.message ?? policyFailureText(failure, "The search failed. Search again.")} />)}
      {/* A held time the server refuses (this computer's clock is ahead) must not block every search. */}
      {(failure as { body?: { error?: string } } | null)?.body?.error?.startsWith("INSTALLED_") &&
        <Button variant="outlined" size="small" sx={{ alignSelf: "flex-start" }} onClick={() => holdTimes({})}>Remove all typed install times</Button>}
      {list && <>
        <Box>
          {list.excluded > 0 && <Typography variant="body2">{plural(list.excluded, "rule")} left out because the comment contains "daraltilmis".</Typography>}
          {list.capped && <Typography variant="body2">Only the first {rules.length.toLocaleString("en-US")} rules are listed. Type a longer text to find fewer rules.</Typography>}
          {unchecked > 0 && <Typography variant="body2" data-fact="unchecked">
            The last install time is not cross-checked for {unchecked} of {plural(listed.length, "policy", "policies")}. The warning sign beside the time says why.
          </Typography>}
        </Box>
        <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap" }}>
          <ToggleButtonGroup exclusive size="small" aria-label="Rules shown" value={show}
            onChange={(_event, value: Show | null) => { if (value) { setShow(value); setOffset(0); } }}>
            <ToggleButton value="all">All ({ofUse.length})</ToggleButton>
            <ToggleButton value="enabled">Enabled ({ofUse.filter(rule => inState(rule, "enabled")).length})</ToggleButton>
            <ToggleButton value="disabled">Disabled ({ofUse.filter(rule => inState(rule, "disabled")).length})</ToggleButton>
          </ToggleButtonGroup>
          <ToggleButtonGroup exclusive size="small" aria-label="Use since the install" value={use}
            onChange={(_event, value: Use | null) => { if (value) { setUse(value); setOffset(0); } }}>
            <ToggleButton value="all">All ({ofState.length})</ToggleButton>
            {(["NO_HIT_SEEN", "USED", "UNKNOWN"] as const).map(usage =>
              <ToggleButton key={usage} value={usage}>{USAGE_WORDS[usage]} ({ofState.filter(rule => inUse(rule, usage)).length})</ToggleButton>)}
          </ToggleButtonGroup>
        </Box>
        <DataTable ariaLabel="Rules" columns={columns} rows={shown.slice(offset, offset + PAGE)} rowKey={ruleKey}
          onRowClick={openRule} selectedKey={view ? ruleKey(view.rule) : null}
          emptyText={rules.length === 0 ? "No rule comment contains this text, and no rule has this UID." : "No rule in this group."}
          page={{ offset, size: PAGE, total: shown.length, onPage: setOffset, noun: "rules" }} />
      </>}
      {typing && <TypedInstallDialog policy={typing} typed={times.current[typing.policyId]} onClose={() => setTyping(null)}
        onSave={at => typeTime(typing.policyId, at)} />}
      <DetailDrawer open={view !== null} onClose={close} width="full" title={view ? `Rule ${ruleTitle(view.rule)}` : ""}
        actions={view ? <Button size="small" onClick={() => {
          const { policyId, ruleId } = view.rule;
          close();
          navigateTo(`?screen=policy&policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`);
        }}>Open rule in Policy</Button> : undefined}>
        {view && <RuleAccesses key={ruleKey(view.rule)} view={view} storedAt={policies.get(view.rule.policyId)?.collectedAt ?? undefined} onAskAgain={askAgain} onCancel={() => void cancel()} />}
      </DetailDrawer>
    </ScreenRoot>
  );
}
