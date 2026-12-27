import { useLocationPathname } from "../../app-shell/urlParams";
import { useRoleAllows } from "../../ui-kit/gateContext";
import { NewRuleJob } from "./NewRuleJob";
import { PolicyEditFormatsPage } from "./PolicyEditFormatsPage";
import { RuleChangeSettingsPage } from "./RuleChangeSettingsPage";
import { RuleJobList } from "./RuleJobList";
import { RuleJobPage } from "./RuleJobPage";
import { RULE_JOBS_PATH } from "./ruleChangeModel";

/**
 * Rule changes: the job list, the new job page and the settings page and one page per job (`/m/change/rule-jobs/...`). Preparing needs the
 * Operations plane; the server decides every request, and the masked persona reads only.
 */
export function RuleChangeScreen() {
  const pathname = useLocationPathname();
  const canPrepare = useRoleAllows("Operations");
  const rest = pathname.startsWith(`${RULE_JOBS_PATH}/`) ? pathname.slice(RULE_JOBS_PATH.length + 1).replace(/\/$/, "") : "";
  if (rest === "settings") return <RuleChangeSettingsPage canPrepare={canPrepare} />;
  if (rest === "formats") return <PolicyEditFormatsPage canPrepare={canPrepare} />;
  if (rest === "new") return <NewRuleJob canPrepare={canPrepare} />;
  if (rest) return <RuleJobPage key={rest} jobId={decodeURIComponent(rest)} canPrepare={canPrepare} />;
  return <RuleJobList canPrepare={canPrepare} />;
}
