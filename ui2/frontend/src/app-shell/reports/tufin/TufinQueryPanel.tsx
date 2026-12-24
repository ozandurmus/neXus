import { useState, type ReactNode } from "react";
import { Box, ButtonBase, Stack, Typography } from "@mui/material";

import { Icon } from "../../../ui-kit/Icon";
import { m3 } from "../../../theme/m3Theme";
import { AccessCheck } from "./AccessCheck";
import { RuleQueryPanel } from "./RuleQueryPanel";
import { RULE_QUERIES } from "./ruleQueryModel";

interface ReadyQuery {
  readonly id: string;
  readonly title: string;
  readonly about: string;
  readonly panel: ReactNode;
}

/**
 * The "Tufin query" area of Reports (PO 2026-12-23): a list of ready-made queries with one open at a time. The access
 * check is the first; the rule queries (from the internet, to the internet, any to any, by address) follow.
 */
export function TufinQueryPanel({ rawAllowed, pollMs }: { readonly rawAllowed: boolean; readonly pollMs?: number }) {
  const queries: readonly ReadyQuery[] = [
    { id: "access-check", title: "Access check", about: "Can each source reach its destination, on every firewall of the path?",
      panel: <AccessCheck rawAllowed={rawAllowed} pollMs={pollMs} /> },
    ...(Object.keys(RULE_QUERIES) as (keyof typeof RULE_QUERIES)[]).map(type => ({
      id: type, title: RULE_QUERIES[type].title, about: RULE_QUERIES[type].about,
      panel: <RuleQueryPanel type={type} rawAllowed={rawAllowed} pollMs={pollMs} />,
    })),
  ];
  const [open, setOpen] = useState<string | null>("access-check");
  return (
    <Stack spacing={1} data-tufin-queries>
      {queries.map(query => (
        <Box key={query.id} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, minWidth: 0 }}>
          <ButtonBase onClick={() => setOpen(open === query.id ? null : query.id)} aria-expanded={open === query.id}
            sx={{ width: "100%", justifyContent: "flex-start", textAlign: "left", gap: 1, p: 1.5 }}>
            <Icon name={open === query.id ? "collapse" : "expand"} size={16} />
            <Box sx={{ minWidth: 0 }}>
              <Typography component="span" display="block" sx={{ fontWeight: 600 }}>{query.title}</Typography>
              <Typography component="span" display="block" variant="caption" sx={{ color: m3.onSurfaceVar }}>{query.about}</Typography>
            </Box>
          </ButtonBase>
          {open === query.id && <Box sx={{ p: 1.5, pt: 0, minWidth: 0 }}>{query.panel}</Box>}
        </Box>
      ))}
    </Stack>
  );
}
