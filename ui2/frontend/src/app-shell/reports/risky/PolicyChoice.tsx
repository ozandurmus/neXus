import { useState } from "react";
import { Box, Button, Checkbox, FormControlLabel, Popover, Stack, TextField, Typography } from "@mui/material";

import { m3 } from "../../../theme/m3Theme";

export interface PolicyOption {
  readonly policyId: string;
  readonly name: string;
  readonly containerName: string | null;
}

/** One, several or all policies. An empty choice means all policies. */
export function PolicyChoice({ options, chosen, onChange }: {
  readonly options: readonly PolicyOption[];
  readonly chosen: readonly string[];
  readonly onChange: (next: string[]) => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const [text, setText] = useState("");
  const needle = text.trim().toLowerCase();
  const shown = options.filter(option => `${option.name} ${option.containerName ?? ""}`.toLowerCase().includes(needle));
  const picked = new Set(chosen);
  const words = chosen.length === 0 ? "All policies" : `${chosen.length} ${chosen.length === 1 ? "policy" : "policies"} chosen`;
  const toggle = (id: string) => onChange(picked.has(id) ? chosen.filter(other => other !== id) : [...chosen, id]);
  const close = () => { setAnchor(null); setText(""); };

  return (
    <>
      <Button variant="outlined" size="small" aria-haspopup="dialog" sx={{ textTransform: "none" }}
        onClick={event => setAnchor(event.currentTarget)}>Policies: {words}</Button>
      {chosen.length > 0 && <Button size="small" onClick={() => onChange([])}>Show all policies</Button>}
      <Popover open={anchor !== null} anchorEl={anchor} onClose={close} anchorOrigin={{ vertical: "bottom", horizontal: "left" }}>
        <Box role="dialog" aria-label="Choose policies" sx={{ p: 2, width: 360, maxWidth: "90vw" }}>
          <TextField size="small" fullWidth autoFocus label="Search policies" value={text} onChange={event => setText(event.target.value)} />
          <Stack direction="row" gap={1} flexWrap="wrap" useFlexGap sx={{ my: 1 }}>
            <Button size="small" onClick={() => onChange([])}>All policies</Button>
            <Button size="small" onClick={() => onChange([...new Set([...chosen, ...shown.map(option => option.policyId)])])}>
              Select all shown
            </Button>
            <Button size="small" onClick={() => onChange(chosen.filter(id => !shown.some(option => option.policyId === id)))}>Clear</Button>
          </Stack>
          <Typography variant="caption" display="block" role="status">{words}</Typography>
          <Stack sx={{ maxHeight: 320, overflowY: "auto" }}>
            {shown.map(option => <FormControlLabel key={option.policyId} sx={{ alignItems: "center" }}
              control={<Checkbox size="small" checked={picked.has(option.policyId)} onChange={() => toggle(option.policyId)} />}
              label={<Box sx={{ overflowWrap: "anywhere" }}>
                <Typography variant="body2" component="span">{option.name}</Typography>
                {option.containerName && <Typography variant="caption" component="span" sx={{ ml: 1, color: m3.onSurfaceVar }}>{option.containerName}</Typography>}
              </Box>} />)}
            {shown.length === 0 && <Typography variant="body2">No policy matches the search.</Typography>}
          </Stack>
        </Box>
      </Popover>
    </>
  );
}
