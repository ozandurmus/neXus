import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Chip from "@mui/material/Chip";
import Popover from "@mui/material/Popover";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import { m3 } from "../theme/m3Theme";
import { SelectField } from "./SelectField";

/** The most filters the bar shows at once; the rest go behind "More filters" (UI Design Language v2). */
export const FILTER_TOOLBAR_MAX_INLINE = 5;
/** The pause after the last keystroke before the search is applied; Enter applies at once. */
export const FILTER_SEARCH_DEBOUNCE_MS = 250;

export interface FilterOption { readonly value: string; readonly label: string }

/**
 * One filter. Its value is always one of the options; `defaultValue` is the "no filter" value, so a filter is active
 * exactly when its value differs from it. `kind: "chips"` shows the options as exclusive chip buttons (for two or three
 * short options), `kind: "select"` as a dropdown. Choosing applies at once; there is no Apply button.
 */
export interface ToolbarFilter {
  readonly id: string;
  /** What the filter is about; it names the dropdown, the chip group and the active chip ("Show: With objects not seen"). */
  readonly label: string;
  readonly kind: "chips" | "select";
  readonly options: readonly FilterOption[];
  readonly value: string;
  readonly defaultValue: string;
  readonly onChange: (value: string) => void;
  /** Put this filter behind "More filters" even when the bar has room. */
  readonly overflow?: boolean;
}

export interface ToolbarSearch {
  /** The accessible name of the search box. */
  readonly label: string;
  readonly placeholder?: string;
  /** The applied search term. */
  readonly value: string;
  readonly onChange: (value: string) => void;
}

const optionLabel = (filter: ToolbarFilter) => filter.options.find((option) => option.value === filter.value)?.label ?? filter.value;

/** The filters that are not at their default, in the order given. */
export function activeFilters(filters: readonly ToolbarFilter[]): readonly ToolbarFilter[] {
  return filters.filter((filter) => filter.value !== filter.defaultValue);
}

/** Splits the filters into those on the bar (at most five, none marked overflow) and those behind "More filters". */
export function splitFilters(filters: readonly ToolbarFilter[]): { readonly inline: readonly ToolbarFilter[]; readonly more: readonly ToolbarFilter[] } {
  const inline: ToolbarFilter[] = [], more: ToolbarFilter[] = [];
  for (const filter of filters) (filter.overflow || inline.length >= FILTER_TOOLBAR_MAX_INLINE ? more : inline).push(filter);
  return { inline, more };
}

function FilterControl({ filter }: { readonly filter: ToolbarFilter }) {
  if (filter.kind === "select") {
    return <SelectField label={filter.label} value={filter.value} options={filter.options} onChange={filter.onChange} />;
  }
  return <Stack direction="row" gap={0.75} role="group" aria-label={filter.label} data-filter={filter.id}>
    {filter.options.map((option) => {
      const on = option.value === filter.value;
      return <Chip key={option.value} component="button" type="button" clickable aria-pressed={on} label={option.label}
        color={on ? "primary" : "default"} variant={on ? "filled" : "outlined"} onClick={() => filter.onChange(option.value)} sx={{ minHeight: 32 }} />;
    })}
  </Stack>;
}

function SearchBox({ search }: { readonly search: ToolbarSearch }) {
  const [draft, setDraft] = useState(search.value);
  const onChange = useRef(search.onChange);
  onChange.current = search.onChange;
  // An applied value that changed from outside (a removed chip, "Clear all") replaces what is typed.
  useEffect(() => { setDraft(search.value); }, [search.value]);
  useEffect(() => {
    if (draft === search.value) return undefined;
    const timer = setTimeout(() => onChange.current(draft), FILTER_SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [draft, search.value]);
  return <TextField size="small" label={search.label} placeholder={search.placeholder} value={draft} sx={{ minWidth: 260, "& .MuiInputBase-root": { minHeight: 44 } }}
    onChange={(event) => setDraft(event.target.value)}
    onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); if (draft !== search.value) search.onChange(draft); } }} />;
}

/**
 * The one filter row of a list screen (UI Design Language v2): sticky, search plus at most five immediate-apply
 * filters, "More filters" for the rest, and every active filter as a removable chip underneath so the reader sees
 * what narrows the list and can undo it in one click. The search applies on Enter or 250 ms after the last keystroke.
 * The toolbar holds no filter state of its own: the screen owns the values and filters its rows.
 */
export function FilterToolbar({ ariaLabel, search, filters, trailing, onClearAll }: {
  readonly ariaLabel: string;
  readonly search?: ToolbarSearch;
  readonly filters: readonly ToolbarFilter[];
  /** Screen actions that sit at the end of the row (exports and the like). */
  readonly trailing?: ReactNode;
  /** Called by "Clear all"; defaults to resetting the search and every filter. */
  readonly onClearAll?: () => void;
}) {
  const { inline, more } = splitFilters(filters);
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const popoverId = useId();
  const active = activeFilters(filters);
  const term = search?.value ?? "";
  const activeMore = more.filter((filter) => filter.value !== filter.defaultValue).length;
  const clearAll = () => {
    if (onClearAll) { onClearAll(); return; }
    search?.onChange("");
    for (const filter of active) filter.onChange(filter.defaultValue);
  };
  const chipCount = active.length + (term ? 1 : 0);
  return <Box role="search" aria-label={ariaLabel} data-filter-toolbar
    sx={{ position: "sticky", top: 0, zIndex: 2, bgcolor: m3.surface, py: 1, borderBottom: `1px solid ${m3.outlineVar}` }}>
    <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="center">
      {search && <SearchBox search={search} />}
      {inline.map((filter) => <FilterControl key={filter.id} filter={filter} />)}
      {more.length > 0 && <>
        <Button size="small" variant="outlined" aria-haspopup="dialog" aria-expanded={anchor !== null} aria-controls={anchor ? popoverId : undefined}
          onClick={(event) => setAnchor(event.currentTarget)} sx={{ minHeight: 44 }}>
          More filters{activeMore > 0 ? ` (${activeMore})` : ""} ▾
        </Button>
        <Popover id={popoverId} open={anchor !== null} anchorEl={anchor} onClose={() => setAnchor(null)} anchorOrigin={{ vertical: "bottom", horizontal: "left" }}>
          <Stack gap={1.5} role="group" aria-label="More filters" sx={{ p: 2, minWidth: 260 }}>
            {more.map((filter) => <FilterControl key={filter.id} filter={filter} />)}
          </Stack>
        </Popover>
      </>}
      {trailing && <Box sx={{ ml: "auto", display: "flex", gap: 1, flexWrap: "wrap" }}>{trailing}</Box>}
    </Stack>
    {chipCount > 0 && <Stack direction="row" gap={0.75} flexWrap="wrap" alignItems="center" data-active-filters sx={{ mt: 1 }}>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Active filters</Typography>
      {term && search && <Chip size="small" data-active-filter="search" label={`${search.label}: ${term}`}
        onDelete={() => search.onChange("")} deleteIcon={<button type="button" aria-label={`Remove filter ${search.label}: ${term}`}>×</button>} />}
      {active.map((filter) => <Chip key={filter.id} size="small" data-active-filter={filter.id} label={`${filter.label}: ${optionLabel(filter)}`}
        onDelete={() => filter.onChange(filter.defaultValue)}
        deleteIcon={<button type="button" aria-label={`Remove filter ${filter.label}: ${optionLabel(filter)}`}>×</button>} />)}
      {chipCount > 1 && <Button size="small" onClick={clearAll}>Clear all</Button>}
    </Stack>}
  </Box>;
}
