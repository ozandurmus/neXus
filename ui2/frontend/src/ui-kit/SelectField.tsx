import type { ReactNode } from "react";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";

export interface SelectOption { readonly value: string; readonly label: ReactNode; readonly disabled?: boolean }

/** The minimum pointer target of the design language (M3: 44 px height). */
export const SELECT_TARGET_PX = 44;

/**
 * The product's select (UI Design Language v2): an M3 outlined select with its visible label, optional helper text,
 * an error state that replaces the helper and is announced, and a 44 px target. It replaces the raw browser
 * `<select>`; the value is the option's string, the label is never an icon alone. Helper and error text are tied to
 * the control through `aria-describedby` (MUI wires it from the helper's id).
 */
export function SelectField({ label, value, options, onChange, helperText, error, disabled, minWidth = 200, fullWidth, id, name, required, sx }: {
  readonly label: string;
  readonly value: string;
  readonly options: readonly SelectOption[];
  readonly onChange: (value: string) => void;
  readonly helperText?: ReactNode;
  /** An error sentence (shown instead of the helper, marks the control invalid) or `true` for the mark alone. */
  readonly error?: string | boolean;
  readonly disabled?: boolean;
  readonly minWidth?: number;
  readonly fullWidth?: boolean;
  readonly id?: string;
  readonly name?: string;
  readonly required?: boolean;
  readonly sx?: object;
}) {
  const invalid = Boolean(error);
  const help = typeof error === "string" && error ? error : helperText;
  // When an option represents the empty value (e.g. "All states"), MUI's InputLabel treats `value === ""` as unfilled
  // and keeps the label inside the field; force shrink + displayEmpty so the label notches cleanly above the option text.
  const hasEmptyOption = options.some((option) => option.value === "");
  return (
    <TextField select id={id} name={name} label={label} size="small" value={value} disabled={disabled} required={required}
      error={invalid} helperText={help} fullWidth={fullWidth}
      InputLabelProps={hasEmptyOption ? { shrink: true } : undefined}
      SelectProps={{
        displayEmpty: hasEmptyOption,
        SelectDisplayProps: { "aria-invalid": invalid ? true : undefined } as object,
        MenuProps: { slotProps: { paper: { sx: { maxHeight: 360 } } } },
      }}
      FormHelperTextProps={invalid ? { role: "alert" } : undefined}
      sx={{ minWidth, flex: fullWidth ? undefined : "none", "& .MuiInputBase-root": { minHeight: SELECT_TARGET_PX }, ...sx }}
      onChange={(event) => onChange(event.target.value)}>
      {options.map((option) => (
        <MenuItem key={option.value || "__empty"} value={option.value} disabled={option.disabled} sx={{ minHeight: SELECT_TARGET_PX }}>{option.label}</MenuItem>
      ))}
    </TextField>
  );
}
