import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SelectField } from "../src/ui-kit/SelectField";

const options = [{ value: "", label: "All" }, { value: "a", label: "Alpha" }, { value: "b", label: "Beta", disabled: true }];
const themed = (node: React.ReactNode) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;

describe("SelectField", () => {
  it("is a labelled combobox that reports the chosen value", async () => {
    const onChange = vi.fn();
    render(themed(<SelectField label="Usage filter" value="" options={options} onChange={onChange} />));
    const box = screen.getByRole("combobox", { name: "Usage filter" });
    fireEvent.mouseDown(box);
    expect(await screen.findByRole("option", { name: "Beta" })).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(screen.getByRole("option", { name: "Alpha" }));
    expect(onChange).toHaveBeenCalledWith("a");
  });
  it("ties helper text to the control and replaces it with an announced error", () => {
    const { rerender } = render(themed(<SelectField label="Time objects" value="" options={options} onChange={() => {}} helperText="Why this is off" />));
    expect(screen.getByRole("combobox", { name: "Time objects" })).toHaveAccessibleDescription("Why this is off");
    rerender(themed(<SelectField label="Time objects" value="" options={options} onChange={() => {}} helperText="Why this is off" error="Pick one" />));
    expect(screen.getByRole("alert")).toHaveTextContent("Pick one");
    expect(screen.getByRole("combobox", { name: "Time objects" })).toHaveAttribute("aria-invalid", "true");
    expect(screen.queryByText("Why this is off")).toBeNull();
  });
  it("can be disabled", () => {
    render(themed(<SelectField label="Usage filter" value="" options={options} onChange={() => {}} disabled />));
    expect(screen.getByRole("combobox", { name: "Usage filter" })).toHaveAttribute("aria-disabled", "true");
  });
  it("shrinks the floating label and displays the empty-value option label without overlap", () => {
    const { container } = render(themed(
      <SelectField label="State" value="" options={[{ value: "", label: "All states" }, { value: "INSTALLED", label: "Installed" }]} onChange={() => {}} />
    ));
    const label = container.querySelector("label");
    expect(label).toHaveClass("MuiInputLabel-shrink");
    expect(screen.getByRole("combobox", { name: "State" })).toHaveTextContent("All states");
  });
});
