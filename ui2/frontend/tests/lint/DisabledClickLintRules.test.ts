// @vitest-environment node
import { describe, expect, it } from "vitest";

import { buildDisabledLabels, lintDisabledClicks } from "./disabledClickLint";

// The rule itself, on synthetic sources (ship failure class 20). The real scan over tests/ is DisabledClickLint.test.ts.
const APP = {
  "src/Form.tsx": `
    export function Form() {
      return (<div>
        <Button disabled={busy || !valid}>Save form</Button>
        <IconButton aria-label={\`Remove \${name}\`} disabled={locked} />
        <Button onClick={go}>Open</Button>
        <Button disabled={x}>Open</Button>
        <GatedButton>Run gated</GatedButton>
      </div>);
    }
    function GatedButton(props) { return <Button {...props} disabled={gate.locked} />; }
  `,
};
const labels = buildDisabledLabels(APP);
const lint = (body: string) => lintDisabledClicks("tests/Synthetic.test.tsx", `it("x", async () => {\n${body}\n});`, labels);

describe("disabled-click lint rule", () => {
  it("indexes labels of controls that set disabled, template labels and wrapper call sites", () => {
    expect(labels.exact.has("save form")).toBe(true);
    expect(labels.exact.has("run gated")).toBe(true);
    expect(labels.patterns.some((re) => re.test("remove fw-tango-04"))).toBe(true);
  });

  it("does not judge a label that also belongs to a control which is never disabled", () => {
    expect(labels.exact.has("open")).toBe(false);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: "Open" }));`)).toEqual([]);
  });

  it("reports a click on a control the app can disable, found with findByRole or getByRole", () => {
    expect(lint(`fireEvent.click(await screen.findByRole("button", { name: "Save form" }));`)).toHaveLength(1);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: /save/i }));`)).toHaveLength(1);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: "Remove FW-TANGO-04" }));`)).toHaveLength(1);
    expect(lint(`fireEvent.click(screen.getByText("Run gated"));`)).toHaveLength(1);
  });

  it("follows a variable to the query that produced it", () => {
    expect(lint(`const save = await screen.findByRole("button", { name: "Save form" });\nfireEvent.click(save);`)).toHaveLength(1);
  });

  it("accepts an earlier enabled (or deliberate disabled) assertion on the same element, direct or through a variable", () => {
    expect(lint(`await waitFor(() => expect(screen.getByRole("button", { name: "Save form" })).toBeEnabled());\n`
      + `fireEvent.click(await screen.findByRole("button", { name: "Save form" }));`)).toEqual([]);
    expect(lint(`const save = await screen.findByRole("button", { name: "Save form" });\nexpect(save).toBeEnabled();\nfireEvent.click(save);`)).toEqual([]);
    expect(lint(`const save = screen.getByRole("button", { name: "Save form" });\nexpect(save).toBeDisabled();\nfireEvent.click(save);`)).toEqual([]);
    expect(lint(`await waitFor(() => expect(screen.getByRole("button", { name: "Save form" })).not.toBeDisabled());\n`
      + `fireEvent.click(screen.getByRole("button", { name: "Save form" }));`)).toEqual([]);
  });

  it("does not accept an assertion on another element, or one that comes after the click", () => {
    expect(lint(`expect(screen.getByRole("button", { name: "Other" })).toBeEnabled();\nfireEvent.click(screen.getByRole("button", { name: "Save form" }));`)).toHaveLength(1);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: "Save form" }));\nexpect(screen.getByRole("button", { name: "Save form" })).toBeEnabled();`)).toHaveLength(1);
  });

  it("does not judge a click it cannot resolve to a label, a role that cannot be disabled, or an opted-out click", () => {
    expect(lint(`fireEvent.click(someElement);`)).toEqual([]);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: dynamicName }));`)).toEqual([]);
    expect(lint(`fireEvent.click(screen.getByRole("link", { name: "Save form" }));`)).toEqual([]);
    expect(lint(`fireEvent.click(screen.getByRole("button", { name: "Save form" })); // disabled-click-ok: the test expects the drop`)).toEqual([]);
  });

  it("names the file and line", () => {
    const [violation] = lint(`fireEvent.click(screen.getByRole("button", { name: "Save form" }));`);
    expect(violation).toMatchObject({ file: "tests/Synthetic.test.tsx", line: 2, label: "save form" });
  });
});
