/**
 * Disabled-click lint (ship failure class 20, 2026-12-02).
 *
 * The failure: a vitest test finds a button with `findByRole` (which resolves on the first match) and clicks it at once.
 * The component renders the button before the state that enables it has settled; React drops a click on a disabled
 * button without any error, and the test then waits for a result nobody requested. It passes on a quiet machine and
 * fails under load (ZoneMatrixEvaluateTabContract, G1601).
 *
 * The rule: a test that clicks a control the application can disable must first await its enabled state on that same
 * control, e.g. `await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());`, or have
 * asserted `toBeDisabled()` on it when the test deliberately clicks a disabled control. A click that cannot be judged
 * (a target the lint cannot resolve to a label) is not reported: the lint never guesses.
 *
 * How it decides "can be disabled": it indexes every JSX element under src/ that sets a `disabled` attribute (not the
 * literal `false`) together with its accessible labels (aria-label, title, label, text children), and the call sites of
 * a wrapper component that forwards `{...props}` to such an element. A click whose resolved label matches one of those
 * labels is checked. Opt-out for a click that is not about enabling: a `disabled-click-ok: <reason>` comment on the
 * click line or the line above it.
 *
 * Pure functions over source text (no file system), so the unit test can feed it synthetic sources.
 */
import ts from "typescript";

export interface DisabledLabels {
  /** Normalised exact labels (lower case, single spaces) of controls that set `disabled` and never appear without it. */
  readonly exact: ReadonlySet<string>;
  /** Labels with a template substitution, as anchored regular expressions over the normalised text. */
  readonly patterns: readonly RegExp[];
}

export interface DisabledClickViolation {
  readonly file: string;
  readonly line: number;
  /** Character offset of the click call in the source text. */
  readonly start: number;
  readonly label: string;
  readonly clickText: string;
  /** Source text of the element expression, `find*` turned into `get*`, `await` dropped: usable inside `expect(...)`. */
  readonly elementExpression: string | null;
}

const DISABLEABLE_ROLES = new Set([
  "button", "checkbox", "radio", "switch", "menuitem", "menuitemcheckbox", "menuitemradio", "tab", "option",
  "textbox", "combobox", "spinbutton", "slider", "searchbox",
]);
const CLICK_CALLEE = /^(?:fireEvent|userEvent|user)\.click$/;
const QUERY_NAME = /^(?:get|find|query)(?:All)?By(Role|Text|LabelText|Title|PlaceholderText)$/;
const LABEL_ATTRIBUTES = new Set(["aria-label", "title", "label", "placeholder"]);
const OPT_OUT = /disabled-click-ok\s*:/;

const norm = (text: string): string => text.replace(/\s+/g, " ").trim().toLowerCase();
const escapeRe = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function parse(name: string, text: string): ts.SourceFile {
  return ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, name.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
}

function walk(node: ts.Node, visit: (n: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

// ---- which labels belong to a control the application can disable -----------------------------------------------------

type Piece = { kind: "text"; value: string } | { kind: "pattern"; source: string };

function textOfExpression(expr: ts.Expression): Piece | null {
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return { kind: "text", value: expr.text };
  if (ts.isTemplateExpression(expr)) {
    const source = [expr.head.text, ...expr.templateSpans.map((s) => `\u0000${s.literal.text}`)]
      .map((part) => part.split("\u0000").map((seg, i) => (i === 0 ? escapeRe(norm(seg)) : `.*${escapeRe(norm(seg))}`)).join(""))
      .join("");
    return { kind: "pattern", source };
  }
  return null;
}

function attributeLabel(attr: ts.JsxAttribute): Piece | null {
  const init = attr.initializer;
  if (!init) return null;
  if (ts.isStringLiteral(init)) return { kind: "text", value: init.text };
  if (ts.isJsxExpression(init) && init.expression) return textOfExpression(init.expression);
  return null;
}

function labelsOfElement(opening: ts.JsxOpeningLikeElement): Piece[] {
  const pieces: Piece[] = [];
  for (const attr of opening.attributes.properties) {
    if (ts.isJsxAttribute(attr) && LABEL_ATTRIBUTES.has(attr.name.getText())) {
      const piece = attributeLabel(attr);
      if (piece) pieces.push(piece);
    }
  }
  const parent = opening.parent;
  if (ts.isJsxElement(parent)) {
    const joined: string[] = [];
    for (const child of parent.children) {
      if (ts.isJsxText(child)) {
        const value = child.text.replace(/\s+/g, " ").trim();
        if (value) { pieces.push({ kind: "text", value }); joined.push(value); }
      } else if (ts.isJsxExpression(child) && child.expression) {
        const piece = textOfExpression(child.expression);
        if (piece?.kind === "text") { pieces.push(piece); joined.push(piece.value); }
        else if (piece) pieces.push(piece);
      }
    }
    if (joined.length > 1) pieces.push({ kind: "text", value: joined.join(" ") });
  }
  return pieces;
}

function disabledAttribute(opening: ts.JsxOpeningLikeElement): boolean {
  return opening.attributes.properties.some((attr) => {
    if (!ts.isJsxAttribute(attr) || attr.name.getText() !== "disabled") return false;
    const init = attr.initializer;
    return !(init && ts.isJsxExpression(init) && init.expression?.kind === ts.SyntaxKind.FalseKeyword);
  });
}

function hasSpread(opening: ts.JsxOpeningLikeElement): boolean {
  return opening.attributes.properties.some((attr) => ts.isJsxSpreadAttribute(attr));
}

function enclosingComponentName(node: ts.Node): string | null {
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) {
    if (ts.isFunctionDeclaration(cur) && cur.name && /^[A-Z]/.test(cur.name.text)) return cur.name.text;
    if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name) && /^[A-Z]/.test(cur.name.text)
        && cur.initializer && (ts.isArrowFunction(cur.initializer) || ts.isFunctionExpression(cur.initializer))) return cur.name.text;
  }
  return null;
}

const INTERACTIVE_TAGS = new Set([
  "Button", "button", "IconButton", "MenuItem", "Tab", "ToggleButton", "Fab", "ListItemButton", "Checkbox", "Switch", "Radio", "Chip",
]);

function interactive(opening: ts.JsxOpeningLikeElement): boolean {
  return INTERACTIVE_TAGS.has(opening.tagName.getText())
    || opening.attributes.properties.some((attr) => ts.isJsxAttribute(attr) && attr.name.getText() === "onClick");
}

/**
 * Precision over recall: a label counts only when every interactive element that carries it in src/ sets `disabled`.
 * "Add device" on a dialog button that never disables and on another that does is ambiguous, and an ambiguous label is
 * not judged (the lint never guesses; a false report would only teach people to add waits that mean nothing).
 */
export function buildDisabledLabels(sources: Readonly<Record<string, string>>): DisabledLabels {
  const files = Object.entries(sources).map(([name, text]) => parse(name, text));
  const disabledPieces: Piece[] = [];
  const plainLabels = new Set<string>();
  const forwarders = new Set<string>();
  const plainPieces: Piece[] = [];
  const collect = (opening: ts.JsxOpeningLikeElement, into: Piece[]): void => { into.push(...labelsOfElement(opening)); };
  for (const file of files) {
    walk(file, (node) => {
      if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
      if (disabledAttribute(node)) {
        collect(node, disabledPieces);
        if (hasSpread(node)) {
          const component = enclosingComponentName(node);
          if (component) forwarders.add(component);
        }
      } else if (interactive(node)) collect(node, plainPieces);
    });
  }
  if (forwarders.size > 0) {
    for (const file of files) {
      walk(file, (node) => {
        if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) && forwarders.has(node.tagName.getText())) {
          collect(node, disabledPieces);
        }
      });
    }
  }
  for (const piece of plainPieces) if (piece.kind === "text") plainLabels.add(norm(piece.value));
  const exact = new Set<string>();
  const patterns: RegExp[] = [];
  for (const piece of disabledPieces) {
    if (piece.kind === "text") {
      const value = norm(piece.value);
      if (value && !plainLabels.has(value)) exact.add(value);
    } else {
      const re = new RegExp(`^${piece.source}$`);
      if (![...plainLabels].some((label) => re.test(label))) patterns.push(re);
    }
  }
  return { exact, patterns };
}

// ---- resolving what a click targets -------------------------------------------------------------------------------------

type Name = { kind: "string"; value: string } | { kind: "regex"; re: RegExp } | { kind: "pattern"; re: RegExp };

interface Target {
  readonly role: string | null;
  readonly name: Name | null;
  readonly key: string;
  readonly elementExpression: string;
}

function stripWrappers(expr: ts.Expression): ts.Expression {
  let cur = expr;
  for (;;) {
    if (ts.isAwaitExpression(cur) || ts.isParenthesizedExpression(cur) || ts.isNonNullExpression(cur) || ts.isAsExpression(cur)) cur = cur.expression;
    else if (ts.isElementAccessExpression(cur)) cur = cur.expression;
    else if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression) && cur.expression.name.text === "at") cur = cur.expression.expression;
    else return cur;
  }
}

function nameOf(expr: ts.Expression | undefined): Name | null {
  if (!expr) return null;
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return { kind: "string", value: norm(expr.text) };
  if (ts.isRegularExpressionLiteral(expr)) {
    const last = expr.text.lastIndexOf("/");
    try { return { kind: "regex", re: new RegExp(expr.text.slice(1, last), expr.text.slice(last + 1).replace(/[gy]/g, "")) }; } catch { return null; }
  }
  const piece = ts.isTemplateExpression(expr) ? textOfExpression(expr) : null;
  return piece?.kind === "pattern" ? { kind: "pattern", re: new RegExp(`^${piece.source}$`) } : null;
}

function keyOf(call: ts.CallExpression): string {
  return call.getText().replace(/\s+/g, "").replace(/\b(?:find|query)(All)?By/g, "get$1By").replace(/\bscreen\./g, "");
}

function directTarget(expr: ts.Expression): Target | null {
  const inner = stripWrappers(expr);
  if (!ts.isCallExpression(inner) || !ts.isPropertyAccessExpression(inner.expression)) return null;
  const match = QUERY_NAME.exec(inner.expression.name.text);
  if (!match) return null;
  const [first, second] = inner.arguments;
  const elementExpression = inner.getText().replace(/\b(find|query)(All)?By/g, "get$2By");
  if (match[1] === "Role") {
    const role = first && (ts.isStringLiteral(first) || ts.isNoSubstitutionTemplateLiteral(first)) ? first.text : null;
    let name: Name | null = null;
    if (second && ts.isObjectLiteralExpression(second)) {
      const prop = second.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "name");
      name = nameOf(prop?.initializer);
    }
    return { role, name, key: keyOf(inner), elementExpression };
  }
  return { role: null, name: nameOf(first), key: keyOf(inner), elementExpression };
}

function isFunctionLike(node: ts.Node): node is ts.FunctionLikeDeclaration {
  return ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isMethodDeclaration(node);
}

function isDescribeCallback(fn: ts.Node): boolean {
  const call = fn.parent;
  if (!call || !ts.isCallExpression(call)) return false;
  return /^describe\b/.test(call.expression.getText());
}

/** The outermost function that is not a `describe` body: a whole test (or a helper) is the scope of "earlier". */
function scopeRoot(node: ts.Node): ts.Node {
  let root: ts.Node = node.getSourceFile();
  for (let cur: ts.Node | undefined = node.parent; cur; cur = cur.parent) {
    if (isFunctionLike(cur) && !isDescribeCallback(cur)) root = cur;
  }
  return root;
}

function resolveTarget(expr: ts.Expression, root: ts.Node, before: number, depth = 0): { target: Target | null; identifier: string | null } {
  const inner = stripWrappers(expr);
  const direct = directTarget(inner);
  if (direct) return { target: direct, identifier: null };
  if (ts.isIdentifier(inner) && depth < 4) {
    let found: ts.Expression | null = null;
    walk(root, (n) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === inner.text && n.initializer && n.end <= before) found = n.initializer;
    });
    if (found) return { target: resolveTarget(found, root, before, depth + 1).target, identifier: inner.text };
    return { target: null, identifier: inner.text };
  }
  return { target: null, identifier: null };
}

function mayBeDisabled(target: Target, labels: DisabledLabels): string | null {
  if (!target.name) return null;
  if (target.role !== null && !DISABLEABLE_ROLES.has(target.role)) return null;
  const { name } = target;
  if (name.kind === "string") {
    if (labels.exact.has(name.value) || labels.patterns.some((re) => re.test(name.value))) return name.value;
    return null;
  }
  if (name.kind === "regex") {
    const hit = [...labels.exact].find((label) => name.re.test(label));
    return hit ?? null;
  }
  const hit = [...labels.exact].find((label) => name.re.test(label));
  return hit ?? null;
}

// ---- was the enabled state asserted first -------------------------------------------------------------------------------

function assertedStateBefore(root: ts.Node, before: number, target: Target, identifier: string | null): boolean {
  let asserted = false;
  walk(root, (n) => {
    if (asserted || !ts.isPropertyAccessExpression(n) || n.end > before) return;
    if (n.name.text !== "toBeEnabled" && n.name.text !== "toBeDisabled") return;
    // The matcher chain starts at expect(...): walk down through `.not`, `.resolves`, and the like.
    let base: ts.Expression = n.expression;
    while (ts.isPropertyAccessExpression(base)) base = base.expression;
    if (!ts.isCallExpression(base) || !/^expect(?:\.\w+)?$/.test(base.expression.getText()) || base.arguments.length === 0) return;
    const subject = stripWrappers(base.arguments[0]);
    if (ts.isIdentifier(subject)) {
      if (subject.text === identifier) { asserted = true; return; }
      const via = resolveTarget(subject, root, base.pos);
      if (via.target?.key === target.key) asserted = true;
      return;
    }
    const direct = directTarget(subject);
    if (direct?.key === target.key) asserted = true;
  });
  return asserted;
}

function elementText(arg: ts.Expression): string {
  let cur = arg;
  while (ts.isAwaitExpression(cur) || ts.isParenthesizedExpression(cur)) cur = cur.expression;
  return cur.getText().replace(/\b(find|query)(All)?By/g, "get$2By");
}

export function lintDisabledClicks(file: string, source: string, labels: DisabledLabels): DisabledClickViolation[] {
  const sf = parse(file, source);
  const lines = source.split("\n");
  const found: DisabledClickViolation[] = [];
  walk(sf, (node) => {
    if (!ts.isCallExpression(node) || !CLICK_CALLEE.test(node.expression.getText()) || node.arguments.length === 0) return;
    const line = sf.getLineAndCharacterOfPosition(node.getStart()).line;
    if (OPT_OUT.test(lines[line] ?? "") || OPT_OUT.test(lines[line - 1] ?? "")) return;
    const root = scopeRoot(node);
    const { target, identifier } = resolveTarget(node.arguments[0], root, node.getStart());
    if (!target) return;
    const label = mayBeDisabled(target, labels);
    if (label === null) return;
    if (assertedStateBefore(root, node.getStart(), target, identifier)) return;
    found.push({
      file, line: line + 1, start: node.getStart(), label, clickText: node.getText().split("\n")[0],
      elementExpression: identifier ?? elementText(node.arguments[0]),
    });
  });
  return found;
}

export function formatViolation(v: DisabledClickViolation): string {
  return `${v.file}:${v.line}: click on "${v.label}", a control the application can disable, with no earlier `
    + "`await waitFor(() => expect(<the same element>).toBeEnabled())` (or toBeDisabled for a deliberate click on a disabled control)";
}
