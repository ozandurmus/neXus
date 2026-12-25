/**
 * Where the Network map's boxes go, and which part of it is shown first. Pure: the same drawing and canvas shape give the
 * same positions, whatever order the data arrives in; no random start and no iteration until it settles.
 */
import type { Drawing } from "./mapModel";

export const COLUMN_WIDTH = 210;
export const ROW_HEIGHT = 130;
export const UNIT_WIDTH = 184;
export const UNIT_HEIGHT = 64;
const GROUP_GAP = 80;
/** Between sibling branches, in cells. */
const BRANCH_GAP = 0.25;

/** Unit names are 13 px and every other line 12 px at zoom 1: from this zoom on, nothing is under 11 px on screen. */
export const READABLE_ZOOM = 11 / 12;
/** Below this zoom only shapes are drawn, and the name of the points most routes leave by. */
export const LOW_ZOOM = 0.75;

export interface Position { readonly x: number; readonly y: number }
export interface CanvasShape { readonly width: number; readonly height: number }

/** One connected group: its box in drawing coordinates, its most connected node and how many units it holds. */
export interface LayoutGroup extends Position, CanvasShape {
  readonly root: string;
  readonly units: number;
}
export interface Layout {
  readonly positions: ReadonlyMap<string, Position>;
  /** Largest group (by units) first. */
  readonly groups: readonly LayoutGroup[];
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** A rectangle of cells with the nodes placed in it. */
interface Block { readonly width: number; readonly height: number; readonly cells: readonly (readonly [string, number, number])[] }

/** Puts blocks side by side in shelves of at most the canvas-shaped width, each shelf centred. */
function shelve(blocks: readonly Block[], aspect: number): Block {
  const cellShape = ROW_HEIGHT / COLUMN_WIDTH;
  const area = blocks.reduce((sum, b) => sum + (b.width + BRANCH_GAP) * b.height, 0);
  const limit = Math.max(Math.sqrt(area * aspect * cellShape), ...blocks.map((b) => b.width));
  const shelves: { blocks: Block[]; width: number; height: number }[] = [];
  for (const block of blocks) {
    const last = shelves[shelves.length - 1];
    if (last && last.width + BRANCH_GAP + block.width <= limit) {
      last.blocks.push(block);
      last.width += BRANCH_GAP + block.width;
      last.height = Math.max(last.height, block.height);
    } else shelves.push({ blocks: [block], width: block.width, height: block.height });
  }
  const width = Math.max(...shelves.map((s) => s.width));
  const cells: (readonly [string, number, number])[] = [];
  let y = 0;
  for (const shelf of shelves) {
    let x = (width - shelf.width) / 2;
    for (const block of shelf.blocks) {
      for (const [id, cx, cy] of block.cells) cells.push([id, x + cx, y + cy]);
      x += block.width + BRANCH_GAP;
    }
    y += shelf.height;
  }
  return { width, height: y, cells };
}

/** The nodes that hang on one parent and nothing else below them, together, in a grid of the canvas's shape. */
function leafGrid(ids: readonly string[], aspect: number): Block {
  const columns = Math.min(ids.length, Math.max(1, Math.ceil(Math.sqrt(ids.length * aspect * (ROW_HEIGHT / COLUMN_WIDTH)))));
  return {
    width: columns, height: Math.ceil(ids.length / columns),
    cells: ids.map((id, i) => [id, i % columns, Math.floor(i / columns)] as const),
  };
}

function branch(id: string, children: ReadonlyMap<string, readonly string[]>, aspect: number): Block {
  const kids = children.get(id) ?? [];
  if (kids.length === 0) return { width: 1, height: 1, cells: [[id, 0, 0]] };
  const leaves = kids.filter((k) => !children.has(k));
  const deeper = kids.filter((k) => children.has(k)).map((k) => branch(k, children, aspect))
    .map((block, order) => ({ block, order }))
    .sort((a, b) => b.block.cells.length - a.block.cells.length || a.order - b.order)
    .map((x) => x.block);
  const below = shelve([...(leaves.length ? [leafGrid(leaves, aspect)] : []), ...deeper], aspect);
  return {
    width: below.width, height: below.height + 1,
    cells: [[id, (below.width - 1) / 2, 0], ...below.cells.map(([n, x, y]) => [n, x, y + 1] as const)],
  };
}

/**
 * Connected groups, each a tree from its most connected node: what hangs on a point stays together under it, and a
 * group's rows are wrapped to the canvas's shape. The groups are then shelved, the one with the most units first.
 */
export function layoutDrawing(drawing: Drawing, aspect = 1.6): Layout {
  const node = new Map(drawing.nodes.map((n) => [n.id, n]));
  const order = (a: string, b: string) => byText(`${node.get(a)!.sortKey}|${a}`, `${node.get(b)!.sortKey}|${b}`);
  const next = new Map<string, Set<string>>(drawing.nodes.map((n) => [n.id, new Set<string>()]));
  for (const e of drawing.edges) {
    if (!node.has(e.a) || !node.has(e.b)) continue;
    next.get(e.a)!.add(e.b);
    next.get(e.b)!.add(e.a);
  }
  const degree = (id: string) => next.get(id)!.size;
  /** A point or a network gathers what hangs on it before a unit does. */
  const gathers = (a: string, b: string) => Number(node.get(a)!.kind === "unit") - Number(node.get(b)!.kind === "unit")
    || degree(b) - degree(a) || order(a, b);
  const seen = new Set<string>();
  const groups: { block: Block; root: string; units: number }[] = [];
  const roots = [...node.keys()].sort((a, b) => degree(b) - degree(a) || order(a, b));
  for (const root of roots) {
    if (seen.has(root)) continue;
    seen.add(root);
    const children = new Map<string, string[]>();
    let units = node.get(root)!.kind === "unit" ? 1 : 0;
    let layer = [root];
    while (layer.length) {
      const above = new Set(layer);
      const found = new Set<string>();
      for (const id of layer) for (const other of next.get(id)!) if (!seen.has(other)) found.add(other);
      layer = [...found].sort(order);
      for (const id of layer) {
        seen.add(id);
        if (node.get(id)!.kind === "unit") units += 1;
        const parent = [...next.get(id)!].filter((o) => above.has(o)).sort(gathers)[0];
        const list = children.get(parent);
        if (list) list.push(id); else children.set(parent, [id]);
      }
    }
    groups.push({ block: branch(root, children, aspect), root, units });
  }
  groups.sort((a, b) => b.units - a.units || b.block.cells.length - a.block.cells.length || order(a.root, b.root));
  const sized = groups.map((g) => ({ ...g, width: g.block.width * COLUMN_WIDTH, height: g.block.height * ROW_HEIGHT }));
  const area = sized.reduce((sum, g) => sum + (g.width + GROUP_GAP) * (g.height + GROUP_GAP), 0);
  const shelfWidth = Math.max(Math.sqrt(area * aspect), ...sized.map((g) => g.width), 0);
  const positions = new Map<string, Position>();
  const placed: LayoutGroup[] = [];
  let x = 0;
  let y = 0;
  let shelfHeight = 0;
  for (const group of sized) {
    if (x > 0 && x + group.width > shelfWidth) {
      x = 0;
      y += shelfHeight + GROUP_GAP;
      shelfHeight = 0;
    }
    for (const [id, cx, cy] of group.block.cells) positions.set(id, { x: x + cx * COLUMN_WIDTH, y: y + cy * ROW_HEIGHT });
    placed.push({ x, y, width: group.width, height: group.height, root: group.root, units: group.units });
    x += group.width + GROUP_GAP;
    shelfHeight = Math.max(shelfHeight, group.height);
  }
  return { positions, groups: placed };
}

/**
 * Positions for what was opened on top of the start drawing, without moving anything in it: a closed unit goes below the
 * drawing, a unit's exits in short rows under it.
 */
export function placeOpened(positions: ReadonlyMap<string, Position>, opened: Drawing): ReadonlyMap<string, Position> {
  const added = opened.nodes.filter((n) => !positions.has(n.id)).sort((a, b) => byText(a.sortKey, b.sortKey));
  if (added.length === 0) return positions;
  const out = new Map(positions);
  const bottom = Math.max(-ROW_HEIGHT, ...[...positions.values()].map((p) => p.y));
  const perRow = 4;
  added.filter((n) => n.kind === "unit").forEach((unit, i) => {
    out.set(unit.id, { x: i * COLUMN_WIDTH * perRow, y: bottom + ROW_HEIGHT * 1.5 });
  });
  const under = new Map<string, string[]>();
  for (const point of added.filter((n) => n.kind !== "unit")) {
    const anchor = opened.edges.find((e) => e.b === point.id && out.has(e.a))?.a ?? "";
    const list = under.get(anchor);
    if (list) list.push(point.id); else under.set(anchor, [point.id]);
  }
  for (const [anchor, ids] of under) {
    const at = out.get(anchor) ?? { x: 0, y: bottom + ROW_HEIGHT };
    ids.forEach((id, i) => {
      const row = Math.floor(i / perRow);
      const inRow = Math.min(perRow, ids.length - row * perRow);
      out.set(id, { x: at.x + (i % perRow - (inRow - 1) / 2) * COLUMN_WIDTH, y: at.y + ROW_HEIGHT * (0.75 + row * 0.75) });
    });
  }
  return out;
}

/**
 * The first view: the largest group, as large as fits but never so small that names cannot be read. A group wider or
 * taller than the canvas is shown from its top, around its most connected node; "Show all" fits everything.
 */
export function firstViewport(layout: Layout, canvas: CanvasShape): { readonly x: number; readonly y: number; readonly zoom: number } {
  const group = layout.groups[0];
  if (!group) return { x: 0, y: 0, zoom: 1 };
  const pad = 24;
  const width = group.width - (COLUMN_WIDTH - UNIT_WIDTH);
  const height = group.height - (ROW_HEIGHT - UNIT_HEIGHT);
  const fit = Math.min((canvas.width - 2 * pad) / width, (canvas.height - 2 * pad) / height);
  const zoom = Math.min(1, Math.max(READABLE_ZOOM, fit));
  const root = layout.positions.get(group.root);
  const centreX = width * zoom <= canvas.width - 2 * pad || !root ? group.x + width / 2 : root.x + UNIT_WIDTH / 2;
  const y = height * zoom <= canvas.height - 2 * pad ? canvas.height / 2 - (group.y + height / 2) * zoom : pad - group.y * zoom;
  return { x: canvas.width / 2 - centreX * zoom, y, zoom };
}

/** The canvas the drawing is laid out for, from the window: its rows follow this shape. */
export function canvasShape(windowWidth: number, windowHeight: number): CanvasShape {
  return { width: Math.max(640, windowWidth - 120), height: Math.max(460, Math.round(windowHeight * 0.7)) };
}
