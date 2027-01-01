import { BoxGeometry, Mesh, Vector3 } from "three";
import { boardTop, box, createStage, type Handlers } from "./stage";

// Time from left to right, a kind of work in each row, and the height is how
// much was done. Each block is a button for its time and kind.

export type Cell = { id: string; lane: number; bin: number; parts: number[] }; // stopped, normal, failed, asked
export type Ground = { lanes: string[]; bins: number; cells: Cell[]; marks: { id: string; at: number }[] }; // at: 0 to 1 along the time
export type View = { set: (g: Ground, chosen: string) => void; turn: (angle: number) => void; zoom: (z: number) => void; redraw: () => void; end: () => void };

const wide = 17.5, deep = 6.2, tall = 1.9, first = 0.1;

export function createView(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: Handlers): View {
  let blocks: { o: Mesh[]; h: number[]; to: number[]; id: string }[] = [], rows: { id: string; o: Mesh }[] = [], shape = "";
  const stage = createStage(canvas, labels, on, {
    size: [wide, deep], first, room: () => ({ head: 14, below: 66, left: 132, right: 24 }),
    points: () => blocks.map((b) => { const p = places.get(b.id)!; return [p.x, boardTop + b.to.reduce((x, y) => x + y, 0), p.z]; }),
    step(k) {
      let busy = false;
      for (const b of blocks) {
        let y = boardTop + 0.06;
        b.o.forEach((o, i) => {
          if (Math.abs(b.to[i] - b.h[i]) > 0.001) { b.h[i] += (b.to[i] - b.h[i]) * k; busy = true; } else b.h[i] = b.to[i];
          o.visible = b.h[i] > 0.004;
          if (o.visible) { o.scale.y = b.h[i]; o.position.y = y + b.h[i] / 2; y += b.h[i]; }
        });
        places.get(b.id)!.y = y;
      }
      return busy;
    },
    paint: () => paint(),
  });
  const { m, mesh, places, solid, now, next } = stage;
  const paint = () => {
    const { over, chosen } = now;
    for (const r of rows) r.o.material = r.id === chosen || r.id === over ? m.block : m.dark;
    for (const b of blocks) [m.stopped, m.bar, m.failed, m.asked].forEach((x, i) => { b.o[i].material = b.id === over ? m.chosen : x; });
  };
  stage.start();

  return {
    set(g, chosen) {
      const s = JSON.stringify([g.lanes, g.bins, g.cells.map((c) => c.id), g.marks]), old = new Map(blocks.map((b) => [b.id, b.h]));
      now.chosen = chosen;
      const step = (wide - 1) / g.bins, row = (deep - 0.8) / g.lanes.length, X = (f: number) => (f - 0.5) * (wide - 1), Z = (i: number) => (i + 0.5) * row - (deep - 0.8) / 2 - 0.1;
      if (s !== shape) {
        shape = s; stage.clear();
        rows = g.lanes.map((id, i) => {
          const o = mesh(box(wide - 0.8, 0.05, row - 0.14, 0.02), m.dark, 0, boardTop + 0.025, Z(i));
          o.userData.id = id; solid.push(o); places.set(id, new Vector3(-wide / 2 - 0.15, boardTop, Z(i)));
          return { id, o };
        });
        blocks = g.cells.map((c) => {
          const x = X((c.bin + 0.5) / g.bins), z = Z(c.lane);
          places.set(c.id, new Vector3(x, boardTop, z));
          return { id: c.id, h: old.get(c.id) ?? [0, 0, 0, 0], to: [0, 0, 0, 0], o: [0, 1, 2, 3].map(() => { const o = mesh(new BoxGeometry(step * 0.8, 1, Math.min(row * 0.6, 0.6)), m.bar, x, 0, z); o.userData.id = c.id; solid.push(o); return o; }) };
        });
        for (const k of g.marks) places.set(k.id, new Vector3(X(k.at), 0.1, deep / 2 + 0.25));
      }
      const most = Math.max(1, ...g.cells.map((c) => c.parts.reduce((x, y) => x + y, 0)));
      blocks.forEach((b, i) => { b.to = g.cells[i].parts.map((n) => (n ? Math.max(0.05, (n / most) * tall) : 0)); });
      paint(); next();
    },
    turn: stage.turn, zoom: stage.zoom, redraw: next, end: stage.end,
  };
}
export const startAngle = first;
