import { type Mesh, SphereGeometry, Vector3 } from "three";
import { boardTop, box, createStage, type Handlers, thing } from "./stage";
import { lines, type Shelves } from "./shelf-data";

// Things in rows, one row for each group: tools as blocks, or notes as sheets.

export type View = { set: (s: Shelves, chosen: string) => void; turn: (angle: number) => void; redraw: () => void; end: () => void };

export const startAngle = 0.12;

export function createView(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: Handlers, rows: number, across: number, full: boolean): View {
  const gap = 1.72, wide = across * gap + 2.6, row = full ? 1.3 : 1.72, deep = Math.max(5.2, rows * row + 0.9), head = 1.2 - wide / 2;
  let bases: { id: string; o: Mesh }[] = [], tops: [number, number, number][] = [], shape = "";
  const stage = createStage(canvas, labels, on, {
    size: [wide, deep], first: startAngle, view: [0.76, 0.65], points: () => tops, step: () => false, paint: () => paint(),
    room: () => (innerWidth < 640 ? /* as max-sm, which hides the names */ { head: 50, below: 56, left: 14, right: 14 } : { head: 84, below: 66, left: 132, right: 24 }),
  });
  const { m, mesh, places, solid, now, next } = stage, looks = { normal: m.bar, good: m.lamp, asked: m.asked, failed: m.failed };
  const paint = () => { for (const b of bases) b.o.material = b.id === now.over || b.id === now.chosen ? m.chosen : m.dark; };
  stage.start();
  return {
    set(s, chosen) {
      const text = JSON.stringify(s);
      now.chosen = chosen;
      if (text !== shape) {
        shape = text; stage.clear(); bases = []; tops = [];
        let line = 0;
        for (const g of s.groups) {
          const list = s.items.filter((t) => t.group === g.id), n = lines(list.length, across), Z = (i: number) => (i - (rows - 1) / 2) * row - 0.12, z = Z(line), from = line, base = boardTop + 0.1;
          line += n;
          mesh(box(wide - 0.7, 0.1, n * row - 0.2, 0.05), m.body, 0, boardTop + 0.05, z + ((n - 1) * row) / 2);
          const own = (id: string) => (o: Mesh) => { if (id !== g.id || g.pick) { o.userData.id = id; solid.push(o); } };
          const foot = mesh(box(1.05, 0.05, 0.8, 0.02), m.dark, head, base + 0.025, z);
          own(g.id)(foot); bases.push({ id: g.id, o: foot });
          if (g.rack) thing(stage, "Connected server", true, head, base + 0.05, z, own(g.id));
          else { own(g.id)(mesh(box(0.84, 0.34, 0.56, 0.07), m.block, head, base + 0.22, z)); own(g.id)(mesh(box(0.6, 0.02, 0.34, 0.01), m.glass, head, base + 0.395, z)); }
          places.set(g.id, new Vector3(-wide / 2 - 0.12, base, z));
          list.forEach((t, k) => {
            const x = head + 1.65 + (k % across) * gap, z = Z(from + Math.floor(k / across)), mine = own(t.id), tile = mesh(box(1.12, 0.05, 0.8, 0.02), m.dark, x, base + 0.025, z), cap = looks[t.look];
            mine(tile); bases.push({ id: t.id, o: tile });
            const y = base + 0.05;
            let h: number;
            if (s.form === "block") {
              h = 0.12 + t.high * 1.25;
              mine(mesh(box(0.62, h, 0.5, 0.05), m.block, x, y + h / 2, z)); mine(mesh(box(0.62, 0.07, 0.5, 0.03), cap, x, y + h + 0.045, z));
              for (let n = 1; n * 0.2 < h - 0.05; n++) mesh(box(0.4, 0.025, 0.02, 0.008), m.dark, x, y + n * 0.2, z + 0.252);
              h += 0.08;
            } else if (s.form === "box") {
              h = 0.42;
              mine(mesh(box(0.86, h, 0.62, 0.05), m.block, x, y + h / 2, z)); mine(mesh(box(0.86, 0.06, 0.02, 0.008), cap, x, y + 0.28, z + 0.312));
              mesh(box(0.72, 0.02, 0.48, 0.008), t.high === 1 ? m.lamp : m.glass, x, y + h, z);
              // The lid is pushed to the side, where it hides nothing.
              const lid = mesh(box(0.9, 0.06, 0.66, 0.025), m.trace, x + t.high * 0.74, y + h + 0.035 - t.high * 0.1, z);
              lid.rotation.z = -t.high * 0.42; mine(lid);
              h += 0.07;
            } else {
              h = 0.4 + t.high * 0.75;
              for (let c = Math.min(3, t.copies ?? 1) - 1; c >= 0; c--) mine(mesh(box(0.82, h, 0.045, 0.02), c ? m.trace : m.block, x + c * 0.05, y + h / 2 + c * 0.03, z - c * 0.11));
              for (let n = 0; n * 0.12 < h - 0.32; n++) mesh(box(n % 3 === 2 ? 0.36 : 0.58, 0.03, 0.015, 0.007), m.dark, x - (n % 3 === 2 ? 0.11 : 0), y + h - 0.24 - n * 0.12, z + 0.026);
              mine(mesh(box(0.82, 0.08, 0.06, 0.02), cap, x, y + h - 0.02, z + 0.004));
            }
            if (t.look === "failed") mesh(new SphereGeometry(0.07, 18, 12), m.failed, x + 0.46, y + 0.07, z + 0.28);
            tops.push([x, y + h, z]);
            places.set(t.id, new Vector3(x, base, z + 0.44));
          });
        }
      }
      paint(); next();
    },
    turn: stage.turn, redraw: next, end: stage.end,
  };
}
