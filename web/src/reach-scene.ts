import { CatmullRomCurve3, type Mesh, SphereGeometry, TubeGeometry, Vector3 } from "three";
import { boardTop, box, createStage, type Handlers, thing } from "./stage";

// Who can use what: programs on the left, servers in the middle, keys, logins
// and services on the right, and an arc for each connection.

export type Reach = { nodes: { id: string; column: number; kind: string; on: boolean; alarm: 0 | 1 | 2 }[]; links: [string, string][] };
export type View = { set: (r: Reach, chosen: string) => void; turn: (angle: number) => void; redraw: () => void; end: () => void };

const wide = 11, first = 0.1, columns = [-3.7, 0.4, 3.8], step = boardTop + 0.14;
export const startAngle = first, headings = ["Programs", "Connected servers", "Keys, logins, services"];

export function createView(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: Handlers, rows: number): View {
  const deep = Math.max(5.6, Math.min(9.6, rows * 1.08 + 1.2));
  let bases: { id: string; o: Mesh }[] = [], arcs: { a: string; b: string; o: Mesh }[] = [], shape = "";
  const stage = createStage(canvas, labels, on, { size: [wide, deep], first, view: [0.76, 0.65], room: () => (canvas.clientWidth < 640 ? { head: 56, below: 56, left: 14, right: 14 } : { head: 64, below: 72, left: 150, right: 96 }), points: () => [[0, 1.9, -deep / 3]], step: () => false, paint: () => paint() });
  const { world, m, mesh, places, solid, now, next } = stage;
  columns.forEach((x) => mesh(box(2.1, 0.14, deep - 0.9, 0.06), m.body, x, boardTop + 0.07, 0, world));
  const paint = () => {
    const { chosen, over } = now, near = new Set([chosen, ...arcs.flatMap((x) => (x.a === chosen ? [x.b] : x.b === chosen ? [x.a] : []))]);
    for (const b of bases) b.o.material = b.id === over || near.has(b.id) ? m.chosen : m.dark;
    for (const x of arcs) x.o.material = x.a === chosen || x.b === chosen ? m.chosen : m.trace;
  };
  stage.start();
  return {
    set(r, chosen) {
      const s = JSON.stringify(r);
      now.chosen = chosen;
      if (s !== shape) {
        shape = s; stage.clear(); bases = []; arcs = [];
        const at = new Map<string, Vector3>();
        columns.forEach((x, c) => {
          places.set("h" + c, new Vector3(x, 0, deep / 2 + 0.3));
          const l = r.nodes.filter((n) => n.column === c), gap = Math.min(1.25, (deep - 1.5) / Math.max(1, l.length - 1));
          // Each one stands across from those that use it, as far as there is room.
          const wish = l.map((n, i) => { const from = r.links.filter(([a, b]) => b === n.id && at.has(a)).map(([a]) => at.get(a)!.z); return { n, z: from.length ? from.reduce((p, q) => p + q, 0) / from.length : (i - (l.length - 1) / 2) * gap }; }).sort((p, q) => p.z - q.z);
          for (let i = 1; i < wish.length; i++) wish[i].z = Math.max(wish[i].z, wish[i - 1].z + Math.min(gap, 1.08));
          const end = (deep - 1.5) / 2, push = Math.max(0, (wish.at(-1)?.z ?? 0) - end);
          for (const { n, z: w } of wish) {
            const z = w - push, own = (o: Mesh) => { o.userData.id = n.id; solid.push(o); }, base = mesh(box(1.25, 0.05, 0.72, 0.02), m.dark, x, step + 0.025, z);
            at.set(n.id, new Vector3(x, step + 0.05, z)); own(base); bases.push({ id: n.id, o: base });
            if (c) thing(stage, n.kind, n.on, x, step + 0.05, z, own);
            else {
              own(mesh(box(1.05, 0.4, 0.56, 0.08), m.block, x, step + 0.25, z));
              mesh(box(0.72, 0.02, 0.32, 0.01), m.glass, x, step + 0.455, z);
              for (let k = 0; k < 3; k++) mesh(box(0.55, 0.035, 0.03, 0.012), m.dark, x - 0.12, step + 0.16 + k * 0.08, z + 0.282);
              mesh(new SphereGeometry(0.035, 14, 10), n.on ? m.lamp : m.off, x + 0.36, step + 0.32, z + 0.285);
            }
            if (n.alarm) mesh(new SphereGeometry(0.085, 18, 12), n.alarm > 1 ? m.failed : m.asked, x + 0.46, step + 0.54, z + 0.16);
            places.set(n.id, new Vector3(x + (c ? 0.78 : -0.82), step + 0.2, z));
          }
        });
        for (const [a, b] of r.links) {
          const p = at.get(a), q = at.get(b);
          if (!p || !q) continue;
          const same = p.x === q.x, high = same ? 0.5 : 0.75 + Math.abs(q.x - p.x) * 0.06;
          const path = new CatmullRomCurve3([new Vector3(p.x + (same ? -0.4 : 0.52), p.y + 0.25, p.z), new Vector3(same ? p.x - 1 : p.x + (q.x - p.x) * 0.33, p.y + high, p.z + (q.z - p.z) * 0.3), new Vector3(same ? p.x - 1 : p.x + (q.x - p.x) * 0.67, p.y + high, p.z + (q.z - p.z) * 0.7), new Vector3(q.x - 0.38, q.y + 0.2, q.z)]);
          arcs.push({ a, b, o: mesh(new TubeGeometry(path, 60, 0.035, 10), m.trace, 0, 0, 0) });
        }
      }
      paint(); next();
    },
    turn: stage.turn, redraw: next, end: stage.end,
  };
}
