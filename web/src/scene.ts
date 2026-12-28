import { BoxGeometry, CanvasTexture, CatmullRomCurve3, CylinderGeometry, Mesh, MeshBasicMaterial, PlaneGeometry, SphereGeometry, SRGBColorSpace, TorusGeometry, TubeGeometry, Vector3 } from "three";
import { gate } from "./machine-data";
import { boardTop, box, createStage, type Handlers } from "./stage";

// This computer as an object: agents are blocks on a board, bars behind them are
// the work they did, and a trace joins an agent with each kind of work. On its
// way it goes through the gate of Thrianta, which looked at each of these actions.

export type Board = {
  agents: { id: string; on: boolean; live: boolean; alarm: 0 | 1 | 2; beat: number[] }[]; // beat: its actions over the time, 0 to 1
  lanes: { id: string; parts: number[] }[]; // stopped, normal, failed, asked: what matters most is on top
  links: { agent: string; lane: string; share: number }[];
  things: { id: string; kind: string; on: boolean; agents: string[] }[];
};
export type View = { set: (b: Board, chosen: string) => void; turn: (angle: number) => void; zoom: (z: number) => void; redraw: () => void; end: () => void };

const tall = 2.3, first = 0.34; // the angle at the start

export function createView(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: Handlers): View {
  const stage = createStage(canvas, labels, on, {
    size: [13, 7.6], first, room: () => ({ head: 136, below: 74, left: 24, right: 24 }),
    points: () => bars.map((b) => { const p = places.get(b.id)!; return [p.x, boardTop + b.to.reduce((x, y) => x + y, 0) + 0.5, p.z]; }),
    step: (k, t) => step(k, t), paint: () => paint(), ink: (c) => print(c.getPropertyValue("--soft").trim()),
  });
  const { world, parts, m, mesh, places, solid, now, calm, next, turn } = stage;

  // What is printed on the board: a fine grid, and a name for two of the rows.
  const paper = document.createElement("canvas"), ink = new CanvasTexture(paper);
  paper.width = 2500; paper.height = 1420; ink.colorSpace = SRGBColorSpace; ink.anisotropy = 8;
  const printed = new Mesh(new PlaneGeometry(12.5, 7.1), new MeshBasicMaterial({ map: ink, transparent: true, depthWrite: false }));
  printed.rotation.x = -Math.PI / 2; printed.position.y = boardTop + 0.013; world.add(printed);
  const print = (colour: string) => {
    const c = paper.getContext("2d")!, X = (x: number) => (x + 6.25) * 200, Z = (z: number) => (z + 3.55) * 200;
    c.clearRect(0, 0, paper.width, paper.height);
    c.fillStyle = c.strokeStyle = colour; c.lineWidth = 2;
    c.globalAlpha = 0.3;
    for (let x = -6; x <= 6; x += 0.25) for (let z = -3.25; z <= 3.25; z += 0.25) c.fillRect(X(x) - 1.5, Z(z) - 1.5, 3, 3);
    c.globalAlpha = 0.4;
    for (const [z, d] of [[-3.3, 1.55], [0.05, 2.3], [2.5, 0.92]]) { c.beginPath(); c.roundRect(X(-6), Z(z), 2400, d * 200, 24); c.stroke(); }
    c.globalAlpha = 0.85; c.font = '500 40px "Inter Variable", sans-serif';
    c.fillText("Agents", X(-5.9), Z(2.24)); c.fillText("Connected to them", X(-5.9), Z(3.3));
    ink.needsUpdate = true;
  };
  // The gate, with the light of Thrianta along its top.
  const gateBox = mesh(box(12, 0.3, 0.34, 0.08), m.block, 0, boardTop + 0.15, -1.3, world), strip = mesh(box(11.7, 0.03, 0.06, 0.014), m.chosen, 0, boardTop + 0.305, -1.3, world);
  gateBox.userData.id = gate; strip.castShadow = false;
  for (let i = 0; i < 5; i++) mesh(box(0.7, 0.2, 0.05, 0.02), m.glass, 1.6 + i * 0.95, 0.02, -3.79, world);

  let board: Board = { agents: [], lanes: [], links: [], things: [] }, shape = "";
  let bars: { id: string; o: Mesh[]; h: number[]; to: number[] }[] = [];
  let beats = new Map<string, Mesh[]>(), alarms = new Map<string, Mesh>();
  let traces: { agent: string; lane: string; o: Mesh; path: CatmullRomCurve3; pulse: Mesh }[] = [];
  let bases = new Map<string, Mesh>();
  const across = (i: number, n: number, width: number, most: number) => (n < 2 ? 0 : (i - (n - 1) / 2) * Math.min(most, width / (n - 1)));
  const lead = (l: Vector3[]) => new CatmullRomCurve3(l, false, "catmullrom", 0.02);

  // A server is a rack, a key or login is a lock, a service is a disc.
  const form = (kind: string, on: boolean, x: number, own: (o: Mesh) => void) => {
    if (kind === "Key or login") { own(mesh(box(0.44, 0.36, 0.26, 0.06), m.block, x, boardTop + 0.18, 3)); own(mesh(new TorusGeometry(0.13, 0.035, 12, 24, Math.PI), m.trace, x, boardTop + 0.35, 3)); return; }
    if (kind === "Service") { for (const y of [0.08, 0.24]) own(mesh(new CylinderGeometry(0.28, 0.28, 0.12, 36), m.block, x, boardTop + y, 3)); return; }
    for (const y of [0.09, 0.27]) { own(mesh(box(0.72, 0.15, 0.52, 0.04), m.block, x, boardTop + y, 3)); mesh(box(0.34, 0.03, 0.02, 0.01), m.dark, x - 0.1, boardTop + y, 3.262); mesh(new SphereGeometry(0.025, 12, 8), on ? m.lamp : m.off, x + 0.26, boardTop + y, 3.265); }
  };

  const build = () => {
    stage.clear(); bars = []; traces = []; bases = new Map(); places.set(gate, new Vector3(6.25, boardTop + 0.36, -1.3)); solid.push(gateBox); beats = new Map(); alarms = new Map();
    const own = (id: string, o: Mesh) => { o.userData.id = id; solid.push(o); };
    const xa = new Map<string, number>(), xl = new Map<string, number>(), na = board.agents.length;
    board.agents.forEach((a, i) => {
      const x = across(i, na, 10, 2.3), w = Math.min(1.65, 11 / Math.max(1, na) - 0.35);
      xa.set(a.id, x);
      const base = mesh(box(w + 0.22, 0.09, 1.62, 0.04), m.dark, x, boardTop + 0.04, 1.15);
      bases.set(a.id, base); own(a.id, base);
      own(a.id, mesh(box(w, 0.72, 1.4, 0.12), m.block, x, boardTop + 0.44, 1.15));
      for (let k = 0; k < 4; k++) mesh(box(w * 0.62, 0.05, 0.05, 0.02), m.dark, x - w * 0.1, boardTop + 0.24 + k * 0.12, 1.855);
      mesh(new SphereGeometry(0.055, 16, 12), a.on ? m.lamp : m.off, x + w * 0.36, boardTop + 0.62, 1.86);
      // On its screen: when it worked.
      mesh(box(w * 0.84, 0.03, 0.86, 0.015), m.glass, x, boardTop + 0.81, 1.2);
      const n = a.beat.length, step = (w * 0.74) / n;
      beats.set(a.id, a.beat.map((_, k) => { const o = mesh(new BoxGeometry(step * 0.62, 0.02, 1), m.beat, x + (k - (n - 1) / 2) * step, boardTop + 0.835, 1.2); o.castShadow = false; return o; }));
      const lamp = mesh(new SphereGeometry(0.1, 20, 14), m.asked, x + w * 0.38, boardTop + 0.86, 1.72);
      alarms.set(a.id, lamp);
      places.set(a.id, new Vector3(x, boardTop + 1.0, 1.15));
    });
    board.lanes.forEach((l, i) => {
      const x = across(i, board.lanes.length, 10.4, 2.3);
      xl.set(l.id, x);
      const base = mesh(box(1.3, 0.1, 1.3, 0.05), m.dark, x, boardTop + 0.05, -2.52);
      bases.set(l.id, base); own(l.id, base);
      const o = [m.stopped, m.bar, m.failed, m.asked].map((k) => mesh(box(1, 1, 1, 0.05), k, x, 0, -2.52));
      for (const k of o) own(l.id, k);
      bars.push({ id: l.id, o, h: [0, 0, 0, 0], to: [0, 0, 0, 0] });
      places.set(l.id, new Vector3(x, boardTop + 0.4, -2.52));
    });
    board.links.forEach((k, i) => {
      const a = xa.get(k.agent)!, l = xl.get(k.lane)!, n = board.lanes.findIndex((x) => x.id === k.lane), y = boardTop + 0.03;
      const from = a + (n - (board.lanes.length - 1) / 2) * 0.17, mid = -0.12 - n * 0.14 - (i % 2) * 0.02, bend = Math.min(0.16, Math.abs(l - from) / 2) * Math.sign(l - from);
      const path = lead([new Vector3(from, y, 0.5), new Vector3(from, y, mid + 0.16), new Vector3(from + bend, y, mid), new Vector3(l - bend, y, mid), new Vector3(l, y, mid - 0.16), new Vector3(l, y, -1.92)]);
      const o = mesh(new TubeGeometry(path, 90, 0.022 + 0.035 * Math.sqrt(k.share), 8), m.trace, 0, 0, 0), pulse = mesh(new SphereGeometry(0.075, 14, 10), m.pulse, 0, 0, 0);
      pulse.visible = false; pulse.castShadow = false;
      traces.push({ agent: k.agent, lane: k.lane, o, path, pulse });
    });
    board.things.forEach((t, i) => {
      const x = across(i, board.things.length, 9.5, 1.5);
      form(t.kind, t.on, x, (o) => own(t.id, o));
      places.set(t.id, new Vector3(x, boardTop + 0.5, 3));
      for (const a of t.agents) {
        const from = xa.get(a);
        if (from === undefined) continue;
        const path = lead([new Vector3(from, boardTop + 0.03, 1.9), new Vector3(from, boardTop + 0.03, 2.3), new Vector3(x, boardTop + 0.03, 2.45), new Vector3(x, boardTop + 0.03, 2.8)]);
        traces.push({ agent: a, lane: t.id, o: mesh(new TubeGeometry(path, 40, 0.025, 8), m.trace, 0, 0, 0), path, pulse: new Mesh() });
      }
    });
  };

  const paint = () => {
    const { chosen, over } = now;
    const mine = traces.filter((t) => t.agent === chosen || t.lane === chosen);
    for (const t of traces) { t.o.material = mine.includes(t) ? m.chosen : m.trace; t.o.position.y = mine.includes(t) ? 0.012 : 0; }
    strip.material = m.chosen; gateBox.material = chosen === gate || over === gate ? m.body : m.block;
    for (const a of board.agents) {
      const l = alarms.get(a.id)!;
      l.visible = a.alarm > 0; l.material = a.alarm > 1 ? m.failed : m.asked;
      beats.get(a.id)!.forEach((o, i) => { const v = a.beat[i] ?? 0; o.visible = v > 0; o.scale.z = Math.max(0.05, v * 0.72); o.position.z = 1.56 - o.scale.z / 2; });
    }
    for (const [id, o] of bases) o.material = id === chosen || id === over ? m.chosen : m.dark;
  };

  const step = (k: number, t: number) => {
    let busy = false;
    for (const b of bars) {
      let y = boardTop + 0.1;
      b.o.forEach((o, i) => {
        if (Math.abs(b.to[i] - b.h[i]) > 0.001) { b.h[i] += (b.to[i] - b.h[i]) * k; busy = true; } else b.h[i] = b.to[i];
        o.visible = b.h[i] > 0.004;
        if (o.visible) { o.scale.set(0.86, b.h[i], 0.86); o.position.y = y + b.h[i] / 2; y += b.h[i]; }
      });
      places.get(b.id)!.y = y + 0.42;
    }
    // A light runs only where an agent did something in the last minutes.
    for (const x of traces) {
      const live = !calm && x.agent === now.chosen && x.pulse.parent === parts && !!board.agents.find((a) => a.id === x.agent)?.live;
      x.pulse.visible = live;
      if (live) { x.path.getPointAt((t / 2600 + traces.indexOf(x) * 0.23) % 1, x.pulse.position); x.pulse.position.y += 0.03; busy = true; }
    }
    return busy;
  };
  stage.start();

  return {
    set(b, c) {
      const s = JSON.stringify([b.agents.map((a) => [a.id, a.on]), b.lanes.map((l) => l.id), b.links, b.things]), old = new Map(bars.map((x) => [x.id, x]));
      board = b; now.chosen = c;
      if (s !== shape) { shape = s; build(); }
      const most = Math.max(1, ...b.lanes.map((l) => l.parts.reduce((x, y) => x + y, 0)));
      for (const x of bars) {
        const l = b.lanes.find((y) => y.id === x.id)!, o = old.get(x.id);
        if (o) x.h = o.h;
        x.to = l.parts.map((n) => (n ? Math.max(0.045, (n / most) * tall) : 0));
      }
      paint(); next();
    },
    turn, zoom: stage.zoom, redraw: next,
    end() { stage.end(); ink.dispose(); printed.material.dispose(); },
  };
}
export const startAngle = first;
