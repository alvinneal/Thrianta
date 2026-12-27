import { useEffect, useMemo, useRef, useState } from "react";
import type { Data } from "./data";
import { count } from "./data";

// Calm lines that bend around the agents on this computer. The forms are never
// drawn, only their effect; what needs a look is red. The same picture as
// "Thrianta disturbance" and the branch feat/live-picture, with live data.

type Spot = [u: number, v: number]; // along the lines and across them, 0 to 1
type Form = { u: number; v: number; r: number; a: number; s: number };

// Each new one lands in the widest gap that is left (the R2 sequence), so the
// others stay where they are.
const spread = (k: number, u: number, v: number): Spot => [0.13 + 0.74 * ((u + k * 0.7549) % 1), 0.21 + 0.58 * ((v + k * 0.5698) % 1)];
const inside = (x: number) => Math.max(0.12, Math.min(0.88, x));
const smooth = (x: number) => x * x * (3 - 2 * x);

function model(d: Data) {
  const agents = d.nodes.filter((n) => n.kind === "Agent").sort((a, b) => (a.id < b.id ? -1 : 1));
  const things = d.nodes.filter((n) => n.column > 0 && d.links.some(([from, to]) => to === n.id && agents.some((a) => a.id === from)));
  const reach = agents.map((a) => things.flatMap((t, i) => (d.links.some(([from, to]) => from === a.id && to === t.id) ? [i] : [])));
  const marks = d.problems.slice(0, 40).map((p) => ({ p, agent: agents.findIndex((a, i) => a.id === p.node || reach[i].some((t) => things[t].id === p.node) || p.title.startsWith(a.name + " ")) }));
  return { agents, things, reach, marks };
}

export function Disturbance({ data, onOpen, onProblem }: { data: Data; onOpen: () => void; onProblem: (title: string) => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [scene, setScene] = useState(0);
  const [over, setOver] = useState<{ text: string; title?: string } | null>(null);
  // Live data come often, but the picture changes only when its content does.
  const key = JSON.stringify([data.nodes.map((n) => [n.id, n.on]), data.links, data.problems.map((p) => p.title)]);
  const m = useMemo(() => model(data), [key]); // eslint-disable-line
  const at = useRef({ scene, over });
  at.current = { scene, over };

  const { agents, things } = m, one = agents.length === 1, n = data.problems.length, urgent = data.problems.filter((p) => p.urgent).length;
  const lines: [string, string][] = [
    ["Everything looks still.", "But is it?"],
    agents.length ? [count(agents.length, "AI agent") + (one ? " is" : " are") + " on this computer.", `${agents.filter((a) => a.on).length} of them ran at the last scan.`] : ["No AI agent was found here.", data.scan ? "" : "Run “thrianta scan” to look for them."],
    things.length ? [`They reach further than you would think.`, `${count(things.length, "server, key or service", "servers, keys and services")} can be used by them.`] : ["Nothing is connected to them.", ""],
    n ? [`${count(n, "thing")} to check${urgent ? `, ${urgent} of them now` : ""}.`, "Point at a red mark to see what it is."] : ["Nothing to check.", "That holds for what Thrianta can see."],
  ];
  const line = over ? [over.text, ""] : lines[scene];

  useEffect(() => {
    const cv = canvas.current!, cx = cv.getContext("2d")!;
    const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const { agents, things, reach, marks } = m;
    const crowd = 1 / Math.sqrt(Math.max(1, agents.length / 4));
    const forms = agents.map((_, k) => [...spread(k, 0.22, 0.36), (0.22 + 0.09 * Math.min(1, reach[k].length / 6)) * crowd] as const);
    let W = 0, H = 0, tall = false, U = 0, V = 0, B = 0, gap = 0, ink = "", red = "", frame = 0, last = 0, moved = performance.now();
    let point: Spot | null = null, spots: Spot[] = [], links: [number, number][] = [], places: [number, number, number, number][] = [];
    const now = { all: 0, reach: 0, fresh: 0, near: agents.map(() => 0) };

    const size = () => {
      const d = Math.min(devicePixelRatio || 1, 2), box = cv.getBoundingClientRect();
      W = box.width; H = box.height; tall = W < H * 0.95;
      cv.width = W * d; cv.height = H * d; cx.setTransform(d, 0, 0, d, 0, 0);
      U = tall ? H : W; V = tall ? W : H; B = Math.min(V, U * 0.62); gap = Math.max(6.5, V / 76);
      spots = []; links = [];
      reach.forEach((l, i) => l.forEach((t, k) => {
        links.push([i, t]);
        if (spots[t]) return;
        const own = forms.filter((_, j) => reach[j].includes(t)), mid = (n: 0 | 1) => own.reduce((s, f) => s + f[n], 0) / own.length;
        const w = k * 2.4 + i * 1.3 + 0.6, far = B * (0.36 + 0.05 * (k % 3)) * (own.length > 1 ? 0.4 : 1) * Math.max(0.6, crowd);
        spots[t] = [inside(mid(0) + (Math.cos(w) * far) / U), inside(mid(1) + (Math.sin(w) * far) / V)];
      }));
      places = [];
      marks.forEach((x, k) => {
        const f = forms[x.agent];
        let u = 0, v = 0;
        for (let n = 0; n < 24; n++) { // the next place if another mark is there
          const w = k * 2.4 + 0.9 + n * 0.7, far = f ? f[2] * B * (0.8 + n * 0.04) : 0;
          [u, v] = f ? [inside(f[0] + (Math.cos(w) * far) / U), inside(f[1] + (Math.sin(w) * far) / V)] : spread(k + n * 7, 0.81, 0.62);
          if (places.every((q) => Math.abs(q[0] - u) > 0.12 || Math.abs(q[1] - v) > 0.12)) break;
        }
        places.push([u, v, 0.06 + 0.025 * ((k * 2) % 3), 1 + (k % 2)]);
      });
    };
    const colours = () => { const c = getComputedStyle(cv); ink = c.getPropertyValue("--art-ink"); red = c.getPropertyValue("--art-red"); };

    const draw = (t: number) => {
      const F: Form[] = [];
      forms.forEach((f, i) => {
        const s = Math.max(now.all, now.near[i]), breath = calm || !agents[i].on ? 1 : 1 + 0.05 * Math.sin(t / 1100 + i * 1.9), r = f[2] * B * (0.62 + 0.38 * now.reach);
        const a = (agents[i].on ? 0.43 : 0.26) * r * s * breath;
        if (a > 0.05) F.push({ u: f[0] * U, v: f[1] * V, r, a, s: r * 0.16 });
      });
      const p = now.reach;
      if (p > 0.01) {
        for (const [a, b] of links) {
          const A = forms[a], Z = spots[b], du = (Z[0] - A[0]) * U, dv = (Z[1] - A[1]) * V, w = 0.1 * B * Math.max(0.6, crowd), n = Math.max(2, Math.ceil(Math.hypot(du, dv) / (w * 0.6)));
          for (let k = 1; k < n; k++) { const e = Math.max(0, Math.min(1, p * n - k + 0.5)); if (e) F.push({ u: A[0] * U + (du * k) / n, v: A[1] * V + (dv * k) / n, r: w, a: 0.02 * B * crowd * smooth(e), s: w * 0.35 }); }
        }
        for (const z of spots) { const r = 0.085 * B * Math.max(0.6, crowd); F.push({ u: z[0] * U, v: z[1] * V, r, a: 0.42 * r * crowd * Math.max(0, p * 2 - 1), s: r * 0.18 }); }
      }
      const born = places.map((_, i) => smooth(Math.max(0, Math.min(1, now.fresh * 2 - ((i * 5) % 12) / 12)))); // one by one, out of order
      places.forEach((q, i) => { if (born[i] > 0.01) { const r = B * (0.05 + 0.02 * q[3]); F.push({ u: q[0] * U, v: q[1] * V, r, a: 0.3 * r * born[i], s: r * 0.3 }); } });

      // The lines are squeezed at the edges and never cross.
      const n = Math.floor(V / gap), pad = (V - (n - 1) * gap) / 2, step = 5, len = Math.ceil(U / step) + 1, rows: Float32Array[] = [];
      for (let i = 0; i < n; i++) {
        const v = pad + i * gap, G = F.filter((f) => Math.abs(v - f.v) < f.r * 2.65), row = new Float32Array(len);
        for (let j = 0; j < len; j++) {
          let o = 0;
          for (const f of G) { const x = j * step - f.u, y = v - f.v, q = (x * x + y * y) / (f.r * f.r); if (q < 7) o += f.a * Math.tanh(y / f.s) * Math.exp(-q); }
          const room = o < 0 ? v : V - v, w = v + room * Math.tanh(o / room);
          row[j] = i ? Math.max(w, rows[i - 1][j] + 1.3) : w;
        }
        rows.push(row);
      }
      for (let i = n - 1; i >= 0; i--) for (let j = 0; j < len; j++) rows[i][j] = Math.min(rows[i][j], i < n - 1 ? rows[i + 1][j] - 1.3 : V - 1);
      const stroke = (i: number, from: number, to: number) => {
        cx.beginPath();
        for (let j = Math.max(0, Math.round(from / step)), z = Math.min(len - 1, Math.round(to / step)); j <= z; j++) if (tall) cx.lineTo(rows[i][j], j * step); else cx.lineTo(j * step, rows[i][j]);
        cx.stroke();
      };
      cx.clearRect(0, 0, W, H);
      cx.lineJoin = "round"; cx.lineCap = "butt"; cx.strokeStyle = ink; cx.lineWidth = 1.1; cx.globalAlpha = 1 - (places.length ? 0.5 : 0) * now.fresh;
      for (let i = 0; i < n; i++) stroke(i, 0, U + step);
      cx.globalAlpha = 1; cx.strokeStyle = red; cx.lineCap = "round"; cx.lineWidth = 2.4;
      places.forEach(([u, v, long, side], i) => {
        if (born[i] < 0.01) return;
        const mid = Math.round((v * V - pad) / gap);
        for (let k = -side; k <= side; k++) {
          if (mid + k < 0 || mid + k >= n) continue;
          const half = ((long * U) / 2) * born[i] * (1 - 0.3 * Math.abs(k)), c = u * U + ((k * 7) % 3) * long * U * 0.09;
          stroke(mid + k, c - half, c + half);
        }
      });
    };

    const look = () => {
      let best: { text: string; title?: string } | null = null;
      const s = at.current.scene;
      if (point && s) {
        const near = (l: readonly (readonly number[])[], size: (x: readonly number[]) => number) => { let i = -1, d = 1; l.forEach((f, k) => { const q = Math.hypot(point![0] - f[0] * U, point![1] - f[1] * V) / size(f); if (q < d) { d = q; i = k; } }); return i; };
        let i = s > 2 ? near(places, () => 34) : -1;
        if (i >= 0) best = { text: marks[i].p.title + ".", title: marks[i].p.title };
        else if (s > 1 && (i = near(spots, () => Math.max(24, 0.1 * B * crowd))) >= 0) best = { text: `${things[i].name}, ${things[i].kind.toLowerCase()} for ${agents.filter((_, k) => reach[k].includes(i)).map((a) => a.name).join(", ")}.` };
        else if ((i = near(forms, (f) => f[2] * B * 1.1)) >= 0) best = { text: `${agents[i].name}, ${agents[i].status}. ${reach[i].length ? "It can use " + count(reach[i].length, "server, key or service", "servers, keys and services") + "." : "Nothing is connected to it."}` };
      }
      if (best?.text !== at.current.over?.text) setOver(best);
    };
    const ease = (v: number, to: number, ms: number, dt: number) => (calm ? to : Math.abs(to - v) < 0.0005 ? to : v + (to - v) * (1 - Math.exp(-dt / ms)));
    const tick = (t: number) => {
      const dt = Math.min(250, t - last), s = at.current.scene;
      last = t;
      now.all = ease(now.all, s > 0 ? 1 : 0, 650, dt); now.reach = ease(now.reach, s > 1 ? 1 : 0, 1100, dt); now.fresh = ease(now.fresh, s > 2 ? 1 : 0, 900, dt);
      let g = point;
      if (!g && !calm && t - moved > 2200) { const k = (t - moved - 2200) / 3400; g = [U * (0.5 - 0.42 * Math.cos(k)), V * (0.5 + 0.2 * Math.sin(k * 1.7))]; }
      forms.forEach((f, i) => { let to = 0; if (!s && g) { const x = g[0] - f[0] * U, y = g[1] - f[1] * V; to = Math.min(1, 1.25 * Math.exp(-(x * x + y * y) / (B * B * 0.1))); } now.near[i] = ease(now.near[i], to, 260, dt); });
      draw(t);
      frame = requestAnimationFrame(tick);
    };
    const move = (e: PointerEvent) => { const b = cv.getBoundingClientRect(), x = e.clientX - b.left, y = e.clientY - b.top; point = tall ? [y, x] : [x, y]; moved = performance.now(); look(); };
    const leave = () => { point = null; moved = performance.now(); look(); };
    const watch = new MutationObserver(colours), sizes = new ResizeObserver(size);
    watch.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    sizes.observe(cv);
    cv.addEventListener("pointermove", move); cv.addEventListener("pointerdown", move); cv.addEventListener("pointerleave", leave);
    size(); colours(); frame = requestAnimationFrame(tick);
    return () => { cancelAnimationFrame(frame); watch.disconnect(); sizes.disconnect(); cv.removeEventListener("pointermove", move); cv.removeEventListener("pointerdown", move); cv.removeEventListener("pointerleave", leave); };
  }, [m]);

  useEffect(() => {
    const f = (e: KeyboardEvent) => { if (e.key === "ArrowRight") setScene((s) => Math.min(3, s + 1)); if (e.key === "ArrowLeft") setScene((s) => Math.max(0, s - 1)); };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  }, []);

  return (
    <main className="fixed inset-0 flex flex-col bg-art text-art-ink">
      <canvas ref={canvas} role="img" aria-label="Fine parallel lines that bend around the agents on this computer" onClick={() => over?.title && onProblem(over.title)} className={"min-h-0 w-full flex-1 touch-none " + (over?.title ? "cursor-pointer" : "")} />
      <footer className="flex min-h-32 flex-wrap items-center justify-between gap-x-10 gap-y-4 px-6 py-6 md:px-12">
        <h1 aria-live="polite" className="min-w-0 flex-1 basis-80 text-2xl leading-snug font-medium text-balance break-words">{line[0]} <span className="opacity-70">{line[1]}</span></h1>
        <div className="flex gap-3">
          <button type="button" onClick={() => setScene((scene + 1) % 4)} className="h-11 rounded-md border border-current/35 px-5 font-medium hover:border-current">{scene === 3 ? "Again" : "Next"}</button>
          <button type="button" onClick={onOpen} className="h-11 rounded-md bg-art-ink px-5 font-medium text-art hover:opacity-85">Open dashboard</button>
        </div>
      </footer>
    </main>
  );
}
