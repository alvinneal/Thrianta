import {
  ACESFilmicToneMapping, BoxGeometry, CanvasTexture, CatmullRomCurve3, Color, CylinderGeometry, DirectionalLight, Group, HemisphereLight, Mesh, MeshBasicMaterial, MeshStandardMaterial, type Object3D,
  PCFShadowMap, PerspectiveCamera, PlaneGeometry, PMREMGenerator, PointLight, Raycaster, Scene, ShadowMaterial, SphereGeometry, SRGBColorSpace, TorusGeometry, TubeGeometry, Vector2, Vector3, WebGLRenderer,
} from "three";
import { gate } from "./machine-data";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

// This computer as an object: agents are blocks on a board, bars behind them are
// the work they did, and a trace joins an agent with each kind of work. On its
// way it goes through the gate of Thrianta, which looked at each of these actions.

export type Board = {
  agents: { id: string; on: boolean; live: boolean; alarm: 0 | 1 | 2; beat: number[] }[]; // beat: its actions over the time, 0 to 1
  lanes: { id: string; parts: number[] }[]; // stopped, normal, failed, asked: what matters most is on top
  links: { agent: string; lane: string; share: number }[];
  things: { id: string; kind: string; on: boolean; agents: string[] }[];
};
export type View = { set: (b: Board, chosen: string) => void; turn: (angle: number) => void; zoom: (z: number) => void; end: () => void };

const boardTop = 0.31, tall = 2.3, first = 0.34; // the angle at the start
export const limits = [-1.15, 1.15] as const;

export function createView(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: { pick: (id: string) => void; turned: (angle: number) => void; over: (id: string) => void }): View {
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: "low-power" });
  renderer.toneMapping = ACESFilmicToneMapping;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = PCFShadowMap;
  const scene = new Scene(), camera = new PerspectiveCamera(26, 1, 0.1, 100), world = new Group(), parts = new Group();
  const pm = new PMREMGenerator(renderer), room = new RoomEnvironment();
  scene.environment = pm.fromScene(room, 0.04).texture;
  pm.dispose(); room.dispose();
  scene.add(world); world.add(parts);

  const sky = new HemisphereLight(0xffffff, 0x101012, 0.5), sun = new DirectionalLight(0xffffff, 2.6), rim = new PointLight(0xffffff, 22, 30);
  sun.position.set(-5, 10, 5); sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 6; sun.shadow.bias = -0.0004; sun.shadow.normalBias = 0.02;
  Object.assign(sun.shadow.camera, { left: -9, right: 9, top: 9, bottom: -9 });
  rim.position.set(7, 4, -7);
  scene.add(sky, sun, rim);

  const mat = (rough: number, metal: number) => new MeshStandardMaterial({ roughness: rough, metalness: metal });
  const m = { body: mat(0.5, 0.55), top: mat(0.72, 0.35), block: mat(0.42, 0.5), dark: mat(0.85, 0.2), bar: mat(0.38, 0.45), asked: mat(0.45, 0.1), failed: mat(0.45, 0.1), stopped: mat(0.7, 0.2), glass: mat(0.18, 0.3), beat: mat(0.4, 0), trace: mat(0.6, 0.4), chosen: mat(0.4, 0.1), lamp: mat(0.4, 0), off: mat(0.7, 0.3), pulse: mat(0.3, 0), ground: new ShadowMaterial() };
  const colours = () => {
    const c = getComputedStyle(canvas), get = (n: string) => new Color(c.getPropertyValue(n).trim());
    const accent = get("--accent"), asked = get("--asked"), good = get("--good");
    m.body.color = get("--m-body"); m.top.color = get("--m-top"); m.block.color = get("--m-block"); m.dark.color = get("--m-dark"); m.bar.color = get("--m-bar"); m.trace.color = get("--m-trace"); m.off.color = get("--m-trace");
    m.asked.color = asked; m.asked.emissive = asked; m.asked.emissiveIntensity = 0.12;
    const failed = get("--failed"), beat = get("--normal");
    m.failed.color = failed; m.failed.emissive = failed; m.failed.emissiveIntensity = 0.3; m.stopped.color = get("--stopped");
    m.glass.color = get("--m-glass"); m.beat.color = beat; m.beat.emissive = beat; m.beat.emissiveIntensity = 0.5;
    m.chosen.color = accent; m.chosen.emissive = accent; m.chosen.emissiveIntensity = 0.4;
    m.lamp.color = good; m.lamp.emissive = good; m.lamp.emissiveIntensity = 1.4;
    m.pulse.color = new Color("white"); m.pulse.emissive = accent; m.pulse.emissiveIntensity = 2.5;
    m.ground.opacity = Number(c.getPropertyValue("--m-shadow")) || 0.4;
    scene.environmentIntensity = Number(c.getPropertyValue("--m-light")) || 0.4;
    print(c.getPropertyValue("--soft").trim());
    draw();
  };

  const mesh = (g: ConstructorParameters<typeof Mesh>[0], material: MeshStandardMaterial, x: number, y: number, z: number, parent: Object3D = parts) => {
    const o = new Mesh(g, material);
    o.position.set(x, y, z); o.castShadow = o.receiveShadow = true; parent.add(o);
    return o;
  };
  const box = (w: number, h: number, d: number, r = 0.08) => new RoundedBoxGeometry(w, h, d, 4, Math.min(r, h / 2.01, w / 2.01, d / 2.01));

  // The case, which is always the same.
  mesh(box(13, 0.62, 7.6, 0.28), m.body, 0, 0, 0, world);
  mesh(box(12.5, 0.06, 7.1, 0.03), m.top, 0, boardTop - 0.02, 0, world);
  for (let i = 0; i < 16; i++) mesh(new BoxGeometry(0.09, 0.2, 0.05), m.dark, 3.3 + i * 0.17, 0, 3.8, world);
  for (const [x, z] of [[-6, -3.3], [6, -3.3], [-6, 3.3], [6, 3.3]]) { mesh(new CylinderGeometry(0.1, 0.1, 0.05, 20), m.body, x, boardTop + 0.02, z, world); mesh(new CylinderGeometry(0.34, 0.3, 0.18, 24), m.dark, x * 0.9, -0.39, z * 0.85, world); }
  mesh(new BoxGeometry(0.7, 0.07, 0.04), m.chosen, -5.4, 0, 3.8, world);
  const ground = new Mesh(new PlaneGeometry(60, 60), m.ground);
  ground.rotation.x = -Math.PI / 2; ground.position.y = -0.49; ground.receiveShadow = true; world.add(ground);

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

  let board: Board = { agents: [], lanes: [], links: [], things: [] }, chosen = "", shape = "", angle = first, frame = 0, last = 0, over = "";
  let bars: { id: string; o: Mesh[]; h: number[]; to: number[] }[] = [];
  let beats = new Map<string, Mesh[]>(), alarms = new Map<string, Mesh>(), zoom = 1, toZoom = 1;
  let traces: { agent: string; lane: string; o: Mesh; path: CatmullRomCurve3; pulse: Mesh }[] = [];
  let bases = new Map<string, Mesh>(), places = new Map<string, Vector3>(), solid: Mesh[] = [];
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const across = (i: number, n: number, width: number, most: number) => (n < 2 ? 0 : (i - (n - 1) / 2) * Math.min(most, width / (n - 1)));
  const lead = (l: Vector3[]) => new CatmullRomCurve3(l, false, "catmullrom", 0.02);

  // A server is a rack, a key or login is a lock, a service is a disc.
  const form = (kind: string, on: boolean, x: number, own: (o: Mesh) => void) => {
    if (kind === "Key or login") { own(mesh(box(0.44, 0.36, 0.26, 0.06), m.block, x, boardTop + 0.18, 3)); own(mesh(new TorusGeometry(0.13, 0.035, 12, 24, Math.PI), m.trace, x, boardTop + 0.35, 3)); return; }
    if (kind === "Service") { for (const y of [0.08, 0.24]) own(mesh(new CylinderGeometry(0.28, 0.28, 0.12, 36), m.block, x, boardTop + y, 3)); return; }
    for (const y of [0.09, 0.27]) { own(mesh(box(0.72, 0.15, 0.52, 0.04), m.block, x, boardTop + y, 3)); mesh(box(0.34, 0.03, 0.02, 0.01), m.dark, x - 0.1, boardTop + y, 3.262); mesh(new SphereGeometry(0.025, 12, 8), on ? m.lamp : m.off, x + 0.26, boardTop + y, 3.265); }
  };

  const build = () => {
    parts.traverse((o) => { if (o instanceof Mesh) o.geometry.dispose(); });
    parts.clear(); bars = []; traces = []; bases = new Map(); places = new Map([[gate, new Vector3(6.25, boardTop + 0.36, -1.3)]]); solid = [gateBox]; beats = new Map(); alarms = new Map();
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

  const point = new Vector3();
  const draw = () => {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (!w || !h) return;
    world.rotation.y = angle;
    // Just far enough away that all of it fits, at each angle and in each window.
    let near = 12, far = 80;
    for (let i = 0; i < 14; i++) { const d = (near + far) / 2; if (fits(d, w, h)) far = d; else near = d; }
    fits(far, w, h);
    if (zoom > 1.001) { // nearer, and what is chosen goes to the middle
      const v = camera.view!, x = v.offsetX, y = v.offsetY, k = Math.min(1, zoom - 1), to = places.get(chosen);
      camera.clearViewOffset(); camera.position.multiplyScalar(1 / zoom); camera.updateMatrixWorld();
      if (to) point.copy(to).applyAxisAngle(up, angle).project(camera);
      camera.setViewOffset(w, h, x + (to ? k * ((point.x / 2) * w - x) : 0), y + (to ? k * ((-point.y / 2) * h - y) : 0), w, h);
    }
    renderer.render(scene, camera);
    for (const [id, el] of labels) {
      const p = places.get(id === "card" ? over : id);
      if (!p) { el.style.visibility = "hidden"; continue; }
      point.copy(p).applyAxisAngle(up, angle).project(camera);
      el.style.visibility = "visible";
      if (id === "card") { // beside it, and never out of the frame
        const x = ((point.x + 1) / 2) * w, y = ((1 - point.y) / 2) * h, cw = el.offsetWidth, ch = el.offsetHeight, right = x + 70 + cw < w - 12;
        el.style.transform = `translate(${right ? x + 70 : Math.max(12, x - 70 - cw)}px, ${Math.max(12, Math.min(h - ch - 12, y - 20))}px)`;
        continue;
      }
      el.style.transform = `translate(-50%, -100%) translate(${((point.x + 1) / 2) * w}px, ${((1 - point.y) / 2) * h}px)`;
    }
  };
  const up = new Vector3(0, 1, 0), corner = new Vector3();
  // Where all of it lies in the window, in pixels; the camera then moves so that it is in the middle.
  const fits = (far: number, w: number, h: number) => {
    camera.clearViewOffset();
    camera.position.set(0, far * 0.55, far * 0.835); camera.lookAt(0, 0, 0); camera.updateMatrixWorld();
    let left = w, right = 0, top = h, foot = 0;
    const add = (x: number, y: number, z: number) => { corner.set(x, y, z).applyAxisAngle(up, angle).project(camera); const px = ((corner.x + 1) / 2) * w, py = ((1 - corner.y) / 2) * h; left = Math.min(left, px); right = Math.max(right, px); top = Math.min(top, py); foot = Math.max(foot, py); };
    for (const x of [-6.6, 6.6]) for (const z of [-3.9, 3.9]) { add(x, -0.4, z); add(x, 0.4, z); }
    for (const b of bars) { const p = places.get(b.id)!; add(p.x, boardTop + b.to.reduce((x, y) => x + y, 0) + 0.5, p.z); }
    const head = 136, below = 74, side = 24; // room for the texts around it
    camera.setViewOffset(w, h, (left + right - w) / 2, (top + foot - head - (h - below)) / 2, w, h);
    return right - left < w - 2 * side && foot - top < h - head - below;
  };

  const tick = (t: number) => {
    frame = 0;
    const dt = Math.min(100, t - last), k = calm ? 1 : 1 - Math.exp(-dt / 160);
    last = t;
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
    if (Math.abs(toZoom - zoom) > 0.002) { zoom += (toZoom - zoom) * k; busy = true; } else zoom = toZoom;
    // A light runs only where an agent did something in the last minutes.
    for (const x of traces) {
      const live = !calm && x.agent === chosen && x.pulse.parent === parts && !!board.agents.find((a) => a.id === x.agent)?.live;
      x.pulse.visible = live;
      if (live) { x.path.getPointAt((t / 2600 + traces.indexOf(x) * 0.23) % 1, x.pulse.position); x.pulse.position.y += 0.03; busy = true; }
    }
    draw();
    if (busy) next();
  };
  const next = () => { if (!frame && !document.hidden) frame = requestAnimationFrame(tick); };

  // Pointer: drag turns the board, a click chooses.
  const ray = new Raycaster(), at = new Vector2();
  let down: { x: number; angle: number; moved: boolean } | null = null;
  const hit = (e: PointerEvent) => {
    const b = canvas.getBoundingClientRect();
    ray.setFromCamera(at.set(((e.clientX - b.left) / b.width) * 2 - 1, 1 - ((e.clientY - b.top) / b.height) * 2), camera);
    return (ray.intersectObjects(solid.filter((o) => o.visible), false)[0]?.object.userData.id as string) ?? "";
  };
  const turn = (a: number) => { angle = Math.max(limits[0], Math.min(limits[1], a)); next(); };
  const start = (e: PointerEvent) => { down = { x: e.clientX, angle, moved: false }; canvas.setPointerCapture(e.pointerId); };
  const move = (e: PointerEvent) => {
    if (down) {
      if (Math.abs(e.clientX - down.x) > 4) down.moved = true;
      if (down.moved) { turn(down.angle + (e.clientX - down.x) * 0.006); on.turned(angle); }
      return;
    }
    const id = hit(e);
    if (id !== over) { over = id; on.over(id); canvas.style.cursor = id ? "pointer" : "grab"; paint(); next(); }
  };
  const stop = (e: PointerEvent) => { const click = down && !down.moved; down = null; if (click) { const id = hit(e); if (id) on.pick(id); } };
  const leave = () => { if (over) { over = ""; on.over(""); paint(); next(); } };
  const lost = (e: Event) => e.preventDefault();
  canvas.addEventListener("pointerdown", start); canvas.addEventListener("pointermove", move); canvas.addEventListener("pointerup", stop); canvas.addEventListener("pointerleave", leave);
  canvas.addEventListener("webglcontextlost", lost); document.addEventListener("visibilitychange", next);
  const sizes = new ResizeObserver(() => { renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2)); renderer.setSize(canvas.clientWidth, canvas.clientHeight, false); camera.aspect = canvas.clientWidth / Math.max(1, canvas.clientHeight); camera.updateProjectionMatrix(); draw(); });
  sizes.observe(canvas);
  const themes = new MutationObserver(() => colours());
  themes.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  colours();
  document.fonts.ready.then(() => { if (canvas.isConnected) colours(); });

  return {
    set(b, c) {
      const s = JSON.stringify([b.agents.map((a) => [a.id, a.on]), b.lanes.map((l) => l.id), b.links, b.things]), old = new Map(bars.map((x) => [x.id, x]));
      board = b; chosen = c;
      if (s !== shape) { shape = s; build(); }
      const most = Math.max(1, ...b.lanes.map((l) => l.parts.reduce((x, y) => x + y, 0)));
      for (const x of bars) {
        const l = b.lanes.find((y) => y.id === x.id)!, o = old.get(x.id);
        if (o) x.h = o.h;
        x.to = l.parts.map((n) => (n ? Math.max(0.045, (n / most) * tall) : 0));
      }
      paint(); next();
    },
    turn,
    zoom(z) { toZoom = z; next(); },
    end() {
      cancelAnimationFrame(frame); sizes.disconnect(); themes.disconnect(); document.removeEventListener("visibilitychange", next);
      canvas.removeEventListener("pointerdown", start); canvas.removeEventListener("pointermove", move); canvas.removeEventListener("pointerup", stop); canvas.removeEventListener("pointerleave", leave); canvas.removeEventListener("webglcontextlost", lost);
      world.traverse((o) => { if (o instanceof Mesh) o.geometry.dispose(); });
      Object.values(m).forEach((x) => x.dispose()); scene.environment?.dispose(); ink.dispose(); printed.material.dispose(); renderer.dispose();
    },
  };
}
export const startAngle = first;
