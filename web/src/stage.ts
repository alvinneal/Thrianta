import {
  ACESFilmicToneMapping, BoxGeometry, Color, CylinderGeometry, DirectionalLight, Group, HemisphereLight, Mesh, MeshStandardMaterial, type Object3D,
  PCFShadowMap, PerspectiveCamera, PlaneGeometry, PMREMGenerator, PointLight, Raycaster, Scene, ShadowMaterial, SphereGeometry, TorusGeometry, Vector2, Vector3, WebGLRenderer,
} from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { RoundedBoxGeometry } from "three/examples/jsm/geometries/RoundedBoxGeometry.js";

// What the 3D pictures have in common: light, materials, the board, the camera,
// the pointer, and HTML labels that stay at their place in the picture.

export type Handlers = { pick: (id: string) => void; turned: (angle: number) => void; over: (id: string) => void };
export type Room = { head: number; below: number; left: number; right: number }; // for texts around the board, in pixels
type How = {
  size: [width: number, depth: number]; first: number; view?: [up: number, back: number]; room: () => Room;
  points: () => [x: number, y: number, z: number][]; // what has to fit into the window besides the board
  step: (ease: number, t: number) => boolean; // moves things, and says if there is more to move
  paint: () => void; ink?: (css: CSSStyleDeclaration) => void;
};
export const boardTop = 0.31, limits = [-1.15, 1.15] as const;
export const box = (w: number, h: number, d: number, r = 0.08) => new RoundedBoxGeometry(w, h, d, 4, Math.min(r, h / 2.01, w / 2.01, d / 2.01));

export function createStage(canvas: HTMLCanvasElement, labels: Map<string, HTMLElement>, on: Handlers, how: How) {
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
  Object.assign(sun.shadow.camera, { left: -11, right: 11, top: 11, bottom: -11 });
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
    how.ink?.(c);
    draw();
  };

  const mesh = (g: ConstructorParameters<typeof Mesh>[0], material: MeshStandardMaterial, x: number, y: number, z: number, parent: Object3D = parts) => {
    const o = new Mesh(g, material);
    o.position.set(x, y, z); o.castShadow = o.receiveShadow = true; parent.add(o);
    return o;
  };

  // The case, which is always the same.
  const [rise, back] = how.view ?? [0.55, 0.835], [W, D] = how.size, X = W / 2, Z = D / 2;
  mesh(box(W, 0.62, D, 0.28), m.body, 0, 0, 0, world);
  mesh(box(W - 0.5, 0.06, D - 0.5, 0.03), m.top, 0, boardTop - 0.02, 0, world);
  for (let i = 0; i < 16; i++) mesh(new BoxGeometry(0.09, 0.2, 0.05), m.dark, X - 3.2 + i * 0.17, 0, Z, world);
  for (const x of [-X, X]) for (const z of [-Z, Z]) { mesh(new CylinderGeometry(0.1, 0.1, 0.05, 20), m.body, x * 0.925, boardTop + 0.02, z * 0.87, world); mesh(new CylinderGeometry(0.34, 0.3, 0.18, 24), m.dark, x * 0.83, -0.39, z * 0.74, world); }
  mesh(new BoxGeometry(0.7, 0.07, 0.04), m.chosen, 1.1 - X, 0, Z, world);
  const ground = new Mesh(new PlaneGeometry(60, 60), m.ground);
  ground.rotation.x = -Math.PI / 2; ground.position.y = -0.49; ground.receiveShadow = true; world.add(ground);

  const now = { chosen: "", over: "" }, places = new Map<string, Vector3>(), solid: Mesh[] = [];
  let angle = how.first, frame = 0, last = 0, zoom = 1, toZoom = 1;
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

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
      const v = camera.view!, x = v.offsetX, y = v.offsetY, k = Math.min(1, zoom - 1), to = places.get(now.chosen);
      camera.clearViewOffset(); camera.position.multiplyScalar(1 / zoom); camera.updateMatrixWorld();
      if (to) point.copy(to).applyAxisAngle(up, angle).project(camera);
      camera.setViewOffset(w, h, x + (to ? k * ((point.x / 2) * w - x) : 0), y + (to ? k * ((-point.y / 2) * h - y) : 0), w, h);
    }
    renderer.render(scene, camera);
    for (const [id, el] of labels) {
      const p = places.get(id === "card" ? now.over : id);
      if (!p) { el.style.visibility = "hidden"; continue; }
      point.copy(p).applyAxisAngle(up, angle).project(camera);
      el.style.visibility = "visible";
      if (id === "card") { // beside it, and never out of the frame
        const x = ((point.x + 1) / 2) * w, y = ((1 - point.y) / 2) * h, cw = el.offsetWidth, ch = el.offsetHeight, right = x + 70 + cw < w - 12;
        el.style.transform = `translate(${right ? x + 70 : Math.max(12, x - 70 - cw)}px, ${Math.max(12, Math.min(h - ch - 12, y - 20))}px)`;
        continue;
      }
      el.style.transform = `translate(${el.dataset.side === "left" ? "-100%, -50%" : el.dataset.side === "below" ? "-50%, 0" : el.dataset.side === "right" ? "0, -50%" : "-50%, -100%"}) translate(${((point.x + 1) / 2) * w}px, ${((1 - point.y) / 2) * h}px)`;
    }
  };
  const up = new Vector3(0, 1, 0), corner = new Vector3();
  // Where all of it lies in the window, in pixels; the camera then moves so that it is in the middle.
  const fits = (far: number, w: number, h: number) => {
    camera.clearViewOffset();
    camera.position.set(0, far * rise, far * back); camera.lookAt(0, 0, 0); camera.updateMatrixWorld();
    let left = w, right = 0, top = h, foot = 0;
    const add = (x: number, y: number, z: number) => { corner.set(x, y, z).applyAxisAngle(up, angle).project(camera); const px = ((corner.x + 1) / 2) * w, py = ((1 - corner.y) / 2) * h; left = Math.min(left, px); right = Math.max(right, px); top = Math.min(top, py); foot = Math.max(foot, py); };
    for (const x of [-X - 0.1, X + 0.1]) for (const z of [-Z - 0.1, Z + 0.1]) { add(x, -0.4, z); add(x, 0.4, z); }
    for (const p of how.points()) add(...p);
    const { head, below, left: l, right: r } = how.room();
    camera.setViewOffset(w, h, (left + right - l - (w - r)) / 2, (top + foot - head - (h - below)) / 2, w, h);
    return right - left < w - l - r && foot - top < h - head - below;
  };

  const tick = (t: number) => {
    frame = 0;
    const dt = Math.min(100, t - last), k = calm ? 1 : 1 - Math.exp(-dt / 160);
    last = t;
    let busy = how.step(k, t);
    if (Math.abs(toZoom - zoom) > 0.002) { zoom += (toZoom - zoom) * k; busy = true; } else zoom = toZoom;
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
    if (id !== now.over) { now.over = id; on.over(id); canvas.style.cursor = id ? "pointer" : "grab"; how.paint(); next(); }
  };
  const stop = (e: PointerEvent) => { const click = down && !down.moved; down = null; if (click) { const id = hit(e); if (id) on.pick(id); } };
  const leave = () => { if (now.over) { now.over = ""; on.over(""); how.paint(); next(); } };
  const lost = (e: Event) => e.preventDefault();
  canvas.addEventListener("pointerdown", start); canvas.addEventListener("pointermove", move); canvas.addEventListener("pointerup", stop); canvas.addEventListener("pointerleave", leave);
  canvas.addEventListener("webglcontextlost", lost); document.addEventListener("visibilitychange", next);
  const sizes = new ResizeObserver(() => { renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2)); renderer.setSize(canvas.clientWidth, canvas.clientHeight, false); camera.aspect = canvas.clientWidth / Math.max(1, canvas.clientHeight); camera.updateProjectionMatrix(); draw(); });
  sizes.observe(canvas);
  const themes = new MutationObserver(() => colours());
  themes.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  return {
    world, parts, m, mesh, places, solid, now, calm, next,
    // Call it when all that "how" uses is there.
    start() { colours(); document.fonts.ready.then(() => { if (canvas.isConnected) colours(); }); },
    clear() { parts.traverse((o) => { if (o instanceof Mesh) o.geometry.dispose(); }); parts.clear(); places.clear(); solid.length = 0; },
    turn, zoom(z: number) { toZoom = z; next(); },
    end() {
      cancelAnimationFrame(frame); sizes.disconnect(); themes.disconnect(); document.removeEventListener("visibilitychange", next);
      canvas.removeEventListener("pointerdown", start); canvas.removeEventListener("pointermove", move); canvas.removeEventListener("pointerup", stop); canvas.removeEventListener("pointerleave", leave); canvas.removeEventListener("webglcontextlost", lost);
      world.traverse((o) => { if (o instanceof Mesh) o.geometry.dispose(); });
      Object.values(m).forEach((x) => x.dispose()); scene.environment?.dispose(); renderer.dispose();
    },
  };
}

// A server is a rack, a key or login is a lock, a service is a disc.
export function thing({ m, mesh }: ReturnType<typeof createStage>, kind: string, on: boolean, x: number, y: number, z: number, own: (o: Mesh) => void) {
  if (kind === "Key or login") { own(mesh(box(0.44, 0.36, 0.26, 0.06), m.block, x, y + 0.18, z)); own(mesh(new TorusGeometry(0.13, 0.035, 12, 24, Math.PI), m.trace, x, y + 0.35, z)); return; }
  if (kind === "Service") { for (const h of [0.08, 0.24]) own(mesh(new CylinderGeometry(0.28, 0.28, 0.12, 36), m.block, x, y + h, z)); return; }
  for (const h of [0.09, 0.27]) { own(mesh(box(0.72, 0.15, 0.52, 0.04), m.block, x, y + h, z)); mesh(box(0.34, 0.03, 0.02, 0.01), m.dark, x - 0.1, y + h, z + 0.262); mesh(new SphereGeometry(0.025, 12, 8), on ? m.lamp : m.off, x + 0.26, y + h, z + 0.265); }
}
