import {
  BufferGeometry, Color, DynamicDrawUsage, Float32BufferAttribute, Group, InstancedMesh, LineBasicMaterial, LineSegments, Mesh, MeshBasicMaterial, MeshLambertMaterial, Object3D,
  PCFShadowMap, PerspectiveCamera, Points, PointsMaterial, Scene as Stage, SphereGeometry, Vector3, WebGLRenderer, type Material,
} from "three";
import { add, beacon, box, buildCity, buildWeather, cone, cyl, land, LIGHT, M, mood, shield, SHIELD_R, type Landmark, type Turner } from "./city";
import type { Check } from "./facts";
import { SPOTS } from "./places";
import { outside, SHIP_R, shipOf, SIGNAL_R, worst, type Body, type Place, type Ship, type Space } from "./space";

/**
 * Draws the island city and moves the camera. It knows nothing about React and fetches nothing: what it draws comes from set().
 * The city stands for SENTINEL X, and every landmark leads to a part of it. Each device is an island of its own: its programs are
 * towers, its walls are shields, the addresses it is connected to are boats, and a pillar of light stands where something needs the owner.
 */

export interface Inset { left: number; right: number; top: number; bottom: number }
/** A word on a landmark that has something for the owner. */
export type Marks = Record<string, { text: string; tone: "warn" | "bad" } | undefined>;

const TAU = Math.PI * 2, FOV = 34, HALF = Math.tan((FOV * Math.PI) / 360);
/** Seen from here, the sun stands behind the city. */
const HOME = 0.5;
const REST_MS = 1000 / 30;
const TINT: Record<Check["state"], string> = { ok: "#5affe6", warn: "#ffb050", bad: "#ff4a32", unknown: "#cfe3df" };
const TONE = { plain: "#fff0cf", warn: "#ffb050", bad: "#ff4a32" };
const TOWERS = [M.cream, M.rose, M.teal, M.gold, M.brick];

interface View { x: number; y: number; z: number; a: number; e: number; d: number }
interface Pick { at: Vector3; r: number; place: Place }
interface Tag { key: string; text: string; at: Vector3; kind: string; rank: number; place: Place | null; facing?: number }
interface Runner { from: Vector3; to: Vector3; lag: number; tone: Ship["tone"] }
interface Isle { body: Body; at: Vector3; R: number; angle: number; group: Group; runners: Runner[]; pulses: InstancedMesh | null; spin: Turner[] }

const near = (from: number, to: number) => from + Math.atan2(Math.sin(to - from), Math.cos(to - from));
const shorten = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 7)}…${text.slice(-6)}` : text);

/** Behind the city and beside it, so that none of the first six hides another one. */
function berth(n: number, count: number): { angle: number; far: number } {
  const row = Math.floor(n / 2), side = n % 2 ? -1 : 1;
  return { angle: HOME + Math.PI + side * (count === 1 ? 0.66 : 0.62 + row * 0.1), far: 30 + row * 24 };
}

export const hasWebGL = () => {
  try { return !!document.createElement("canvas").getContext("webgl2", { failIfMajorPerformanceCaveat: false }); } catch { return false; }
};

export class World {
  private gl: WebGLRenderer;
  private canvas = document.createElement("canvas");
  private tags = document.createElement("div");
  private stage = new Stage();
  private camera = new PerspectiveCamera(FOV, 1, 1, 900);
  private mood = mood();
  private light: ReturnType<typeof buildWeather>;
  private landmarks: Landmark[];
  private spin: Turner[];
  private space: Space = { bodies: [], hub: false, edge: 0, past: false };
  private place: Place = {};
  private marks: Marks = {};
  private isles: Isle[] = [];
  private built = "";
  private dome: Object3D | null = null;
  private towers: { spot: string; mesh: Mesh }[] = [];
  private cam: View | null = null;
  /** What the person added to the view with a drag or the wheel. */
  private hand = { a: 0, e: 0, z: 1 };
  private w = 0;
  private h = 0;
  private inset: Inset = { left: 0, right: 0, top: 0, bottom: 0 };
  private picks: Pick[] = [];
  private words: { tag: Tag; el: HTMLSpanElement; w: number; h: number; box: DOMRect | null }[] = [];
  private pointers = new Map<number, [number, number]>();
  private travelled = 0;
  private fingers = 0;
  private dirty = true;
  private frame = 0;
  private last = 0;
  private ratio = Math.min(1.5, window.devicePixelRatio || 1);
  private pace = { mean: 0, frames: 0 };
  /** Set on a computer that cannot draw this smoothly. Then it is a picture that changes, not one that moves. */
  private frugal = false;
  private stop = new AbortController();
  private motion = window.matchMedia("(prefers-reduced-motion: reduce)");

  constructor(private host: HTMLElement, private go: (place: Place) => void, failed: () => void) {
    this.gl = new WebGLRenderer({ canvas: this.canvas, antialias: true });
    this.gl.shadowMap.enabled = true;
    this.gl.shadowMap.type = PCFShadowMap;
    this.gl.shadowMap.autoUpdate = false;
    this.gl.shadowMap.needsUpdate = true;
    this.gl.localClippingEnabled = true;
    this.canvas.className = "block h-full w-full touch-none";
    this.tags.className = "pointer-events-none absolute inset-0 overflow-hidden";
    host.append(this.canvas, this.tags);
    this.light = buildWeather(this.stage, this.mood);
    const city = buildCity(this.stage, SPOTS.map((s) => s.id));
    [this.landmarks, this.spin] = [city.landmarks, city.spin];
    this.listen(failed);
  }

  destroy() {
    this.stop.abort();
    cancelAnimationFrame(this.frame);
    this.frame = -1;
    this.stage.traverse((o) => { if (o instanceof Mesh || o instanceof LineSegments || o instanceof Points) (o as Mesh).geometry.dispose(); });
    this.gl.dispose();
    this.canvas.remove();
    this.tags.remove();
  }

  resize(width: number, height: number, inset: Inset) {
    [this.w, this.h, this.inset] = [width, height, inset];
    this.gl.setPixelRatio(this.ratio);
    this.gl.setSize(width, height, false);
    this.camera.aspect = width / height;
    this.wake();
  }

  set(space: Space, place: Place, marks: Marks) {
    const moved = JSON.stringify(place) !== JSON.stringify(this.place);
    [this.space, this.place, this.marks] = [space, place, marks];
    if (moved) this.hand = { a: 0, e: 0, z: 1 };
    const shape = JSON.stringify([space.past, space.bodies.map((b) => [b.id, b.name, b.phone, b.live, b.state, b.walls.map((w) => w.state), b.ships.map((s) => [s.id, s.tone, s.ends]), b.signals.map((s) => [s.id, s.tone])]), marks, place.device, place.wall]);
    if (shape !== this.built) { this.built = shape; this.rebuild(); }
    this.label();
    this.wake();
  }

  private listen(failed: () => void) {
    const on = { signal: this.stop.signal }, c = this.canvas;
    const local = (e: MouseEvent): [number, number] => { const b = c.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    const apart = () => { const [a, b] = [...this.pointers.values()]; return a && b ? Math.hypot(a[0] - b[0], a[1] - b[1]) : 0; };
    c.addEventListener("webglcontextlost", (e) => { e.preventDefault(); failed(); }, on);
    c.addEventListener("wheel", (e) => { e.preventDefault(); this.zoom(Math.exp(e.deltaY * (e.deltaMode ? 0.05 : 0.0012)), ...local(e)); }, { ...on, passive: false });
    c.addEventListener("pointerdown", (e) => {
      c.setPointerCapture(e.pointerId);
      if (this.pointers.size === 0) this.travelled = 0;
      this.pointers.set(e.pointerId, local(e));
      this.fingers = apart();
    }, on);
    c.addEventListener("pointermove", (e) => {
      const at = local(e), before = this.pointers.get(e.pointerId);
      if (!before) { c.style.cursor = this.hit(...at) ? "pointer" : "grab"; return; }
      this.pointers.set(e.pointerId, at);
      this.travelled += Math.hypot(at[0] - before[0], at[1] - before[1]);
      if (this.pointers.size === 2) {
        const now = apart(), [a, b] = [...this.pointers.values()];
        if (this.fingers && now) this.zoom(this.fingers / now, (a![0] + b![0]) / 2, (a![1] + b![1]) / 2);
        this.fingers = now;
      } else if (this.travelled >= 6) {
        this.hand.a += (at[0] - before[0]) * 0.006;
        this.hand.e = Math.max(-0.25, Math.min(0.7, this.hand.e + (at[1] - before[1]) * 0.004));
        this.wake();
      }
    }, on);
    c.addEventListener("pointerup", (e) => {
      const only = this.pointers.size === 1;
      this.pointers.delete(e.pointerId);
      this.fingers = 0;
      if (only && this.travelled < 6) this.press(...local(e));
    }, on);
    c.addEventListener("pointercancel", (e) => { this.pointers.delete(e.pointerId); this.fingers = 0; }, on);
    this.motion.addEventListener("change", () => this.wake(), on);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) this.wake(); }, on);
    // The width of a label is known once its font has arrived.
    void document.fonts.load('600 15px "Outfit"').then(() => { if (this.frame !== -1) { this.words.forEach((l) => { l.w = 0; }); this.wake(); } });
  }

  private press(x: number, y: number) {
    const found = this.hit(x, y);
    if (found) return this.go(found);
    const isle = this.isle();
    // Beside a tower but still on the island: nothing to choose, and no reason to leave.
    if (isle && this.over(isle.at, isle.R * 1.05, x, y)) return;
    if (this.place.device || this.place.spot) this.go(outside(this.place));
  }

  /** Far enough in, the camera goes to what is under the pointer. Far enough out, it goes one step back. */
  private zoom(factor: number, x: number, y: number) {
    this.hand.z = Math.max(0.45, Math.min(1.75, this.hand.z * factor));
    this.wake();
    if (this.hand.z <= 0.62 && factor < 1) { const found = this.hit(x, y); if (found && JSON.stringify(found) !== JSON.stringify(this.place)) this.go(found); }
    if (this.hand.z >= 1.7 && factor > 1 && (this.place.device || this.place.spot)) this.go(outside(this.place));
  }

  private wake() {
    this.dirty = true;
    if (this.frame === 0 && this.w && !document.hidden) { this.last = performance.now(); this.frame = requestAnimationFrame(this.tick); }
  }

  private isle(id = this.place.device) { return this.isles.find((i) => i.body.id === id); }
  private focus(i: Isle): Ship | undefined {
    return this.place.event !== undefined ? shipOf(i.body, this.place.event) : i.body.ships.find((s) => s.id === this.place.program);
  }

  private rebuild() {
    for (const { group } of this.isles) {
      this.stage.remove(group);
      group.traverse((o) => {
        if (!(o instanceof Mesh || o instanceof LineSegments || o instanceof Points)) return;
        (o as Mesh).geometry.dispose();
        if (o.userData.own) ((o as Mesh).material as Material).dispose();
      });
    }
    this.isles = this.space.bodies.map((b, n) => this.island(b, berth(n, this.space.bodies.length)));
    for (const i of this.isles) this.stage.add(i.group);
    if (this.dome) this.stage.remove(this.dome);
    const { bodies } = this.space, state = bodies.length ? worst(bodies.map((b) => b.state)) : "unknown";
    this.dome = shield(this.mood, SHIELD_R, TINT[state], state === "unknown" ? 0.45 : 0.9, state === "bad" ? 0.35 : state === "warn" ? 0.1 : 0, 0.1);
    this.stage.add(this.dome);
    for (const t of this.towers) this.stage.remove(t.mesh);
    this.towers = this.landmarks.flatMap((l) => {
      const mark = this.marks[l.id];
      if (!mark) return [];
      const mesh = beacon(this.mood, TONE[mark.tone], 11);
      mesh.position.set(l.at.x, 2, l.at.z);
      this.stage.add(mesh);
      return [{ spot: l.id, mesh }];
    });
    this.gl.shadowMap.needsUpdate = true;
  }

  private island(body: Body, { angle, far }: { angle: number; far: number }): Isle {
    const R = body.phone ? 7 : 8.6, group = new Group(), at = new Vector3(Math.cos(angle) * far, 0, Math.sin(angle) * far), spin: Turner[] = [];
    group.position.copy(at);
    const stone = body.live ? M.rock : M.grey;
    land(group, R * 0.62, 1, -0.9, stone, 0.3); land(group, R * 0.57, 0.5, 0.1, body.live ? M.sand : M.grey, 0.2); land(group, R * 0.27, 0.6, 0.6, stone, 0.1);
    for (let i = 0; i < 14; i++) {
      const a = (i / 14) * TAU + 0.2 * (i % 3), r = R * (i % 2 ? 0.56 : 0.35);
      add(group, cone(0.14 + (i % 3) * 0.04, 0.8 + (i % 4) * 0.15, 6), M.leaf, Math.cos(a) * r, 0.7, Math.sin(a) * r);
    }
    // The device itself. Its screen is lit while it reports.
    const face = this.facing(angle), body3 = new Group();
    body3.rotation.y = -face;
    body3.position.y = 1.3;
    group.add(body3);
    if (body.phone) {
      add(body3, box(0.35, 4, 2.1), M.deep); add(body3, box(0.06, 3.3, 1.8), body.live ? M.aqua : M.dark, 0.18, 0.35);
    } else {
      add(body3, cyl(0.9, 1.2, 0.4, 8), M.cream); add(body3, box(0.4, 1.1, 0.5), M.cream, 0, 0.4); add(body3, box(0.35, 2.4, 3.8), M.deep, 0, 1.4); add(body3, box(0.06, 2.05, 3.45), body.live ? M.aqua : M.dark, 0.18, 1.57);
    }

    const spotAt = (a: number, r: number, y = 0) => new Vector3(Math.cos(a) * r * R, y, Math.sin(a) * r * R);
    const runners: Runner[] = [], ends: { at: Vector3; tone: Ship["tone"] }[] = [], lines: number[] = [], inks: number[] = [];
    for (const [n, s] of body.ships.entries()) {
      const w = Math.min(1.15, s.size * R * 1.25), high = this.height(s), p = spotAt(s.angle, SHIP_R, 0.7);
      const wall = s.tone === "bad" ? M.red : s.tone === "warn" ? M.orange : TOWERS[n % TOWERS.length]!;
      add(group, box(w, high, w), wall, p.x, p.y, p.z, { ry: -s.angle });
      add(group, cone(w * 0.8, 0.55, 4).rotateY(Math.PI / 4), n % 2 ? M.deep : M.brick, p.x, p.y + high, p.z, { ry: -s.angle });
      for (let y = 0.35; y < high - 0.2; y += 0.55) for (const side of [-1, 1]) {
        const m = add(group, box(0.05, 0.24, w * 0.22), body.live ? LIGHT[s.tone] : M.dark, p.x, p.y + y, p.z, { ry: -s.angle });
        m.translateX(w / 2);
        m.translateZ(side * w * 0.22);
      }
      const from = spotAt(s.angle, SHIP_R, 0.7 + high * 0.8);
      for (const [i, e] of s.ends.entries()) {
        const to = spotAt(e.angle, e.r, 0.35), c = new Color(TONE[e.tone]), dim = e.active ? 1 : 0.45;
        ends.push({ at: to, tone: e.tone });
        lines.push(from.x, from.y, from.z, to.x, to.y, to.z);
        for (let k = 0; k < 2; k++) inks.push(c.r * dim, c.g * dim, c.b * dim);
        if (e.active && body.live) runners.push({ from, to, lag: (i * 0.37 + n * 0.21) % 1, tone: e.tone });
      }
    }
    let pulses: InstancedMesh | null = null;
    if (ends.length) {
      const web = new LineSegments(new BufferGeometry().setAttribute("position", new Float32BufferAttribute(lines, 3)).setAttribute("color", new Float32BufferAttribute(inks, 3)), new LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.55, depthWrite: false }));
      web.userData.own = true;
      group.add(web);
      const hull = new InstancedMesh(box(0.62, 0.24, 0.3), new MeshLambertMaterial({ color: "#ffe6c7" }), ends.length);
      const sail = new InstancedMesh(cone(0.3, 0.85, 3), new MeshLambertMaterial({ color: "#ffffff", flatShading: true }), ends.length);
      const o = new Object3D();
      for (const [i, e] of ends.entries()) {
        o.position.set(e.at.x, 0, e.at.z);
        o.rotation.y = -Math.atan2(e.at.z, e.at.x);
        o.updateMatrix();
        hull.setMatrixAt(i, o.matrix);
        o.position.y = 0.22;
        o.updateMatrix();
        sail.setMatrixAt(i, o.matrix);
        sail.setColorAt(i, new Color(e.tone === "plain" ? "#f5c08d" : TONE[e.tone]));
      }
      for (const m of [hull, sail]) { m.userData.own = true; m.frustumCulled = false; group.add(m); }
      if (runners.length) {
        pulses = new InstancedMesh(new SphereGeometry(0.1, 8, 6), new MeshBasicMaterial({ color: "#ffffff" }), runners.length);
        pulses.instanceMatrix.setUsage(DynamicDrawUsage);
        for (const [i, r] of runners.entries()) pulses.setColorAt(i, new Color(TONE[r.tone]));
        pulses.userData.own = true;
        pulses.frustumCulled = false;
        group.add(pulses);
      }
    }
    for (const s of body.signals) {
      const mesh = beacon(this.mood, TONE[s.tone], 9), p = spotAt(s.angle, SIGNAL_R - 0.09);
      mesh.position.set(p.x, 0.6, p.z);
      mesh.userData.own = true;
      group.add(mesh);
      add(group, cyl(0.12, 0.3, 0.8, 5), s.tone === "bad" ? M.red : M.orange, p.x, 0.6, p.z);
    }
    for (const [n, w] of body.walls.entries()) {
      const chosen = this.place.device === body.id, lit = chosen && this.place.wall === n, r = w.r * R;
      if (w.state === "unknown") {
        const dots: number[] = [];
        for (let y = 0; y < 9; y++) for (let k = 0; k < 40; k++) { const e = (y / 9) * 1.35, a = ((k + (y % 2) / 2) / 40) * TAU; dots.push(Math.cos(a) * Math.cos(e) * r, Math.sin(e) * r + 0.1, Math.sin(a) * Math.cos(e) * r); }
        const cloud = new Points(new BufferGeometry().setAttribute("position", new Float32BufferAttribute(dots, 3)), new PointsMaterial({ color: TINT.unknown, size: lit ? 3 : 2, sizeAttenuation: false, transparent: true, opacity: lit ? 0.9 : chosen ? 0.4 : 0.2 }));
        cloud.userData.own = true;
        group.add(cloud);
        continue;
      }
      const dome = shield(this.mood, r, TINT[w.state], (lit ? 2 : chosen ? 0.6 : 0.4) * (body.live ? 1 : 0.4), w.state === "bad" ? 0.55 : w.state === "warn" ? 0.18 : 0, lit ? 0.3 : 0);
      dome.traverse((o) => { o.userData.own = true; });
      group.add(dome);
    }
    return { body, at, R, angle, group, runners, pulses, spin };
  }

  private height(s: Ship) { return 1.1 + Math.min(2.3, Math.log2(1 + s.program.peers.length) * 0.6); }
  /** From the side of an island where the sun and the city are both in the picture. */
  private facing(angle: number) { return [angle + Math.PI / 2, angle - Math.PI / 2].sort((a, b) => Math.cos(b - HOME) - Math.cos(a - HOME))[0]!; }

  private target(): View {
    const wide = Math.max(80, this.w - this.inset.left - this.inset.right), high = Math.max(80, this.h - this.inset.top - this.inset.bottom);
    const fit = (x: number, y: number) => (Math.max(x / wide, y / high) * this.h) / HALF;
    const i = this.isle(), spot = this.landmarks.find((l) => l.id === this.place.spot);
    if (spot) return { x: spot.at.x * 0.86, y: 3.4, z: spot.at.z * 0.86, a: spot.angle + 0.3, e: 0.2, d: fit(6, 4.6) };
    if (!i) return { x: 0, y: 3.8, z: 0, a: HOME, e: 0.26, d: fit(16.4, 9.8) };
    const ship = this.focus(i);
    if (ship) {
      // The tower at the left, and its boats to the right of it, seen from above.
      const middle = 0.92 * i.R, reach = Math.max(0.55 * i.R, 1);
      return { x: i.at.x + Math.cos(ship.angle) * middle, y: 0.6, z: i.at.z + Math.sin(ship.angle) * middle, a: ship.angle + Math.PI / 2, e: 0.82, d: fit(reach * 1.25, Math.max(3.4, ship.ends.length * 0.44)) };
    }
    const mark = i.body.signals.find((s) => s.id === this.place.event);
    if (mark) return { x: i.at.x + Math.cos(mark.angle) * i.R * 0.5, y: 2.4, z: i.at.z + Math.sin(mark.angle) * i.R * 0.5, a: mark.angle, e: 0.3, d: fit(5, 4.4) };
    return { x: i.at.x, y: 1.6, z: i.at.z, a: this.facing(i.angle), e: 0.3, d: fit(i.R * 1.32, i.R * 0.86) };
  }

  /** The words on the picture. All of them are also in the panel or in the menu, where a keyboard reaches them. */
  private label() {
    const tags: Tag[] = [], i = this.isle(), ship = i && this.focus(i);
    const picks: Pick[] = [];
    if (i) {
      const { body: b, R } = i, on = (a: number, r: number, y: number) => new Vector3(i.at.x + Math.cos(a) * r * R, y, i.at.z + Math.sin(a) * r * R);
      const go = (p: Place): Place => ({ device: b.id, ...p });
      for (const s of b.ships) {
        const top = on(s.angle, SHIP_R, 0.9 + this.height(s) + 0.4), place = go({ program: s.id });
        picks.push({ at: on(s.angle, SHIP_R, 0.7 + this.height(s) / 2), r: 0.9, place });
        if (!ship || s === ship) tags.push({ key: `p:${s.id}`, text: shorten(s.name.replace(/\.exe$/i, ""), 22), at: top, kind: s.tone === "plain" ? "tower" : s.tone, rank: s.tone === "plain" ? 3 : 1, place });
        if (s === ship) for (const e of s.ends) tags.push({ key: `e:${e.address}`, text: shorten(e.address, 24), at: on(e.angle, e.r + 0.05, 0.2), kind: "address", rank: 2, place: null });
        else for (const e of s.ends) picks.push({ at: on(e.angle, e.r, 0.3), r: 0.4, place });
      }
      for (const s of b.signals) picks.push({ at: on(s.angle, SIGNAL_R - 0.09, 1.2), r: 0.8, place: go({ event: s.id }) });
      if (!ship) {
        // One above the other over the sea, each on its own shield.
        const side = this.facing(i.angle) - Math.PI / 2;
        for (const [n, w] of b.walls.entries()) {
          const up = 0.15 + n * 0.36;
          tags.push({ key: `w:${w.name}`, text: w.name, at: on(side, w.r * Math.cos(up), w.r * Math.sin(up) * R), kind: `wall ${w.state}`, rank: 0, place: go({ wall: n }) });
        }
      }
    } else {
      for (const l of this.landmarks) {
        const mark = this.marks[l.id], spot = SPOTS.find((s) => s.id === l.id)!, place = { spot: l.id };
        if (this.place.spot && this.place.spot !== l.id) continue;
        tags.push({ key: `s:${l.id}`, text: mark ? `${spot.name}: ${mark.text}` : spot.name, at: l.top.clone().setY(l.top.y + 0.3), kind: mark?.tone ?? "spot", rank: mark ? 0 : 2, place, facing: l.angle });
      }
      for (const l of this.landmarks) picks.push({ at: l.at.clone().setY(2.4), r: 1.7, place: { spot: l.id } });
      if (!this.place.spot) for (const d of this.isles) tags.push({ key: `d:${d.body.id}`, text: d.body.name, at: d.at.clone().setY(d.R * 0.95), kind: "isle", rank: 1, place: { device: d.body.id } });
    }
    for (const d of this.isles) if (d !== i) picks.push({ at: d.at.clone().setY(2), r: d.R * 0.9, place: { device: d.body.id } });
    this.picks = picks;
    const old = new Map(this.words.map((l) => [l.tag.key, l]));
    this.words = tags.map((tag) => {
      const kept = old.get(tag.key);
      old.delete(tag.key);
      const el = kept?.el ?? document.createElement("span"), same = kept?.tag.text === tag.text && kept.tag.kind === tag.kind;
      if (!same) { el.className = `pin ${tag.kind}`; el.textContent = tag.text; el.dataset.pin = tag.key; }
      if (!kept) this.tags.append(el);
      return { tag, el, w: same ? kept!.w : 0, h: same ? kept!.h : 0, box: null };
    });
    for (const { el } of old.values()) el.remove();
  }

  private project(at: Vector3): [number, number, number] {
    const v = at.clone().project(this.camera);
    return [((v.x + 1) / 2) * this.w, ((1 - v.y) / 2) * this.h, v.z];
  }
  private scale(at: Vector3) { return this.h / (2 * HALF * Math.max(1, this.camera.position.distanceTo(at))); }
  private over(at: Vector3, r: number, x: number, y: number) { const [px, py, z] = this.project(at); return z < 1 && Math.hypot(px - x, py - y) < r * this.scale(at); }

  private hit(x: number, y: number): Place | null {
    for (const { box, tag } of this.words) if (box && tag.place && x >= box.left && x <= box.right && y >= box.top && y <= box.bottom) return tag.place;
    let best: Place | null = null, least = 1;
    for (const p of this.picks) {
      const [px, py, z] = this.project(p.at);
      if (z >= 1) continue;
      const far = Math.hypot(px - x, py - y) / Math.max(14, p.r * this.scale(p.at));
      if (far < least) { least = far; best = p.place; }
    }
    return best;
  }

  private tick = (time: number) => {
    if (document.hidden) { this.frame = 0; return; }
    const waited = time - this.last, still = this.motion.matches || this.frugal;
    if (!this.dirty && waited < REST_MS - 4) { this.frame = requestAnimationFrame(this.tick); return; }
    if (this.dirty || waited < 1000) this.measure(waited);
    this.last = time;
    this.dirty = false;
    this.move(Math.min(0.05, waited / 1000), still, time / 1000);
    this.gl.render(this.stage, this.camera);
    this.write();
    this.frame = this.dirty || !still ? requestAnimationFrame(this.tick) : 0;
  };

  /** Too slow: first fewer pixels, then no movement. */
  private measure(waited: number) {
    const p = this.pace;
    p.frames++;
    if (p.frames < 4) return;
    p.mean = p.mean ? p.mean * 0.85 + waited * 0.15 : waited;
    if (p.frames < 12 || p.mean < 60 || this.frugal) return;
    if (this.ratio > 0.75 && p.mean < 200) this.ratio = Math.max(0.7, this.ratio * 0.75);
    else { this.frugal = true; this.ratio = Math.min(this.ratio, 1); }
    this.pace = { mean: 0, frames: 0 };
    this.resize(this.w, this.h, this.inset);
  }

  private move(dt: number, still: boolean, seconds: number) {
    const to = this.target(), { mood } = this, past = this.space.past;
    const alarm = this.space.bodies.some((b) => b.signals.some((s) => s.tone === "bad") || b.ships.some((s) => s.tone === "bad"));
    if (!this.cam) this.cam = still ? to : { ...to, a: to.a - 0.7, e: to.e + 0.25, d: to.d * 1.5 };
    const cam = this.cam, q = still ? 1 : 1 - Math.exp(-dt * 3), home = !this.place.device && !this.place.spot;
    // At rest the camera drifts a little, so that the depth of the picture shows.
    const drift = still || this.pointers.size ? 0 : Math.sin(seconds * 0.12) * (home ? 0.1 : 0.04);
    to.a = near(cam.a, to.a + this.hand.a + drift);
    to.e = Math.max(0.06, Math.min(1.35, to.e + this.hand.e));
    to.d *= this.hand.z;
    for (const k of ["x", "y", "z", "a", "e", "d"] as const) cam[k] += (to[k] - cam[k]) * q;
    if (!still && Math.abs(cam.d - to.d) + Math.hypot(cam.x - to.x, cam.z - to.z) + Math.abs(cam.a - to.a) * 8 > 0.12) this.dirty = true;
    this.camera.position.set(cam.x + Math.cos(cam.a) * Math.cos(cam.e) * cam.d, Math.max(1.2, cam.y + Math.sin(cam.e) * cam.d), cam.z + Math.sin(cam.a) * Math.cos(cam.e) * cam.d);
    this.camera.lookAt(cam.x, cam.y, cam.z);
    this.camera.setViewOffset(this.w, this.h, (this.inset.right - this.inset.left) / 2, (this.inset.bottom - this.inset.top) / 2, this.w, this.h);
    this.camera.updateMatrixWorld();

    if (!still && !past) mood.t.value += dt;
    mood.k.value += ((alarm ? 1 : 0) - mood.k.value) * q;
    mood.n.value += ((past ? 1 : 0) - mood.n.value) * q;
    const k = mood.k.value * (1 - mood.n.value), n = mood.n.value, { hemi, sun } = this.light;
    sun.intensity = 5.4 * (1 - 0.5 * k) * (1 - 0.82 * n);
    sun.color.set("#ffd9a8").lerp(new Color("#ff7a5a"), k).lerp(new Color("#a9d8e8"), n);
    hemi.intensity = 1.9 * (1 - 0.35 * k) * (1 - 0.5 * n);
    const t = mood.t.value;
    for (const s of this.spin) { if (s.y) s.mesh.rotation.y = t * s.y * 2; if (s.x) s.mesh.rotation.x = t * s.x; }
    const o = new Object3D();
    for (const i of this.isles) {
      if (!i.pulses) continue;
      i.pulses.visible = !past && !still;
      for (const [n, r] of i.runners.entries()) {
        o.position.lerpVectors(r.from, r.to, (t * 0.22 + r.lag) % 1);
        o.scale.setScalar(r.tone === "plain" ? 1 : 1.7);
        o.updateMatrix();
        i.pulses.setMatrixAt(n, o.matrix);
      }
      i.pulses.instanceMatrix.needsUpdate = true;
    }
  }

  /** Puts the labels in place. One that would cover a more important one stays out. */
  private write() {
    const taken: DOMRect[] = [];
    for (const l of this.words) if (!l.w) { l.w = l.el.offsetWidth; l.h = l.el.offsetHeight; }
    for (const l of [...this.words].sort((a, b) => a.tag.rank - b.tag.rank)) {
      const [x, y, z] = this.project(l.tag.at), right = l.tag.kind === "address";
      const box = right ? new DOMRect(x + 10, y - l.h / 2, l.w, l.h) : new DOMRect(l.tag.kind === "isle" ? Math.max(this.inset.left + 6, Math.min(this.w - l.w - 6, x - l.w / 2)) : x - l.w / 2, y - l.h, l.w, l.h);
      const behind = l.tag.facing !== undefined && l.tag.kind === "spot" && Math.cos(l.tag.facing - this.cam!.a) < (this.place.spot ? -2 : -0.3);
      const out = z >= 1 || box.right < this.inset.left || box.left > this.w || box.bottom < 0 || box.top > this.h - this.inset.bottom * 0.6;
      const shown = !behind && !out && !taken.some((b) => box.left < b.right + 4 && box.right > b.left - 4 && box.top < b.bottom && box.bottom > b.top);
      l.box = shown ? box : null;
      if (shown) taken.push(box);
      l.el.style.transform = `translate(${box.left.toFixed(1)}px,${box.top.toFixed(1)}px)`;
      l.el.style.opacity = shown ? "1" : "0";
    }
  }
}


