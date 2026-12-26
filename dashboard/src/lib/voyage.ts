import {
  BoxGeometry, CanvasTexture, type BufferGeometry, Color, BufferGeometry as Geometry, Float32BufferAttribute, Group, InstancedMesh, type Material, Mesh, MeshBasicMaterial, MeshLambertMaterial, Object3D,
  OctahedronGeometry, PerspectiveCamera, Points, PointsMaterial, Scene as Stage, SphereGeometry, Vector3, WebGLRenderer,
} from "three";
import { add, beacon, box, buildCity, buildWeather, cone, cyl, M, mood, type Turner } from "./city";
import { SPOTS } from "./places";
import type { Mark, Tone, Wake } from "./wake";
import type { Inset } from "./world";

/**
 * The timeline as a voyage. The city is now. Each device has a lane of light on the water that leads away from it, and what was
 * recorded stands beside its lane: pillars of light are findings, blue buoys are changes, flags are decisions, lanterns are access.
 * Fog lies where a device was silent. Going back in time leads out to sea, and it gets darker on the way.
 */

const FOV = 38, HALF = Math.tan((FOV * Math.PI) / 360), REST_MS = 1000 / 30;
/** The lanes lead away from the sun, so that it stands behind the city. */
const AXIS = 0.59, SHORE = 24, LANE = 6.4;
const SIDE: Record<Tone, number> = { bad: 0, warn: 0, changed: -1.7, decided: 1.7, system: 2.7 };
export const COLOR: Record<Tone, string> = { bad: "#ff4a32", warn: "#ffb050", changed: "#6fc3ff", decided: "#fff3e2", system: "#a9bab7" };
const LENGTH = (days: number) => (days <= 1.1 ? 150 : days <= 8 ? 210 : 290);
const many = (m: Mark) => 1 + Math.min(1.4, Math.log2(m.entries.length) * 0.3);

interface Tag { key: string; text: string; at: Vector3; kind: string; rank: number; mark?: Mark }

export class Voyage {
  private gl: WebGLRenderer;
  private canvas = document.createElement("canvas");
  private tags = document.createElement("div");
  private stage = new Stage();
  private camera = new PerspectiveCamera(FOV, 1, 0.5, 900);
  private mood = mood();
  private light: ReturnType<typeof buildWeather>;
  private spin: Turner[];
  private sea = new Group();
  private wake: Wake | null = null;
  private built = "";
  /** Where the camera is along the lanes, and where it goes. */
  private far = 0;
  private goal = 0;
  private arrived = false;
  private chosen: string | null = null;
  private w = 0;
  private h = 0;
  private inset: Inset = { left: 0, right: 0, top: 0, bottom: 0 };
  private words = new Map<string, HTMLSpanElement>();
  private boxes: { box: DOMRect; mark: Mark }[] = [];
  private drag: { x: number; y: number; moved: number } | null = null;
  private frame = 0;
  private last = 0;
  private dirty = true;
  private ratio = Math.min(1.5, window.devicePixelRatio || 1);
  private pace = { mean: 0, frames: 0 };
  private frugal = false;
  private stop = new AbortController();
  private motion = window.matchMedia("(prefers-reduced-motion: reduce)");

  constructor(host: HTMLElement, private pick: (m: Mark) => void, private sail: (t: number) => void, failed: () => void) {
    this.gl = new WebGLRenderer({ canvas: this.canvas, antialias: true });
    this.gl.shadowMap.enabled = true;
    this.gl.shadowMap.autoUpdate = false;
    this.gl.shadowMap.needsUpdate = true;
    this.canvas.className = "block h-full w-full touch-none cursor-grab";
    this.tags.className = "pointer-events-none absolute inset-0 overflow-hidden";
    host.append(this.canvas, this.tags);
    this.light = buildWeather(this.stage, this.mood);
    this.spin = buildCity(this.stage, SPOTS.map((s) => s.id)).spin;
    this.sea.rotation.y = -AXIS;
    this.stage.add(this.sea);
    this.listen(failed);
  }

  destroy() {
    this.stop.abort();
    cancelAnimationFrame(this.frame);
    this.frame = -1;
    this.clear();
    this.stage.traverse((o) => { if (o instanceof Mesh) o.geometry.dispose(); });
    this.softness?.dispose();
    this.gl.dispose();
    this.canvas.remove();
    this.tags.remove();
  }

  resize(width: number, height: number, inset: Inset) {
    [this.w, this.h, this.inset] = [width, height, inset];
    this.gl.setPixelRatio(this.ratio);
    this.gl.setSize(width, height, false);
    this.camera.aspect = width / height;
    this.wakeUp();
  }

  set(wake: Wake, at: number | null, chosen: string | null) {
    const shape = JSON.stringify([wake.start, wake.end, wake.lanes, wake.marks.map((m) => [m.key, m.entries.length]), wake.fog]);
    [this.wake, this.chosen] = [wake, chosen];
    if (shape !== this.built) { this.built = shape; this.build(wake); }
    this.goal = at === null ? 0 : this.along(at) - SHORE;
    if (!this.arrived) { this.arrived = true; this.far = this.goal + (this.motion.matches ? 0 : 34); }
    this.wakeUp();
  }

  private get length() { return this.wake ? LENGTH((this.wake.end - this.wake.start) / 86_400_000) : 1; }
  private along(t: number) { const w = this.wake!; return SHORE + ((w.end - t) / (w.end - w.start)) * this.length; }
  private lane(n: number) { return ((this.wake!.lanes.length - 1) / 2 - n) * LANE; }
  private place(m: Mark, y = 0) { return new Vector3(this.along(m.t), y, this.lane(m.lane) + SIDE[m.tone]); }

  private listen(failed: () => void) {
    const on = { signal: this.stop.signal }, c = this.canvas;
    const local = (e: MouseEvent): [number, number] => { const b = c.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    const move = (units: number) => {
      if (!this.wake) return;
      this.goal = Math.max(0, Math.min(this.length, this.goal + units));
      this.sail(this.wake.end - (this.goal / this.length) * (this.wake.end - this.wake.start));
      this.wakeUp();
    };
    c.addEventListener("webglcontextlost", (e) => { e.preventDefault(); failed(); }, on);
    c.addEventListener("wheel", (e) => { e.preventDefault(); move(e.deltaY * (e.deltaMode ? 0.8 : 0.03)); }, { ...on, passive: false });
    c.addEventListener("pointerdown", (e) => { c.setPointerCapture(e.pointerId); const [x, y] = local(e); this.drag = { x, y, moved: 0 }; }, on);
    c.addEventListener("pointermove", (e) => {
      const [x, y] = local(e), d = this.drag;
      if (!d) { c.style.cursor = this.hit(x, y) ? "pointer" : "grab"; return; }
      const dy = y - d.y, dx = x - d.x;
      this.drag = { x, y, moved: d.moved + Math.hypot(dx, dy) };
      // The water comes along with the hand.
      if (this.drag.moved >= 6) move(-(dy - dx * 0.3) * 0.09);
    }, on);
    c.addEventListener("pointerup", (e) => {
      const still = this.drag !== null && this.drag.moved < 6;
      this.drag = null;
      const found = still && this.hit(...local(e));
      if (found) this.pick(found);
    }, on);
    c.addEventListener("pointercancel", () => { this.drag = null; }, on);
    this.motion.addEventListener("change", () => this.wakeUp(), on);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) this.wakeUp(); }, on);
  }

  private clear() {
    this.sea.traverse((o) => {
      if (!(o instanceof Mesh || o instanceof Points)) return;
      (o.geometry as BufferGeometry).dispose();
      if (o.userData.own) (o.material as Material).dispose();
      if (o instanceof InstancedMesh) o.dispose();
    });
    this.sea.clear();
  }

  private build(w: Wake) {
    this.clear();
    const end = this.along(w.start), width = w.lanes.length * LANE, at = new Object3D();
    const crowd = (geometry: BufferGeometry, material: Material, places: { p: Vector3; s?: [number, number, number]; color?: string }[]) => {
      if (places.length === 0) return geometry.dispose();
      const mesh = new InstancedMesh(geometry, material, places.length);
      for (const [n, { p, s, color }] of places.entries()) {
        at.position.copy(p);
        at.scale.set(...(s ?? [1, 1, 1]));
        at.updateMatrix();
        mesh.setMatrixAt(n, at.matrix);
        if (color) mesh.setColorAt(n, new Color(color));
      }
      mesh.frustumCulled = false;
      this.sea.add(mesh);
    };

    // The lanes. Where nobody knows whether the device reported, the light is broken into dashes.
    const known = Math.max(SHORE, Math.min(end, this.along(Math.max(w.start, w.knownFrom)))), glow = new MeshBasicMaterial({ color: "#ffe3b0", transparent: true, opacity: 0.75 });
    const dashes: { p: Vector3 }[] = [];
    for (const n of w.lanes.keys()) {
      add(this.sea, new BoxGeometry(known - SHORE + 6, 0.04, 0.16), glow, (known + SHORE - 6) / 2, 0.3, this.lane(n)).userData.own = n === 0;
      for (let x = known + 1.5; x < end; x += 3) dashes.push({ p: new Vector3(x, 0.3, this.lane(n)) });
    }
    crowd(new BoxGeometry(1, 0.04, 0.12), M.aqua, dashes);

    // Gates: every one is a midnight, or a full hour, or a Monday.
    const posts: { p: Vector3 }[] = [], beams: { p: Vector3; s: [number, number, number] }[] = [], lamps: { p: Vector3 }[] = [], half = width / 2 + 1.2;
    for (const g of w.gates) {
      const x = this.along(g.t);
      for (const s of [-1, 1]) { posts.push({ p: new Vector3(x, -0.5, s * half) }); lamps.push({ p: new Vector3(x, 7.3, s * half) }); }
      beams.push({ p: new Vector3(x, 5.6, 0), s: [1, 1, half * 2 + 2.4] }, { p: new Vector3(x, 4.7, 0), s: [0.6, 0.6, half * 2] });
    }
    crowd(cyl(0.2, 0.34, 7.4, 7), M.brick, posts);
    crowd(box(0.42, 0.42, 1), M.brick, beams);
    crowd(new SphereGeometry(0.26, 8, 6), M.glow, lamps);

    const of = (...tones: Tone[]) => w.marks.filter((m) => tones.includes(m.tone));
    const found = of("bad", "warn"), changed = of("changed"), decided = of("decided"), access = of("system");
    const lit = (color: string) => new MeshLambertMaterial({ color, emissive: color, emissiveIntensity: 0.45, flatShading: true });
    crowd(cone(1.05, 1.5, 6), M.rock2, found.map((m) => ({ p: this.place(m, -0.3), s: [many(m), many(m), many(m)] })));
    crowd(new OctahedronGeometry(0.42), new MeshBasicMaterial({ color: "#ffffff" }), found.map((m) => ({ p: this.place(m, 1.2 * many(m) + 0.3), color: COLOR[m.tone] })));
    for (const m of found) {
      const mesh = beacon(this.mood, COLOR[m.tone], m.tone === "bad" ? 14 : 9);
      mesh.position.copy(this.place(m, 1.1 * many(m)));
      mesh.userData.own = true;
      this.sea.add(mesh);
    }
    crowd(cyl(0.5, 0.62, 0.45, 8), M.cream, changed.map((m) => ({ p: this.place(m), s: [many(m), 1, many(m)] })));
    crowd(new OctahedronGeometry(0.55).scale(1, 1.5, 1).translate(0, 1.15, 0), lit(COLOR.changed), changed.map((m) => ({ p: this.place(m), s: [many(m), many(m), many(m)] })));
    crowd(cyl(0.45, 0.6, 0.4, 8), M.teal, decided.map((m) => ({ p: this.place(m) })));
    crowd(cyl(0.05, 0.07, 3, 5), M.cream, decided.map((m) => ({ p: this.place(m), s: [1, many(m), 1] })));
    crowd(box(0.06, 0.85, 1.3).translate(0, 2.05, 0.65), lit(COLOR.decided), decided.map((m) => ({ p: this.place(m), s: [1, many(m), many(m)] })));
    crowd(cyl(0.3, 0.42, 0.5, 6), M.deep, access.map((m) => ({ p: this.place(m) })));
    crowd(new SphereGeometry(0.24, 8, 6).translate(0, 0.72, 0), M.amber, access.map((m) => ({ p: this.place(m), s: [many(m), many(m), many(m)] })));

    // Fog, in soft puffs. A short silence gets one.
    const puffs: number[] = [];
    for (const f of w.fog) {
      const a = this.along(f.to), b = Math.max(a + 0.1, this.along(f.from)), step = Math.max(1.3, (b - a) / 120);
      for (let x = a, k = 0; x <= b; x += step, k++) puffs.push(x, 0.9 + Math.sin(k * 2.4) * 0.6, this.lane(f.lane) + Math.sin(k * 1.7) * 1.5);
    }
    if (puffs.length) {
      const cloud = new Points(new Geometry().setAttribute("position", new Float32BufferAttribute(puffs, 3)), new PointsMaterial({ color: "#dfe9e6", size: 6.5, map: this.puff(), transparent: true, opacity: 0.4, depthWrite: false }));
      cloud.userData.own = true;
      cloud.frustumCulled = false;
      this.sea.add(cloud);
    }
  }

  private softness: CanvasTexture | null = null;
  private puff() {
    if (this.softness) return this.softness;
    const c = document.createElement("canvas");
    c.width = c.height = 64;
    const g = c.getContext("2d")!, r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    r.addColorStop(0, "rgba(255,255,255,1)"); r.addColorStop(0.5, "rgba(255,255,255,.45)"); r.addColorStop(1, "rgba(255,255,255,0)");
    g.fillStyle = r;
    g.fillRect(0, 0, 64, 64);
    return (this.softness = new CanvasTexture(c));
  }

  private project(p: Vector3): [number, number, number] {
    const v = this.sea.localToWorld(p.clone()).project(this.camera);
    return [((v.x + 1) / 2) * this.w, ((1 - v.y) / 2) * this.h, v.z];
  }

  private hit(x: number, y: number): Mark | null {
    for (const { box: b, mark } of this.boxes) if (x >= b.left && x <= b.right && y >= b.top && y <= b.bottom) return mark;
    let best: Mark | null = null, least = 1;
    for (const m of this.wake?.marks ?? []) {
      const p = this.place(m, 1), [px, py, z] = this.project(p);
      if (z >= 1) continue;
      const away = this.camera.position.distanceTo(this.sea.localToWorld(p)), d = Math.hypot(px - x, py - y) / Math.max(12, (1.3 * this.h) / (2 * HALF * away));
      if (d < least) [best, least] = [m, d];
    }
    return best;
  }

  private wakeUp() {
    this.dirty = true;
    if (this.frame === 0 && this.w && !document.hidden) { this.last = performance.now(); this.frame = requestAnimationFrame(this.tick); }
  }

  private tick = (time: number) => {
    if (document.hidden) { this.frame = 0; return; }
    const waited = time - this.last, still = this.motion.matches || this.frugal;
    if (!this.dirty && waited < REST_MS - 4) { this.frame = requestAnimationFrame(this.tick); return; }
    if (this.dirty || waited < 1000) this.measure(waited);
    this.last = time;
    this.dirty = false;
    this.move(Math.min(0.05, waited / 1000), still);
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

  private move(dt: number, still: boolean) {
    this.far += (this.goal - this.far) * (still ? 1 : 1 - Math.exp(-dt * 4));
    if (!still && Math.abs(this.goal - this.far) > 0.05) this.dirty = true;
    const wide = Math.max(80, this.w - this.inset.left - this.inset.right), high = Math.max(80, this.h - this.inset.top - this.inset.bottom);
    // Every lane fits beside the panel, however many there are.
    const width = ((this.wake?.lanes.length ?? 1) * LANE + 6) / 2, back = Math.max(17, Math.min(60, (width * this.h) / (HALF * wide)));
    const x = SHORE + this.far, eye = new Vector3(x + back, 4 + back * 0.32, 0), look = new Vector3(x - 14, 1.5, 0);
    this.camera.position.copy(this.sea.localToWorld(eye));
    this.camera.lookAt(this.sea.localToWorld(look));
    this.camera.setViewOffset(this.w, this.h, (this.inset.right - this.inset.left) / 2, (this.inset.bottom - this.inset.top) / 2 - high * 0.06, this.w, this.h);
    this.camera.updateMatrixWorld();
    if (!still) this.mood.t.value += dt;
    // The further back, the later in the evening.
    const n = 0.85 * Math.min(1, this.far / this.length), { hemi, sun } = this.light;
    this.mood.n.value = n;
    sun.intensity = 5.4 * (1 - 0.8 * n);
    sun.color.set("#ffd9a8").lerp(new Color("#a9d8e8"), n);
    hemi.intensity = 1.9 * (1 - 0.35 * n);
    for (const s of this.spin) { if (s.y) s.mesh.rotation.y = this.mood.t.value * s.y * 2; if (s.x) s.mesh.rotation.x = this.mood.t.value * s.x; }
  }

  /** Words on the picture. All of them are in the list beside it too. */
  private write() {
    const w = this.wake;
    if (!w) return;
    const x = SHORE + this.far, tags: Tag[] = [];
    for (const g of w.gates) { const a = this.along(g.t); if (a < x + 14 && a > x - 90) tags.push({ key: `g${g.t}`, text: g.name, at: new Vector3(a, 6.4, 0), kind: "isle", rank: 2 + (x + 14 - a) / 100 }); }
    for (const [n, l] of w.lanes.entries()) tags.push({ key: `l${l.id}`, text: l.name, at: new Vector3(x + 1, 0.1, this.lane(n)), kind: "tower", rank: 1 });
    for (const m of w.marks) {
      const mine = m.entries.some((e) => e.id === this.chosen), a = this.along(m.t);
      if (!mine && (!(m.tone === "bad" || m.tone === "warn") || a > x + 10 || a < x - 60)) continue;
      const lead = (mine && m.entries.find((e) => e.id === this.chosen)) || m.entries[0]!, text = lead.title.length > 44 ? `${lead.title.slice(0, 42)}…` : lead.title;
      tags.push({ key: `m${m.key}`, text: m.entries.length > 1 ? `${text} +${m.entries.length - 1}` : text, at: this.place(m, 3.6), kind: mine ? "chosen" : m.tone, rank: mine ? 0 : 1.5, mark: m });
    }
    const gone = new Map(this.words), taken: DOMRect[] = [];
    this.boxes = [];
    for (const t of tags.sort((a, b) => a.rank - b.rank)) {
      let el = this.words.get(t.key);
      if (!el) { el = document.createElement("span"); this.words.set(t.key, el); this.tags.append(el); }
      gone.delete(t.key);
      if (el.textContent !== t.text || el.dataset.kind !== t.kind) { el.textContent = t.text; el.dataset.kind = t.kind; el.className = `pin ${t.kind}`; el.dataset.w = ""; }
      if (!el.dataset.w) { el.dataset.w = String(el.offsetWidth); el.dataset.h = String(el.offsetHeight); }
      const [px, py, z] = this.project(t.at), ew = Number(el.dataset.w), eh = Number(el.dataset.h);
      const b = new DOMRect(t.rank === 0 ? Math.max(this.inset.left + 6, Math.min(this.w - this.inset.right - ew - 6, px - ew / 2)) : px - ew / 2, py - eh, ew, eh);
      const out = z >= 1 || b.left < this.inset.left || b.right > this.w || b.top < this.inset.top || b.bottom > this.h - this.inset.bottom
        || taken.some((o) => b.left < o.right + 6 && b.right > o.left - 6 && b.top < o.bottom + 3 && b.bottom > o.top - 3);
      el.style.opacity = out ? "0" : "1";
      if (out) continue;
      taken.push(b);
      if (t.mark) this.boxes.push({ box: b, mark: t.mark });
      el.style.transform = `translate(${b.left.toFixed(1)}px,${b.top.toFixed(1)}px)`;
    }
    for (const [key, el] of gone) { el.remove(); this.words.delete(key); }
  }
}
