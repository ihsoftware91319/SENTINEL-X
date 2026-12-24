import type { Check } from "./facts";
import { outside, SHIP_R, shipOf, SIGNAL_R, type Body, type Place, type Ship, type Space } from "./space";

/**
 * The flat drawing, for a browser without 3D. Draws the space on a canvas and moves the camera. It knows nothing about React and fetches nothing:
 * everything it draws comes from set(). The same facts are on the page as text and buttons.
 */

const INK = {
  base: "#062f3c", raised: "#14525f", line: "#2b5c67", edge: "#83a9ad", ink: "#fff3e2", soft: "#e0d6c6", faint: "#a9bab7",
  accent: "#ffc978", ok: "#7fe3c0", warn: "#ff9f55", bad: "#ff7a68", badFill: "#5c2020", warnFill: "#523413",
};
const STATE: Record<Check["state"], string> = { ok: INK.ok, warn: INK.warn, bad: INK.bad, unknown: INK.edge };
const TONE = { plain: INK.accent, warn: INK.warn, bad: INK.bad };
const TAU = Math.PI * 2;
const SEGMENTS = 24;
/** At rest only the pulses move, so this many frames a second are enough. */
const REST_MS = 1000 / 30;

interface Camera { x: number; y: number; z: number; rot: number }
interface Label { size?: number; weight?: number; font?: string; color?: string; align?: CanvasTextAlign; halo?: boolean }

const ease = (from: number, to: number, dt: number, rate: number) => to + (from - to) * Math.exp(-rate * dt);
const turn = (from: number, to: number) => Math.atan2(Math.sin(to - from), Math.cos(to - from));
/** Long addresses keep both ends, which are the parts that differ. The panel has them in full. */
const shorten = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 7)}…${text.slice(-6)}` : text);

export class Scene {
  private g: CanvasRenderingContext2D;
  private space: Space = { bodies: [], hub: false, edge: 160, past: false };
  private place: Place = {};
  private cam: Camera = { x: 0, y: 0, z: 0, rot: 0 };
  private w = 0;
  private h = 0;
  /** Room that the panel and the labels of the page cover. */
  private inset = { left: 0, right: 0, top: 0, bottom: 0 };
  private free = false;
  private dirty = true;
  private frame = 0;
  private last = 0;
  private settle: ReturnType<typeof setTimeout> | undefined;
  private pointers = new Map<number, [number, number]>();
  private travelled = 0;
  private spreadOf = 0;
  private stop = new AbortController();
  private motion = window.matchMedia("(prefers-reduced-motion: reduce)");

  constructor(private canvas: HTMLCanvasElement, private go: (place: Place) => void) {
    this.g = canvas.getContext("2d")!;
    const on = { signal: this.stop.signal };
    canvas.addEventListener("wheel", (e) => { e.preventDefault(); this.zoom(Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0016)), ...this.local(e)); }, { ...on, passive: false });
    canvas.addEventListener("pointerdown", (e) => {
      canvas.setPointerCapture(e.pointerId);
      if (this.pointers.size === 0) this.travelled = 0;
      this.pointers.set(e.pointerId, this.local(e));
      this.spreadOf = this.fingers();
    }, on);
    canvas.addEventListener("pointermove", (e) => this.moved(e), on);
    canvas.addEventListener("pointerup", (e) => {
      const only = this.pointers.size === 1;
      this.pointers.delete(e.pointerId);
      this.spreadOf = 0;
      if (only && this.travelled < 6) this.go(this.hit(...this.local(e)) ?? outside(this.place));
    }, on);
    canvas.addEventListener("pointercancel", (e) => { this.pointers.delete(e.pointerId); this.spreadOf = 0; }, on);
    this.motion.addEventListener("change", () => this.wake(), on);
    // A canvas draws with a fallback until the fonts of the page have arrived.
    void Promise.all(['600 16px "Unbounded"', '500 14px "Outfit"', '600 14px "Outfit"', '400 13px "JetBrains Mono"'].map((f) => document.fonts.load(f))).then(() => this.wake());
  }

  destroy() {
    this.stop.abort();
    clearTimeout(this.settle);
    cancelAnimationFrame(this.frame);
    this.frame = -1;
  }

  resize(width: number, height: number, inset: { left: number; right: number; top: number; bottom: number }) {
    const ratio = Math.min(2, window.devicePixelRatio || 1), first = this.w === 0;
    [this.w, this.h, this.inset] = [width, height, inset];
    this.canvas.width = Math.round(width * ratio);
    this.canvas.height = Math.round(height * ratio);
    this.g.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (first) this.cam = this.target();
    this.wake();
  }

  set(space: Space, place: Place) {
    const empty = this.space.bodies.length === 0;
    this.space = space;
    this.place = place;
    this.free = false;
    if (empty && this.w) this.cam = this.target();
    this.wake();
  }

  private wake() {
    this.dirty = true;
    if (this.frame === 0) { this.last = performance.now(); this.frame = requestAnimationFrame(this.tick); }
  }

  private body(id = this.place.device) { return this.space.bodies.find((b) => b.id === id); }
  private focus(b: Body): Ship | undefined {
    return this.place.event !== undefined ? shipOf(b, this.place.event) : b.ships.find((s) => s.id === this.place.program);
  }

  private get cx() { return (this.w + this.inset.left - this.inset.right) / 2; }
  private get cy() { return (this.h + this.inset.top - this.inset.bottom) / 2; }

  private target(): Camera {
    const wide = this.w - this.inset.left - this.inset.right, high = this.h - this.inset.top - this.inset.bottom, b = this.body();
    if (!b) {
      const { bodies } = this.space, room = 150;
      const x = Math.max(...bodies.map((d) => Math.abs(d.x)), 0) + room, y = Math.max(...bodies.map((d) => Math.abs(d.y)), 0) + room;
      return { x: 0, y: 8, z: Math.min(wide / (2 * x), high / (2 * y)), rot: 0 };
    }
    const ship = this.focus(b);
    if (ship) {
      // The program at the left, its connections running to the right through the walls.
      const text = Math.min(170, wide * 0.32), z = Math.min((wide * 0.94 - text) / (0.95 * b.r), high / (0.95 * b.r));
      const along = 0.34 * b.r + (wide * 0.47) / z;
      return { x: b.x + Math.cos(ship.angle) * along, y: b.y + Math.sin(ship.angle) * along, z, rot: -ship.angle };
    }
    const mark = b.signals.find((s) => s.id === this.place.event);
    if (mark) {
      const at = SIGNAL_R * b.r;
      return { x: b.x + Math.cos(mark.angle) * at, y: b.y + Math.sin(mark.angle) * at, z: Math.min(wide, high) / (0.95 * b.r), rot: 0 };
    }
    return { x: b.x, y: b.y, z: Math.min(wide, high) / ((b.ships.length ? 2.72 : 2.3) * b.r), rot: 0 };
  }

  private toScreen(x: number, y: number): [number, number] {
    const { cam } = this, dx = x - cam.x, dy = y - cam.y, c = Math.cos(cam.rot), s = Math.sin(cam.rot);
    return [(dx * c - dy * s) * cam.z + this.cx, (dx * s + dy * c) * cam.z + this.cy];
  }
  private toWorld(x: number, y: number): [number, number] {
    const { cam } = this, dx = (x - this.cx) / cam.z, dy = (y - this.cy) / cam.z, c = Math.cos(cam.rot), s = Math.sin(cam.rot);
    return [dx * c + dy * s + cam.x, -dx * s + dy * c + cam.y];
  }
  private on(b: Body, angle: number, r: number) { return this.toScreen(b.x + Math.cos(angle) * r * b.r, b.y + Math.sin(angle) * r * b.r); }

  private local(e: MouseEvent): [number, number] {
    const box = this.canvas.getBoundingClientRect();
    return [e.clientX - box.left, e.clientY - box.top];
  }
  private fingers() {
    const [a, b] = [...this.pointers.values()];
    return a && b ? Math.hypot(a[0] - b[0], a[1] - b[1]) : 0;
  }

  private moved(e: PointerEvent) {
    const at = this.local(e), before = this.pointers.get(e.pointerId);
    if (!before) { this.canvas.style.cursor = this.hit(...at) ? "pointer" : "grab"; return; }
    this.pointers.set(e.pointerId, at);
    const dx = at[0] - before[0], dy = at[1] - before[1];
    this.travelled += Math.hypot(dx, dy);
    if (this.pointers.size === 2) {
      const now = this.fingers(), [a, b] = [...this.pointers.values()];
      if (this.spreadOf > 0 && now > 0) this.zoom(now / this.spreadOf, (a![0] + b![0]) / 2, (a![1] + b![1]) / 2);
      this.spreadOf = now;
    } else if (this.travelled >= 6) {
      const { cam } = this, c = Math.cos(cam.rot), s = Math.sin(cam.rot);
      cam.x -= (dx * c + dy * s) / cam.z;
      cam.y -= (-dx * s + dy * c) / cam.z;
      this.drift(500);
    }
  }

  private zoom(factor: number, x: number, y: number) {
    const { cam } = this, [wx, wy] = this.toWorld(x, y);
    cam.z = Math.max(0.25, Math.min(40, cam.z * factor));
    const [nx, ny] = this.toWorld(x, y);
    cam.x += wx - nx;
    cam.y += wy - ny;
    this.drift(260);
  }

  /** The camera is in the person's hands. When they let go, it settles on what is in the middle. */
  private drift(after: number) {
    this.free = true;
    this.wake();
    clearTimeout(this.settle);
    this.settle = setTimeout(() => {
      if (this.pointers.size) return this.drift(after);
      this.free = false;
      this.wake();
      const next = this.nearest();
      if (next.device !== this.place.device || (next.program !== this.focusId() && (next.program !== undefined || this.focusId() !== undefined))) this.go(next);
    }, after);
  }
  private focusId() { const b = this.body(); return b && this.focus(b)?.id; }

  private nearest(): Place {
    const { cam } = this, view = Math.min(this.w - this.inset.left - this.inset.right, this.h);
    let best: Place = {};
    for (const b of this.space.bodies) {
      if (Math.hypot(cam.x - b.x, cam.y - b.y) > b.r * 1.2 || b.r * cam.z < view * 0.27) continue;
      best = { device: b.id };
      if (b.r * cam.z < view * 0.62) continue;
      const close = b.ships.map((s) => ({ s, d: Math.abs(turn(s.angle, Math.atan2(cam.y - b.y, cam.x - b.x))) })).sort((p, q) => p.d - q.d)[0];
      if (close && close.d < 0.5 && Math.hypot(cam.x - b.x, cam.y - b.y) > b.r * 0.2) best = { device: b.id, program: close.s.id };
    }
    return best;
  }

  private hit(x: number, y: number): Place | null {
    const [wx, wy] = this.toWorld(x, y), px = 1 / this.cam.z;
    const near = (b: Body, angle: number, r: number, size: number) => Math.hypot(wx - b.x - Math.cos(angle) * r * b.r, wy - b.y - Math.sin(angle) * r * b.r) < Math.max(size * b.r, 12 * px);
    for (const b of this.space.bodies) {
      const big = b.r * this.cam.z > 130;
      if (big) {
        for (const s of b.signals) if (near(b, s.angle, SIGNAL_R, 0.06)) return { device: b.id, event: s.id };
        for (const s of b.ships) if (near(b, s.angle, SHIP_R, s.size * 1.15) || s.ends.some((e) => near(b, e.angle, e.r, 0.02))) return { device: b.id, program: s.id };
      }
      const far = Math.hypot(wx - b.x, wy - b.y) / b.r;
      if (this.place.device === b.id) {
        const wall = b.walls.findIndex((w) => Math.abs(far - w.r) < 0.05);
        if (wall >= 0) return { device: b.id, wall };
      }
      if (far < 1.08) return { device: b.id };
    }
    return null;
  }

  private tick = (time: number) => {
    const still = this.motion.matches, dt = Math.min(0.05, (time - this.last) / 1000);
    const resting = !this.dirty;
    if (resting && time - this.last < REST_MS) { this.frame = requestAnimationFrame(this.tick); return; }
    this.last = time;
    this.dirty = false;
    const to = this.target(), { cam } = this;
    if (!this.free) {
      if (still) this.cam = to;
      else {
        cam.z = Math.exp(ease(Math.log(cam.z || to.z), Math.log(to.z), dt, 4.2));
        cam.x = ease(cam.x, to.x, dt, 4.6);
        cam.y = ease(cam.y, to.y, dt, 4.6);
        cam.rot = to.rot - ease(turn(cam.rot, to.rot), 0, dt, 4.6);
        if (Math.abs(Math.log(cam.z / to.z)) > 0.002 || Math.hypot(cam.x - to.x, cam.y - to.y) * cam.z > 0.4 || Math.abs(turn(cam.rot, to.rot)) > 0.001) this.dirty = true;
      }
    }
    const quiet = still || this.space.past;
    this.draw(quiet ? 0 : time / 1000);
    const pulses = !quiet && this.space.bodies.some((b) => b.live && (this.space.hub || b.ships.some((s) => s.ends.some((e) => e.active))));
    this.frame = this.dirty || pulses ? requestAnimationFrame(this.tick) : 0;
  };

  private text(value: string, x: number, y: number, { size = 14, weight = 500, font = "Outfit", color = INK.ink, align = "center", halo = true }: Label = {}) {
    const { g } = this;
    g.font = `${weight} ${size}px "${font}", sans-serif`;
    g.textAlign = align;
    g.textBaseline = "middle";
    if (halo) { g.strokeStyle = INK.base; g.lineWidth = 5; g.lineJoin = "round"; g.strokeText(value, x, y); }
    g.fillStyle = color;
    g.fillText(value, x, y);
  }
  private faded(alpha: number, paint: () => void) {
    if (alpha <= 0.01) return;
    const before = this.g.globalAlpha;
    this.g.globalAlpha = before * Math.min(1, alpha);
    paint();
    this.g.globalAlpha = before;
  }
  private line(from: [number, number], to: [number, number]) {
    this.g.beginPath();
    this.g.moveTo(...from);
    this.g.lineTo(...to);
    this.g.stroke();
  }
  private dot([x, y]: [number, number], r: number) {
    this.g.beginPath();
    this.g.arc(x, y, r, 0, TAU);
    this.g.fill();
  }
  private polygon(x: number, y: number, r: number, sides: number, from: number) {
    this.g.beginPath();
    for (let n = 0; n < sides; n++) this.g.lineTo(x + r * Math.cos(from + (n * TAU) / sides), y + r * Math.sin(from + (n * TAU) / sides));
    this.g.closePath();
  }

  private draw(time: number) {
    const { g, space, cam } = this;
    g.clearRect(0, 0, this.w, this.h);
    if (!space.bodies.length) return;
    const hub = this.toScreen(0, 0);
    if (space.hub) {
      const r = space.edge * cam.z;
      g.strokeStyle = INK.line;
      g.lineWidth = 1;
      if (r < 4000) {
        g.beginPath();
        g.arc(...hub, r, 0, TAU);
        g.stroke();
        for (let n = 0; n < 120; n++) {
          const a = (n * TAU) / 120 + cam.rot, long = n % 10 ? 5 : 12;
          this.faded(n % 10 ? 0.5 : 1, () => this.line([hub[0] + Math.cos(a) * r, hub[1] + Math.sin(a) * r], [hub[0] + Math.cos(a) * (r + long), hub[1] + Math.sin(a) * (r + long)]));
        }
      }
      for (const [n, b] of space.bodies.entries()) {
        const far = Math.hypot(b.x, b.y), edge = (far - b.r * 1.02) / far, end = this.toScreen(b.x * edge, b.y * edge);
        g.strokeStyle = b.live ? INK.edge : INK.line;
        g.setLineDash([3, 6]);
        this.line(end, hub);
        g.setLineDash([]);
        if (b.live && time) {
          const u = (time * 0.25 + n * 0.4) % 1;
          g.fillStyle = INK.soft;
          this.dot([end[0] + (hub[0] - end[0]) * u, end[1] + (hub[1] - end[1]) * u], 2.2);
        }
      }
      const size = Math.max(9, 13 * cam.z);
      this.polygon(...hub, size, 6, Math.PI / 6);
      g.fillStyle = INK.base;
      g.fill();
      g.strokeStyle = INK.accent;
      g.lineWidth = 1.5;
      g.stroke();
      if (!this.place.device) this.text("SENTINEL X", hub[0], hub[1] + size + 14, { size: 13, color: INK.soft, font: "Unbounded" });
    }
    for (const b of space.bodies) this.drawBody(b, time);
  }

  private drawBody(b: Body, time: number) {
    const { g, cam } = this, [x, y] = this.toScreen(b.x, b.y), R = b.r * cam.z, chosen = this.place.device === b.id;
    if (x + R * 2 < 0 || x - R * 2 > this.w || y + R * 2 < 0 || y - R * 2 > this.h) return;
    const focus = chosen ? this.focus(b) : undefined;
    g.fillStyle = INK.base;
    this.dot([x, y], R * 1.05);

    for (const s of b.ships) this.faded(focus && focus !== s ? 0.18 : 1, () => this.drawLines(b, s, s === focus, time));

    for (const [i, w] of b.walls.entries()) {
      const r = w.r * R, step = TAU / SEGMENTS, lit = chosen && this.place.wall === i, off = (i % 2 ? step / 2 : 0) + cam.rot;
      g.strokeStyle = STATE[w.state];
      g.lineWidth = w.state === "unknown" ? 1.5 : Math.max(2.5, R * 0.032) * (lit ? 1.7 : 1);
      if (w.state === "unknown") {
        g.setLineDash([4, 8]);
        g.beginPath();
        g.arc(x, y, r, 0, TAU);
        g.stroke();
        g.setLineDash([]);
        continue;
      }
      for (let n = 0; n < SEGMENTS; n++) {
        // A warning leaves cracks in a wall. A protection that is off leaves mostly holes.
        if (w.state === "warn" ? n % 5 === 2 : w.state === "bad" && n % 3 !== 0) continue;
        this.faded(lit ? 1 : 0.4 + 0.3 * (((n * 7 + i * 3) % 5) / 5), () => {
          g.beginPath();
          g.arc(x, y, r, n * step + off + 0.02, (n + 1) * step + off - 0.02);
          g.stroke();
        });
      }
    }
    if (focus) {
      for (const [i, w] of b.walls.entries()) {
        const at = this.on(b, focus.angle - 0.36 - (2 - i) * 0.09, w.r);
        this.text(w.name, ...at, { size: 13, color: w.state === "ok" ? INK.soft : STATE[w.state] });
      }
    } else if (chosen && R > 130) {
      for (const w of b.walls) this.text(w.name, ...this.on(b, Math.PI / 2, w.r), { size: R > 200 ? 14 : 12, color: w.state === "ok" ? INK.ink : w.state === "unknown" ? INK.soft : STATE[w.state] });
    }

    if (b.ships.length) {
      g.strokeStyle = INK.line;
      g.lineWidth = 1;
      g.beginPath();
      g.arc(x, y, R * SHIP_R, 0, TAU);
      g.stroke();
    }
    this.drawGlyph(b, x, y, R);
    for (const s of b.ships) {
      const [px, py] = this.on(b, s.angle, SHIP_R), r = s.size * R;
      this.faded(focus && focus !== s ? 0.35 : 1, () => {
        this.polygon(px, py, r, 6, -Math.PI / 2);
        g.fillStyle = s.tone === "bad" ? INK.badFill : s.tone === "warn" ? INK.warnFill : INK.raised;
        g.fill();
        g.strokeStyle = s.tone === "plain" ? (s === focus ? INK.accent : INK.edge) : TONE[s.tone];
        g.lineWidth = s.tone === "plain" ? 1.5 : 2.5;
        g.stroke();
      });
    }
    // After all hexagons, so that none of them covers a name.
    for (const s of focus ? [focus] : R > 150 ? b.ships : []) {
      const [px, py] = this.on(b, s.angle, SHIP_R), size = focus ? 16 : 13, name = shorten(s.name.replace(/\.exe$/i, ""), 20);
      g.font = `600 ${size}px "Outfit", sans-serif`;
      this.text(name, focus ? Math.max(px, g.measureText(name).width / 2 + 10) : px, py + s.size * R + size * 0.85, { size, weight: 600 });
    }
    for (const s of b.signals) {
      const [px, py] = this.on(b, s.angle, SIGNAL_R), own = chosen && this.place.event === s.id;
      this.faded(focus ? 0.35 : 1, () => {
        this.polygon(px, py, Math.max(4, R * (own ? 0.06 : 0.045)), 4, 0);
        g.fillStyle = s.tone === "bad" ? INK.badFill : INK.warnFill;
        g.fill();
        g.strokeStyle = TONE[s.tone];
        g.lineWidth = 2.5;
        g.stroke();
      });
    }
    if (!chosen && R > 24 && !this.place.program && this.place.event === undefined) {
      this.text(b.name, x, y + R * 1.08 + 16, { size: 16, weight: 600, font: "Unbounded" });
    }
  }

  private drawLines(b: Body, s: Ship, focused: boolean, time: number) {
    const { g } = this, from = this.on(b, s.angle, SHIP_R), R = b.r * this.cam.z;
    for (const [n, e] of s.ends.entries()) {
      const to = this.on(b, e.angle, e.r), color = b.live ? TONE[e.tone] : INK.edge;
      g.strokeStyle = color;
      g.fillStyle = color;
      g.lineWidth = e.tone === "plain" ? 1.2 : 2.5;
      this.faded(e.tone === "plain" ? (e.active ? 0.5 : 0.22) : 1, () => this.line(from, to));
      if (time && b.live && e.active) {
        const u = (time * 0.22 + n * 0.37 + s.angle + TAU) % 1;
        this.dot([from[0] + (to[0] - from[0]) * u, from[1] + (to[1] - from[1]) * u], e.tone === "plain" ? 2 : 3);
      }
      this.dot(to, Math.max(2, Math.min(5, R * 0.012)));
      if (focused) this.text(shorten(e.address, 20), to[0] + 12, to[1], { font: "JetBrains Mono", weight: 400, size: 13, align: "left", color: e.tone === "plain" ? INK.soft : TONE[e.tone] });
    }
  }

  private drawGlyph(b: Body, x: number, y: number, R: number) {
    const { g } = this, s = R * (b.phone ? 0.26 : 0.13);
    if (s < 3) return;
    g.strokeStyle = b.live ? INK.soft : INK.edge;
    g.lineWidth = Math.max(1.2, Math.min(3, R * 0.007));
    g.beginPath();
    if (b.phone) {
      g.roundRect(x - s * 0.5, y - s * 0.95, s, s * 1.9, s * 0.14);
      g.moveTo(x - s * 0.13, y + s * 0.76);
      g.lineTo(x + s * 0.13, y + s * 0.76);
    } else {
      g.roundRect(x - s, y - s * 0.75, s * 2, s * 1.25, s * 0.12);
      g.moveTo(x - s * 1.4, y + s * 0.75);
      g.lineTo(x + s * 1.4, y + s * 0.75);
    }
    g.stroke();
  }
}
