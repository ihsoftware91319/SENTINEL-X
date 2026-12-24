import {
  AdditiveBlending, BackSide, BoxGeometry, type BufferGeometry, CanvasTexture, Color, ConeGeometry, CylinderGeometry, DirectionalLight, DoubleSide, EdgesGeometry, ExtrudeGeometry,
  Group, HemisphereLight, IcosahedronGeometry, InstancedMesh, LineBasicMaterial, LineSegments, type Material, Mesh, MeshBasicMaterial, MeshLambertMaterial, NearestFilter, Object3D,
  OctahedronGeometry, Plane, PlaneGeometry, type Scene, ShaderMaterial, Shape, SphereGeometry, SRGBColorSpace, TorusGeometry, Vector3,
} from "three";

/**
 * The island itself: sea, sky, the city with one landmark for each place, and the pieces that a device's island is made of.
 * Houses and trees are scenery and stand for nothing. What stands for something is set in world.ts.
 */

const TAU = Math.PI * 2;
const CITY_R = 12.6;
export const SHIELD_R = 15.4;
const SPOT_R = 9.8;

/** Shared by every shader. t is time, k how red the sky is, n how much it is night. */
export const mood = () => ({ t: { value: 0 }, k: { value: 0 }, n: { value: 0 }, sun: { value: new Vector3(-0.82, 0.2, -0.55).normalize() } });
export type Mood = ReturnType<typeof mood>;

const SKY = `uniform float k,n;uniform vec3 sun;
vec3 sky(vec3 d){float h=clamp(d.y,0.,1.);
 vec3 day=mix(mix(vec3(1.,.62,.36),vec3(.93,.33,.30),smoothstep(0.,.22,h)),vec3(.10,.27,.40),smoothstep(.12,.75,h));
 vec3 bad=mix(mix(vec3(.66,.20,.17),vec3(.27,.07,.13),smoothstep(0.,.25,h)),vec3(.05,.02,.05),smoothstep(.1,.6,h));
 vec3 night=mix(vec3(.16,.42,.50),vec3(.02,.07,.13),smoothstep(0.,.5,h));
 float s=max(dot(d,sun),0.);
 day+=vec3(1.,.72,.38)*(pow(s,14.)*.35+pow(s,120.)*.5);bad+=vec3(.42,.13,.06)*(pow(s,14.)*.35+pow(s,120.)*.5);night+=vec3(.5,.7,.75)*pow(s,60.)*.3;
 float disc=smoothstep(.9965,.9972,s);
 day=mix(day,vec3(1.,.93,.74),disc);bad=mix(bad,vec3(1.,.45,.3),disc);night=mix(night,vec3(.9,.96,.94),smoothstep(.9985,.9989,s));
 return mix(mix(day,bad,k),night,n);}`;

let seed = 7;
const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;

const mat = (color: string) => new MeshLambertMaterial({ color, flatShading: true });
export const M = {
  cream: mat("#ffe6c7"), rose: mat("#f08a6c"), brick: mat("#c4513f"), teal: mat("#1d7f86"), deep: mat("#174a57"), gold: mat("#f3b355"), rock: mat("#8c4a3f"),
  rock2: mat("#b8654d"), sand: mat("#f5c08d"), leaf: mat("#1f6b61"), red: mat("#e0341f"), orange: mat("#f2812e"), grey: mat("#7d8f90"),
  glow: new MeshBasicMaterial({ color: "#fff9dc" }), aqua: new MeshBasicMaterial({ color: "#c5fff2" }), dark: new MeshBasicMaterial({ color: "#0b2f38" }),
  hot: new MeshBasicMaterial({ color: "#ff6a4a" }), amber: new MeshBasicMaterial({ color: "#ffb35c" }),
};
export const LIGHT = { plain: M.aqua, warn: M.amber, bad: M.hot };

interface Turn { rx?: number; ry?: number; rz?: number }
export function add(group: Object3D, geometry: BufferGeometry, material: Material, x = 0, y = 0, z = 0, turn: Turn = {}): Mesh {
  const m = new Mesh(geometry, material);
  m.position.set(x, y, z);
  m.rotation.set(turn.rx ?? 0, turn.ry ?? 0, turn.rz ?? 0);
  m.castShadow = m.receiveShadow = material instanceof MeshLambertMaterial;
  group.add(m);
  return m;
}
export const box = (w: number, h: number, d: number) => new BoxGeometry(w, h, d).translate(0, h / 2, 0);
export const cyl = (top: number, bottom: number, h: number, sides = 8) => new CylinderGeometry(top, bottom, h, sides).translate(0, h / 2, 0);
export const cone = (r: number, h: number, sides: number) => new ConeGeometry(r, h, sides).translate(0, h / 2, 0);

/** One terrace with an uneven outline. */
export function land(group: Object3D, r: number, h: number, y: number, material: Material, wobble: number) {
  const s = new Shape();
  for (let i = 0; i < 44; i++) {
    const a = (i / 44) * TAU, q = r + Math.sin(a * 3 + r) * wobble + Math.sin(a * 7) * wobble * 0.5 + rnd() * wobble * 0.4;
    s[i ? "lineTo" : "moveTo"](Math.cos(a) * q, Math.sin(a) * q);
  }
  add(group, new ExtrudeGeometry(s, { depth: h, bevelSize: 0.22, bevelThickness: 0.2, bevelSegments: 1 }).rotateX(-Math.PI / 2), material, 0, y);
}

export interface Turner { mesh: Object3D; y: number; x: number }
const ring = (r: number, thick = 0.05) => new TorusGeometry(r, thick, 6, 32).rotateX(Math.PI / 2);

const LANDMARK: Record<string, (g: Group, spin: Turner[]) => number> = {
  network(g, spin) {
    add(g, cyl(0.35, 0.9, 3.6, 4), M.cream); add(g, cyl(0.09, 0.14, 2.2, 6), M.brick, 0, 3.6);
    for (const [y, r] of [[4, 0.7], [4.7, 0.5], [5.3, 0.3]] as const) add(g, ring(r), M.aqua, 0, y);
    spin.push({ mesh: add(g, new SphereGeometry(0.75, 10, 6, 0, TAU, 0, 1.1), M.rose, 0.75, 2.4, 0, { rz: 2.1 }), y: 0.1, x: 0 });
    add(g, new SphereGeometry(0.14), M.glow, 0, 5.9);
    return 6.4;
  },
  firewall(g) {
    for (const s of [-1, 1]) {
      add(g, box(1, 3.3, 1), M.brick, 0, 0, s * 1.15); add(g, cone(0.85, 1.1, 4).rotateY(Math.PI / 4), M.teal, 0, 3.3, s * 1.15); add(g, box(0.1, 0.6, 0.3), M.glow, 0.5, 2, s * 1.15);
    }
    add(g, box(0.7, 0.8, 1.5), M.cream, 0, 2.2);
    for (let i = 0; i < 5; i++) add(g, box(0.09, 2.3, 0.09), M.gold, 0.15, 0, -0.5 + i * 0.25);
    return 4.6;
  },
  files(g, spin) {
    add(g, box(2.3, 1.2, 2.3), M.cream); add(g, new SphereGeometry(1.15, 14, 8, 0, TAU, 0, Math.PI / 2), M.gold, 0, 1.2);
    add(g, cyl(0.55, 0.55, 0.2, 20).rotateZ(-Math.PI / 2), M.deep, 1.15, 0.7);
    spin.push({ mesh: add(g, new TorusGeometry(0.34, 0.05, 6, 6).rotateY(Math.PI / 2), M.glow, 1.4, 0.7), y: 0, x: 0.4 });
    for (const s of [-1, 1]) for (const q of [-1, 1]) add(g, cyl(0.13, 0.16, 1.6, 8), M.rose, s * 1.15, 0, q * 1.15);
    return 2.8;
  },
  presence(g, spin) {
    add(g, cyl(0.5, 0.85, 3.8, 10), M.cream);
    for (const y of [0.9, 2.3]) add(g, cyl(0.8 - y * 0.09, 0.84 - y * 0.09, 0.55, 10), M.brick, 0, y);
    add(g, cyl(0.75, 0.6, 0.25, 10), M.deep, 0, 3.8); add(g, cyl(0.36, 0.36, 0.7, 10), M.glow, 0, 4.05); add(g, cone(0.65, 0.7, 10), M.brick, 0, 4.75);
    const light = new MeshBasicMaterial({ color: "#ffe9b0", transparent: true, opacity: 0.16, depthWrite: false, side: DoubleSide });
    spin.push({ mesh: add(g, new ConeGeometry(1.1, 9, 16, 1, true).translate(0, -4.5, 0).rotateZ(Math.PI / 2), light, 0, 4.4), y: 0.2, x: 0 });
    return 5.6;
  },
  apps(g) {
    for (const [x, z, h, m] of [[0, 0, 2.7, M.rose], [1, 0.5, 1.7, M.cream], [-0.9, 0.6, 2.1, M.teal], [0.2, -1.05, 1.5, M.gold], [-0.8, -0.8, 1.2, M.cream], [0.95, -0.7, 2.3, M.brick]] as const) {
      add(g, box(0.85, h, 0.85), m, x, 0, z);
      for (let y = 0.3; y < h - 0.2; y += 0.45) for (const q of [-0.2, 0.2]) add(g, box(0.06, 0.2, 0.18), M.glow, x + 0.42, y, z + q);
    }
    return 3;
  },
  threats(g) {
    add(g, cyl(0.75, 1.05, 2.6, 6), M.deep); add(g, cyl(1.05, 0.75, 0.6, 6), M.brick, 0, 2.6); add(g, cyl(0.8, 0.8, 0.5, 6), M.glow, 0, 3.2);
    add(g, cone(1.15, 1, 6), M.brick, 0, 3.7); add(g, cyl(0.04, 0.04, 1.2, 5), M.gold, 0, 4.6);
    return 5.6;
  },
  analyst(g, spin) {
    add(g, cyl(1.3, 1.4, 1.1, 14), M.cream); add(g, new SphereGeometry(1.28, 18, 9, 0, TAU, 0, Math.PI / 2), M.teal, 0, 1.1); add(g, cyl(0.2, 0.3, 1.7, 10).rotateZ(-0.8), M.gold, 0.3, 1.7);
    spin.push({ mesh: add(g, new TorusGeometry(1.75, 0.04, 6, 40).rotateX(1.2), M.aqua, 0, 1.6), y: 0.25, x: 0 });
    return 3;
  },
  devices(g) {
    add(g, box(2.6, 0.18, 0.9), M.brick, 1.1, -0.35); add(g, box(1.1, 1.3, 1.5), M.cream, -0.4); add(g, cone(1.15, 0.8, 4).rotateY(Math.PI / 4), M.teal, -0.4, 1.3);
    for (const x of [0.6, 1.6, 2.3]) add(g, cyl(0.07, 0.07, 1, 6), M.deep, x, -0.7, 0.4);
    add(g, new SphereGeometry(0.16), M.glow, 2.3, 0.4, 0.4); add(g, cyl(0.12, 0.12, 2.4, 6), M.gold, -0.4, 1.3, 0.6);
    return 3.3;
  },
};

/** Windows, some of them lit. */
function windows() {
  const c = document.createElement("canvas");
  c.width = c.height = 64;
  const g = c.getContext("2d")!;
  g.fillStyle = "#000";
  g.fillRect(0, 0, 64, 64);
  for (let i = 0; i < 16; i++) if (rnd() > 0.35) { g.fillStyle = rnd() > 0.3 ? "#ffd27a" : "#ff9f5a"; g.fillRect((i % 4) * 16 + 5, Math.floor(i / 4) * 16 + 4, 6, 8); }
  const t = new CanvasTexture(c);
  t.colorSpace = SRGBColorSpace;
  t.magFilter = NearestFilter;
  return t;
}

export interface Landmark { id: string; angle: number; at: Vector3; top: Vector3 }

export function buildCity(scene: Scene, spots: string[]): { landmarks: Landmark[]; spin: Turner[] } {
  seed = 7;
  const spin: Turner[] = [], count = spots.length;
  land(scene, 12.6, 1, -0.9, M.rock, 0.6); land(scene, 11.8, 0.7, 0.1, M.sand, 0.5); land(scene, 7.6, 1.1, 0.8, M.rock2, 0.35);
  land(scene, 7.3, 0.25, 1.95, M.sand, 0.3); land(scene, 4.1, 1.3, 2.2, M.rock2, 0.2); land(scene, 3.8, 0.2, 3.5, M.sand, 0.15);

  const N = 190, o = new Object3D();
  const houses = new InstancedMesh(box(1, 1, 1), new MeshLambertMaterial({ emissiveMap: windows(), emissive: "#ffffff" }), N);
  const roofs = new InstancedMesh(new ConeGeometry(0.78, 1, 4).rotateY(Math.PI / 4).translate(0, 0.5, 0), mat("#ffffff"), N);
  const walls = ["#ffe2c2", "#f7c49c", "#f29d7d", "#ffd9ad", "#e87f66", "#ffeeda"], tiles = ["#c4513f", "#1d7f86", "#a83c3c", "#174a57", "#d96a48"];
  for (let i = 0; i < N; i++) {
    const low = i < 125;
    let a: number, r: number, near: number;
    do {
      a = rnd() * TAU;
      r = low ? 8.5 + rnd() * 2.6 : 4.8 + rnd() * 2;
      near = Math.abs((((a / TAU) * count + 0.5) % 1) - 0.5) * (TAU / count) * r;
    } while (low && near < 1.75);
    const w = 0.5 + rnd() * 0.45, h = 0.5 + rnd() * (low ? 1 : 1.5);
    o.rotation.set(0, -a + (rnd() - 0.5) * 0.5, 0);
    o.position.set(Math.cos(a) * r, low ? 0.95 : 2.3, Math.sin(a) * r);
    o.scale.set(w, h, w);
    o.updateMatrix();
    houses.setMatrixAt(i, o.matrix);
    houses.setColorAt(i, new Color(walls[Math.floor(rnd() * 6)]));
    o.position.y += h;
    o.scale.set(w * 1.12, rnd() > 0.3 ? 0.3 + rnd() * 0.35 : 0.07, w * 1.12);
    o.updateMatrix();
    roofs.setMatrixAt(i, o.matrix);
    roofs.setColorAt(i, new Color(tiles[Math.floor(rnd() * 5)]));
  }
  for (const m of [houses, roofs]) { m.castShadow = m.receiveShadow = true; scene.add(m); }
  const trees = new InstancedMesh(cone(0.2, 1.5, 6), M.leaf, 80);
  for (let i = 0; i < 80; i++) {
    const a = rnd() * TAU, r = i % 3 ? 11 + rnd() * 0.6 : 7.3 + rnd() * 0.3;
    o.position.set(Math.cos(a) * r, i % 3 ? 0.9 : 1.6, Math.sin(a) * r);
    o.rotation.set(0, 0, 0);
    o.scale.setScalar(0.5 + rnd() * 0.6);
    o.updateMatrix();
    trees.setMatrixAt(i, o.matrix);
  }
  trees.castShadow = trees.receiveShadow = true;
  scene.add(trees);

  const keep = new Group();
  keep.position.y = 3.6;
  scene.add(keep);
  add(keep, cyl(1.5, 2.1, 1.6), M.cream); add(keep, cyl(1, 1.35, 3.2), M.cream, 0, 1.6); add(keep, cyl(1.35, 1.05, 0.5), M.brick, 0, 4.8);
  add(keep, cyl(0.62, 0.8, 2.2), M.cream, 0, 5.3); add(keep, cone(0.95, 1.9, 8), M.teal, 0, 7.5); add(keep, new OctahedronGeometry(0.42), M.glow, 0, 10);
  for (let i = 0; i < 8; i++) {
    const a = ((i + 0.5) / 8) * TAU;
    add(keep, box(0.3, 1.4, 0.3), M.brick, Math.cos(a) * 1.75, 1, Math.sin(a) * 1.75);
    add(keep, box(0.13, 0.5, 0.13), M.glow, Math.cos(a) * 1.08, 3, Math.sin(a) * 1.08, { ry: -a });
  }
  for (const i of [0, 1]) spin.push({ mesh: add(keep, ring(2.1 + i * 0.6, 0.055), i ? M.gold : M.aqua, 0, 6.4 + i * 0.7, 0, { rx: 0.25 - i * 0.5 }), y: i ? -0.15 : 0.2, x: 0 });

  const landmarks = spots.map((id, i) => {
    const g = new Group(), angle = (i / count) * TAU, at = new Vector3(Math.cos(angle) * SPOT_R, 1, Math.sin(angle) * SPOT_R);
    g.position.copy(at);
    g.rotation.y = -angle;
    const high = LANDMARK[id]!(g, spin);
    scene.add(g);
    return { id, angle, at, top: new Vector3(at.x, 1 + high, at.z) };
  });
  return { landmarks, spin };
}

/** Sky, sea and light. */
export function buildWeather(scene: Scene, uniforms: Mood) {
  scene.add(new Mesh(new SphereGeometry(420, 32, 20), new ShaderMaterial({
    side: BackSide, depthWrite: false, uniforms,
    vertexShader: "varying vec3 d;void main(){d=position;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
    fragmentShader: `${SKY}varying vec3 d;float h(vec2 p){return fract(sin(dot(p,vec2(12.9,78.2)))*43758.5);}
    float no(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h(i),h(i+vec2(1,0)),f.x),mix(h(i+vec2(0,1)),h(i+vec2(1,1)),f.x),f.y);}
    void main(){vec3 v=normalize(d);vec3 c=sky(v);float a=atan(v.z,v.x);vec2 q=vec2(a*5.,v.y*34.);float m=no(q)+.5*no(q*2.1)+.25*no(q*4.3);
    float cl=smoothstep(.95,1.35,m)*smoothstep(.02,.1,v.y)*(1.-smoothstep(.2,.5,v.y));
    c=mix(c,mix(mix(vec3(1.,.78,.6),vec3(.5,.06,.05),k),vec3(.12,.27,.33),n),cl*.6);
    vec2 g=vec2(a*60.,v.y*70.);float st=step(.985,h(floor(g)))*smoothstep(.35,.05,length(fract(g)-.5))*smoothstep(.05,.3,v.y);c+=n*st*(1.-cl)*.8;
    gl_FragColor=vec4(c,1.);}`,
  })));
  const sea = new Mesh(new PlaneGeometry(800, 800, 120, 120).rotateX(-Math.PI / 2), new ShaderMaterial({
    uniforms,
    vertexShader: "uniform float t;varying vec3 w;void main(){vec3 p=position;p.y+=sin(p.x*.35+t)*.12+sin(p.z*.5-t*1.2)*.1;w=p;gl_Position=projectionMatrix*modelViewMatrix*vec4(p,1.);}",
    fragmentShader: `${SKY}uniform float t;varying vec3 w;float h(vec2 p){return fract(sin(dot(p,vec2(12.9,78.2)))*43758.5);}
    float no(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);return mix(mix(h(i),h(i+vec2(1,0)),f.x),mix(h(i+vec2(0,1)),h(i+vec2(1,1)),f.x),f.y);}
    void main(){vec3 v=normalize(cameraPosition-w);float far=length(cameraPosition-w);
    vec2 q=w.xz;q+=vec2(sin(q.y*.13+1.)+.6*sin(q.y*.31),sin(q.x*.17)+.6*sin(q.x*.29+2.))*1.3;float calm=(.35+1.1*no(w.xz*.16+t*.05))/(1.+far*far*.0004);vec3 m=normalize(vec3((sin(q.x*.9+t)*.05+sin(q.y*2.3+q.x*1.1-t*1.4)*.07)*(.3/(1.+far*far*.0004)+calm)+sin(q.x*5.1-q.y*2.+t*2.)*.03*calm,1.,(cos(q.y*1.1-t)*.05+sin(q.x*2.9-q.y*1.7+t*1.6)*.07)*(.3/(1.+far*far*.0004)+calm)+sin(q.y*6.3+q.x+t*2.)*.03*calm));
    float f=pow(1.-max(dot(m,v),0.),3.6);vec3 r=reflect(-v,m);r.y=abs(r.y);
    vec3 deep=mix(mix(vec3(.012,.135,.18),vec3(.09,.008,.02),k),vec3(.01,.06,.1),n);
    q=w.xz;float e=length(q)+sin(atan(q.y,q.x)*7.)*.5;float shore=1.-smoothstep(12.5,17.5,e);deep=mix(deep,mix(mix(vec3(.05,.5,.5),vec3(.4,.04,.05),k),vec3(.04,.26,.34),n),shore*.8);
    vec3 c=mix(deep,sky(r),clamp(f*.85+.04,0.,1.));c+=mix(mix(vec3(1.,.8,.5),vec3(1.,.2,.1),k),vec3(.5,.7,.7),n)*pow(max(dot(r,sun),0.),160.)*1.1;
    c+=smoothstep(.35,0.,abs(e-13.3-sin(t*.8)*.35))*.35;
    c=mix(c,sky(normalize(vec3(-v.x,.015,-v.z))),smoothstep(60.,380.,far));gl_FragColor=vec4(c,1.);}`,
  }));
  scene.add(sea);
  const hemi = new HemisphereLight("#ffd9b8", "#3a7f8c", 1.9), sun = new DirectionalLight("#ffd9a8", 5.4);
  sun.position.set(-34, 21, 12);
  sun.castShadow = true;
  sun.shadow.mapSize.set(2048, 2048);
  Object.assign(sun.shadow.camera, { left: -17, right: 17, top: 17, bottom: -17, near: 5, far: 80 });
  sun.shadow.bias = -0.0006;
  sun.shadow.normalBias = 0.04;
  // Without shadows, so that the side towards the viewer does not turn black.
  const fill = new DirectionalLight("#b5e2e6", 1.3);
  fill.position.set(30, 12, 8);
  scene.add(hemi, sun, fill);
  return { hemi, sun };
}

/** Only the edge of a shield shows. With holes, parts of it are missing. */
export function shield(uniforms: Mood, r: number, tint: string, strength: number, holes: number, seams: number): Group {
  const g = new Group();
  const dome = new Mesh(new SphereGeometry(r, 40, 20, 0, TAU, 0, Math.PI / 2), new ShaderMaterial({
    transparent: true, depthWrite: false, side: DoubleSide, blending: AdditiveBlending, uniforms: { ...uniforms, tint: { value: new Color(tint) }, on: { value: strength }, holes: { value: holes } },
    vertexShader: "varying vec3 w,o,m;void main(){o=position;m=normalize(position);vec4 q=modelMatrix*vec4(position,1.);w=q.xyz;gl_Position=projectionMatrix*viewMatrix*q;}",
    fragmentShader: `uniform float t,on,holes;uniform vec3 tint;varying vec3 w,o,m;void main(){vec3 v=normalize(cameraPosition-w);
    vec3 d=normalize(o);float cell=sin(d.x*9.+d.y*4.)*sin(d.z*9.-d.y*5.);if(cell<holes*2.-1.)discard;
    float f=pow(1.-abs(dot(m,v)),3.);float s=smoothstep(.93,1.,sin(d.y*17.-t*1.2));gl_FragColor=vec4(tint*(f*.6+s*.06+.03)*on,1.);}`,
  }));
  g.add(dome);
  if (seams > 0) {
    const lines = new LineBasicMaterial({ color: tint, transparent: true, opacity: seams, depthWrite: false, clippingPlanes: [new Plane(new Vector3(0, 1, 0), 0)] });
    g.add(new LineSegments(new EdgesGeometry(new IcosahedronGeometry(r, 3)), lines));
  }
  return g;
}

/** A pillar of light over something that needs the owner. */
export function beacon(uniforms: Mood, color: string, high: number): Mesh {
  return new Mesh(new CylinderGeometry(0.34, 0.2, high, 16, 1, true).translate(0, high / 2, 0), new ShaderMaterial({
    transparent: true, depthWrite: false, side: DoubleSide, blending: AdditiveBlending, uniforms: { ...uniforms, tint: { value: new Color(color) }, high: { value: high } },
    vertexShader: "varying float y;void main(){y=position.y;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
    fragmentShader: "uniform float t,high;uniform vec3 tint;varying float y;void main(){float u=y/high;gl_FragColor=vec4(tint*pow(1.-u,1.6)*(.75+.25*sin(t*4.)),1.);}",
  }));
}
