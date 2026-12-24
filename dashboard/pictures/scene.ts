import { Color, PCFShadowMap, PerspectiveCamera, Scene, WebGLRenderer, type Object3D } from "three";
import { buildCity, buildWeather, mood, shield, SHIELD_R } from "../src/lib/city";
import { World } from "../src/lib/world";

/**
 * Draws the still pictures of the island: one for each landmark of the dashboard, and the turntable of the phone app.
 * The phone gets pictures because its graphics chip is too weak for the real thing. See render.mjs.
 */
declare global { interface Window { landmark: (spot: string) => void; phone: (part: string, turn: number) => void } }

/** The same numbers are in Island.kt, which puts the words on the pictures. */
const PHONE = { spots: ["threats", "presence", "apps", "network", "analyst"], fov: 34, distance: 70, elevation: 0.27, height: 6 };
const host = document.getElementById("host")!;

window.landmark = (spot) => {
  host.textContent = "";
  const world = new World(host, () => undefined, () => undefined);
  world.resize(innerWidth, innerHeight, { left: innerWidth / 2, right: 60, top: 0, bottom: 40 });
  world.set({ bodies: [], hub: false, edge: 0, past: false }, { spot }, {});
};

let kept: { gl: WebGLRenderer; stage: Scene; camera: PerspectiveCamera; light: ReturnType<typeof buildWeather>; weather: ReturnType<typeof mood>; domes: Record<string, Object3D> } | undefined;

function phone() {
  const gl = new WebGLRenderer({ antialias: true }), stage = new Scene(), weather = mood(), light = buildWeather(stage, weather);
  gl.shadowMap.enabled = true;
  gl.shadowMap.type = PCFShadowMap;
  gl.localClippingEnabled = true;
  gl.setSize(innerWidth, innerHeight);
  host.append(gl.domElement);
  weather.t.value = 3;
  buildCity(stage, PHONE.spots);
  const domes = { whole: shield(weather, SHIELD_R, "#5affe6", 0.9, 0, 0.12), cracked: shield(weather, SHIELD_R, "#ffb050", 1.1, 0.14, 0.12), broken: shield(weather, SHIELD_R, "#ff4a32", 1.2, 0.4, 0.1) };
  const camera = new PerspectiveCamera(PHONE.fov, innerWidth / innerHeight, 1, 900);
  return { gl, stage, camera, light, weather, domes };
}

/** Part is evening, alarm, or the name of a shield alone on black, which the app adds to the picture. */
window.phone = (part, turn) => {
  kept ??= phone();
  const { gl, stage, camera, light, weather, domes } = kept, a = (turn * Math.PI) / 180, { distance: d, elevation: e, height } = PHONE;
  camera.position.set(Math.cos(a) * Math.cos(e) * d, height + Math.sin(e) * d, Math.sin(a) * Math.cos(e) * d);
  camera.lookAt(0, height, 0);
  if (part in domes) {
    const alone = new Scene();
    alone.background = new Color("#000");
    alone.add(domes[part]!);
    gl.render(alone, camera);
    return;
  }
  const bad = part === "alarm";
  weather.k.value = bad ? 1 : 0;
  light.sun.intensity = bad ? 2.7 : 5.4;
  light.sun.color.set(bad ? "#ff7a5a" : "#ffd9a8");
  light.hemi.intensity = bad ? 1.25 : 1.9;
  gl.render(stage, camera);
};
