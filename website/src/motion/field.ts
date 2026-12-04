// The shaft: one persistent canvas, one state object, driven from the GSAP ticker.
// Pages set the mode (data-field on <main>); scroll sets the depth; falling sets the streak.
import { gsap } from 'gsap';
import { Renderer, Program, Mesh, Triangle, RenderTarget, Texture } from 'ogl';
import { VERT, SCENE, GLYPH } from './shaders';
import { isMobile, isTouch, prefersReducedMotion, onScroll } from '../engine';

export const state = {
  depth: -1, // -1 above the mouth, 0..6 chamber (one per kill-chain phase)
  shift: 0,
  lift: 0,
  dim: 1,
  fall: 0, // 0..1, written from the depth's velocity
  wipe: 1, // first paint starts covered; the loader exit uncovers it
  clear: 0,
  band: 0,
  seal: 0, // 1 = the mouth is closed (404)
};

const RAMP = " .'`:-~=+<*xo#%@"; // 16 steps, dark to bright
const LOOK = 'ΘΣЦФБЏΞЁԌЯ'; // the wordmark's Greek and Cyrillic look-alikes: hot centrepieces
const RULE = '|'; // the streak while falling

export const PHASES = ['recon', 'weaponize', 'deliver', 'exploit', 'install', 'c2', 'actions'];
/** The chamber the camera is in (or falling into). */
export const chamber = () => Math.max(0, Math.min(6, Math.round(state.depth)));

let renderer: Renderer | null = null;
let still = false;
let render: (() => void) | null = null;
let sweep = 0.6;
const pings = [-99, -99, -99, -99];
let pingIndex = 0;
let ready: Promise<void> = Promise.resolve();

export const glReady = () => ready;
export const fieldOn = () => !!renderer;
export const redraw = () => render?.();

/** A sonar ping runs down the shaft walls from the camera. */
export function ping(strength = 1) {
  if (!renderer || strength <= 0) return;
  pings[pingIndex++ % 4] = gsap.ticker.time;
  if (still) render?.();
}

function atlas(): HTMLCanvasElement {
  const glyphs = [...RAMP, ...LOOK, RULE];
  const w = 48, h = 80;
  const c = document.createElement('canvas');
  c.width = w * glyphs.length; c.height = h;
  const ctx = c.getContext('2d')!;
  ctx.fillStyle = '#fff';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  const face = (px: number) => `600 ${px}px "Martian Mono", Menlo, "DejaVu Sans Mono", monospace`;
  ctx.font = face(50);
  const mw = ctx.measureText('M').width;
  const size = Math.min(50, (50 * (w * 0.92)) / mw);
  ctx.font = face(size);
  glyphs.forEach((ch, i) => ctx.fillText(ch, i * w + w / 2, h / 2 + 2));
  return c;
}

export function initField(host: HTMLElement | null) {
  if (!host || renderer) return;
  if (location.search.includes('debug')) (window as unknown as { __field: typeof state }).__field = state;
  const reduced = prefersReducedMotion();
  const saveData = (navigator as unknown as { connection?: { saveData?: boolean } }).connection?.saveData;
  if (saveData) return;
  try {
    renderer = new Renderer({ dpr: Math.min(devicePixelRatio, isMobile() ? 1.5 : 2), alpha: false, antialias: false, depth: false });
  } catch {
    renderer = null;
    return;
  }
  const gl = renderer.gl;
  if (!gl) { renderer = null; return; }
  gl.clearColor(0.075, 0.035, 0.067, 1);
  const canvas = gl.canvas as HTMLCanvasElement;
  canvas.classList.add('gl-canvas');
  host.appendChild(canvas);

  const geometry = new Triangle(gl);
  const target = new RenderTarget(gl, {
    width: 2, height: 2, depth: false,
    minFilter: gl.NEAREST, magFilter: gl.NEAREST, generateMipmaps: false,
  } as ConstructorParameters<typeof RenderTarget>[1]);
  const atlasTex = new Texture(gl, { generateMipmaps: false, flipY: false, minFilter: gl.LINEAR, magFilter: gl.LINEAR });

  const sway = { x: 0, y: 0 };
  const sceneU = {
    uRes: { value: [1, 1] }, uCell: { value: [1, 1] }, uTime: { value: 0 },
    uDepth: { value: state.depth }, uShift: { value: 0 }, uLift: { value: 0 }, uSweep: { value: 0 }, uSeal: { value: 0 },
    uSway: { value: [0, 0] }, uPings: { value: pings },
  };
  const glyphU = {
    tScene: { value: target.texture }, tAtlas: { value: atlasTex },
    uCell: { value: [1, 1] }, uGrid: { value: [1, 1] }, uGlyphs: { value: RAMP.length + [...LOOK].length + 1 }, uRamp: { value: RAMP.length },
    uDim: { value: 1 }, uFall: { value: 0 }, uWipe: { value: 1 }, uClear: { value: 0 }, uBand: { value: 0 }, uTime: { value: 0 },
  };
  const sceneMesh = new Mesh(gl, { geometry, program: new Program(gl, { vertex: VERT, fragment: SCENE, uniforms: sceneU, depthTest: false }) });
  const glyphMesh = new Mesh(gl, { geometry, program: new Program(gl, { vertex: VERT, fragment: GLYPH, uniforms: glyphU, depthTest: false }) });

  const resize = () => {
    const dpr = renderer!.dpr;
    const cw = (isMobile() ? 7 : 9) * dpr;
    const ch = cw / 0.6;
    renderer!.setSize(innerWidth, innerHeight);
    const W = innerWidth * dpr, H = innerHeight * dpr;
    const cols = Math.ceil(W / cw), rows = Math.ceil(H / ch);
    target.setSize(cols, rows);
    sceneU.uRes.value = [W, H];
    sceneU.uCell.value = [cw, ch];
    glyphU.uCell.value = [cw, ch];
    glyphU.uGrid.value = [cols, rows];
    if (still) render?.();
  };

  render = () => {
    const t = gsap.ticker.time;
    sceneU.uTime.value = t; glyphU.uTime.value = t;
    sceneU.uDepth.value = state.depth;
    sceneU.uShift.value = state.shift;
    sceneU.uLift.value = state.lift;
    sceneU.uSeal.value = state.seal;
    sceneU.uSweep.value = sweep;
    sceneU.uSway.value = [sway.x, sway.y];
    sceneU.uPings.value = pings;
    glyphU.uDim.value = state.dim;
    glyphU.uFall.value = state.fall;
    glyphU.uWipe.value = state.wipe;
    glyphU.uClear.value = state.clear;
    glyphU.uBand.value = state.band;
    renderer!.render({ scene: sceneMesh, target });
    renderer!.render({ scene: glyphMesh });
  };

  ready = document.fonts.load('600 50px "Martian Mono"').catch(() => {}).then(() => {
    atlasTex.image = atlas();
    resize();
    render!();
    document.documentElement.classList.add('gl-on');
  });

  addEventListener('resize', resize);

  if (reduced) {
    still = true;
    state.wipe = 0;
    return;
  }

  const aim = { x: 0, y: 0 };
  const touch = isTouch();
  if (touch) onScroll(({ velocity }) => { aim.y = gsap.utils.clamp(-0.5, 0.5, velocity / 60); });
  else addEventListener('pointermove', (e) => { aim.x = e.clientX / innerWidth - 0.5; aim.y = e.clientY / innerHeight - 0.5; }, { passive: true });

  let wasHidden = false;
  gsap.ticker.add((time, deltaMs) => {
    const r = gsap.ticker.deltaRatio();
    if (touch) aim.y *= Math.pow(0.92, r);
    const k = 1 - Math.pow(0.95, r);
    sway.x += (aim.x * 0.6 + Math.sin(time * 0.11) * 0.1 - sway.x) * k;
    sway.y += (aim.y * 0.6 + Math.cos(time * 0.13) * 0.08 - sway.y) * k;
    sweep = (sweep + (Math.min(deltaMs, 50) / 1000) * 0.9) % (Math.PI * 2);
    if (!atlasTex.image) return;
    const hidden = state.dim < 0.004 && state.wipe < 0.001;
    if (hidden && wasHidden) return;
    wasHidden = hidden;
    render!();
  });
}
