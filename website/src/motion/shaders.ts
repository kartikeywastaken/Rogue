// The shaft. Pass 1 raymarches a real 3D scene (a square shaft cut through seven chambers, one per
// kill-chain phase, separated by sliding blast-door hatches) at one sample per terminal cell.
// Pass 2 draws every cell as a glyph chosen by brightness; hot centrepieces switch to the Greek and
// Cyrillic look-alikes of Rogue's wordmark, and falling streaks the glyphs into vertical rules.
export const VERT = /* glsl */ `
attribute vec2 uv;
attribute vec2 position;
varying vec2 vUv;
void main() { vUv = uv; gl_Position = vec4(position, 0.0, 1.0); }
`;

export const CHAMBERS = 7;

export const SCENE = /* glsl */ `
precision highp float;
uniform vec2 uRes;      // screen, device px
uniform vec2 uCell;     // one cell, device px
uniform float uTime;
uniform float uDepth;   // -1 = above the mouth, 0..6 = chamber index (fractional while falling)
uniform float uShift;   // horizontal offset of the shaft in the frame
uniform float uLift;    // vertical offset
uniform float uSweep;   // recon radar angle, radians
uniform float uSeal;    // 1 = the mouth is sealed (404: out of scope)
uniform vec2 uSway;     // camera sway, lagged pointer
uniform vec4 uPings;    // start times of up to four sonar pings travelling down the walls
varying vec2 vUv;

const float W = 2.4;    // shaft half-width
const float H = 6.0;    // chamber height
const float TAU = 6.2831853;

float camY;             // set in main: hatches open as the camera passes them

mat2 rot(float a) { float c = cos(a), s = sin(a); return mat2(c, -s, s, c); }
float sdBox(vec3 p, vec3 b) { vec3 q = abs(p) - b; return length(max(q, 0.0)) + min(max(q.x, max(q.y, q.z)), 0.0); }
float sdCyl(vec3 p, float r, float h) { return max(length(p.xz) - r, abs(p.y) - h); }
float sdTorus(vec3 p, float R, float r) { return length(vec2(length(p.xz) - R, p.y)) - r; }

// one centrepiece per kill-chain phase, in chamber-local space (floor at y = -1.6)
float piece(vec3 q, float c) {
  float t = uTime;
  if (c < 0.5) {                                   // recon: a radar mast and its turning arm
    float mast = sdCyl(q - vec3(0.0, -0.7, 0.0), 0.08, 0.9);
    vec3 a = q - vec3(0.0, 0.28, 0.0);
    a.xz = rot(uSweep) * a.xz;
    float arm = sdBox(a - vec3(0.55, 0.0, 0.0), vec3(0.6, 0.05, 0.1));
    return min(mast, arm);
  } else if (c < 1.5) {                            // weaponize: a gear
    vec3 g = q; g.xz = rot(t * 0.35) * g.xz;
    float sector = TAU / 12.0;
    float a = atan(g.z, g.x);
    float a2 = mod(a + sector * 0.5, sector) - sector * 0.5;
    vec2 pr = vec2(cos(a2), sin(a2)) * length(g.xz);
    float tooth = sdBox(vec3(pr.x - 1.08, g.y, pr.y), vec3(0.16, 0.16, 0.11));
    float disc = sdCyl(g, 0.96, 0.16);
    float hole = sdCyl(g, 0.38, 0.3);
    float hub = sdCyl(g, 0.2, 0.42);
    return min(max(min(disc, tooth), -hole), hub);
  } else if (c < 2.5) {                            // deliver: a payload held in a gimbal
    float ball = length(q) - 0.48;
    vec3 r1 = q; r1.yz = rot(t * 0.6) * r1.yz;
    vec3 r2 = q; r2.xy = rot(1.5708 + t * 0.45) * r2.xy;
    vec3 r3 = q; r3.xz = rot(t * 0.3) * r3.xz; r3.xy = rot(0.8) * r3.xy;
    float rings = min(sdTorus(r1, 0.95, 0.045), min(sdTorus(r2, 0.8, 0.045), sdTorus(r3, 1.1, 0.04)));
    return min(ball, rings);
  } else if (c < 3.5) {                            // exploit: a cube prised apart
    vec3 e = q; e.xz = rot(0.5 + t * 0.12) * e.xz;
    float gap = 0.1 + 0.12 * (0.5 + 0.5 * sin(t * 1.3));
    float a = sdBox(e - vec3(-(0.5 + gap), 0.0, 0.0), vec3(0.5, 0.62, 0.62));
    float b = sdBox(e - vec3(0.5 + gap, 0.0, 0.0), vec3(0.5, 0.62, 0.62));
    float wedge = sdBox(e - vec3(0.0, 0.75, 0.0), vec3(gap * 0.7, 0.32, 0.08));
    return min(min(a, b), wedge);
  } else if (c < 4.5) {                            // install: a stack that settles, twisting
    float d = 1e3;
    for (int k = 0; k < 5; k++) {
      float fk = float(k);
      vec3 s = q - vec3(0.0, -1.2 + fk * 0.34, 0.0);
      s.xz = rot(fk * 0.35 + t * 0.22) * s.xz;
      d = min(d, sdBox(s, vec3(0.72 - fk * 0.07, 0.13, 0.72 - fk * 0.07)));
    }
    return d;
  } else if (c < 5.5) {                            // c2: a beacon mast
    float mast = sdCyl(q - vec3(0.0, -0.35, 0.0), 0.06, 1.25);
    float top = length(q - vec3(0.0, 1.0, 0.0)) - 0.2;
    vec3 d1 = q - vec3(0.0, 0.45, 0.0); d1.xz = rot(t * 0.5) * d1.xz;
    float dish = sdBox(d1 - vec3(0.32, 0.0, 0.0), vec3(0.26, 0.03, 0.2));
    return min(min(mast, top), dish);
  }
  vec3 v = q - vec3(0.0, -1.42, 0.0);              // actions: the vault door at the bottom
  float door = sdCyl(v, 1.75, 0.12);
  float hub = sdCyl(v - vec3(0.0, 0.18, 0.0), 0.36, 0.14);
  vec3 sp = v; sp.xz = rot(t * 0.15) * sp.xz;
  float sector = TAU / 6.0;
  float a = atan(sp.z, sp.x);
  float a2 = mod(a + sector * 0.5, sector) - sector * 0.5;
  vec2 pr = vec2(cos(a2), sin(a2)) * length(sp.xz);
  float spoke = sdBox(vec3(pr.x - 0.85, sp.y - 0.17, pr.y), vec3(0.5, 0.05, 0.05));
  return min(min(door, hub), spoke);
}

float openAt(float yf) { return smoothstep(2.6, 0.35, abs(camY - yf)); }

// x: distance, y: material (0 wall, 1 centrepiece, 2 ground outside, 3 light/seam, 4 hatch)
vec2 map(vec3 p) {
  float m = max(abs(p.x), abs(p.z));
  float earth = max(p.y, W - m);                    // the ground with the shaft cut through it
  vec2 res = vec2(earth, p.y > -0.05 ? 2.0 : 0.0);
  float collar = max(max(abs(p.y - 0.14) - 0.14, W - m), m - W - 0.34);
  if (collar < res.x) res = vec2(collar, 0.0);
  if (uSeal > 0.5) {
    float lid = max(abs(p.y - 0.05) - 0.05, m - W);
    if (lid < res.x) res = vec2(lid, 4.0);
  }
  // nearest hatch floor, k = 1..7 at y = -H k; the last one never opens
  float k = clamp(floor(-p.y / H + 0.5), 1.0, 7.0);
  float yf = -H * k;
  float g = k < 6.5 ? max(openAt(yf) * W, 0.09) : 0.0;   // every hatch stays open a lit crack
  float hatch = max(max(abs(p.y - yf) - 0.08, g - abs(p.x)), m - W);
  if (hatch < res.x) res = vec2(hatch, 4.0);
  // centrepiece of the chamber this point is in
  float c = clamp(floor(-p.y / H), 0.0, 6.0);
  if (p.y < 0.0) {
    float pc = piece(p - vec3(0.0, -H * (c + 1.0) + 1.6, 0.0), c);
    if (pc < res.x) res = vec2(pc, 1.0);
  }
  return res;
}

vec3 normalAt(vec3 p) {
  vec2 e = vec2(0.002, 0.0);
  return normalize(vec3(
    map(p + e.xyy).x - map(p - e.xyy).x,
    map(p + e.yxy).x - map(p - e.yxy).x,
    map(p + e.yyx).x - map(p - e.yyx).x));
}

float ping(float y, float t0) {
  float age = uTime - t0;
  if (age <= 0.0 || age > 3.0) return 0.0;
  float band = camY - 0.5 - age * 4.0;
  return exp(-pow((y - band) * 3.0, 2.0)) * exp(-age * 0.9);
}

vec3 camAt(float d) {
  if (d < 0.0) {
    vec3 inside = vec3(1.2, -0.7, 1.2);
    return mix(vec3(0.45, 7.2, 1.1), inside, smoothstep(-1.0, 0.0, d));
  }
  float a = 0.785 + d * 1.15;
  return vec3(1.7 * cos(a), -H * d - 0.7, 1.7 * sin(a));
}

void main() {
  vec2 frag = gl_FragCoord.xy * uCell;
  float mn = min(uRes.x, uRes.y);
  vec2 uv = (frag - 0.5 * uRes) / mn;
  uv.x -= uShift;
  uv.y -= uLift;

  float d = uDepth;
  vec3 ro = camAt(d);
  ro.xz += uSway * (d < 0.0 ? 1.0 : 0.25);
  camY = ro.y;
  float dc = max(d, 0.0);
  vec3 ta = vec3(0.0, -H * dc - H + 1.6 + 0.4, 0.0);
  ta = mix(vec3(0.0, -4.0, 0.0), ta, smoothstep(-1.0, 0.0, d));
  vec3 ww = normalize(ta - ro);
  vec3 up = abs(ww.y) > 0.97 ? vec3(0.0, 0.0, -1.0) : vec3(0.0, 1.0, 0.0);
  vec3 uu = normalize(cross(ww, up));
  vec3 vv = cross(uu, ww);
  float focal = d < 0.0 ? mix(1.45, 0.95, smoothstep(-1.0, 0.0, d)) : 0.95;
  vec3 rd = normalize(uv.x * uu + uv.y * vv + focal * ww);

  float t = 0.0;
  vec2 h = vec2(1.0, -1.0);
  float steps = 0.0;
  for (int i = 0; i < 90; i++) {
    vec3 p = ro + rd * t;
    h = map(p);
    if (h.x < 0.0012 * t || t > 60.0) break;
    t += h.x * 0.85;
    steps += 1.0;
  }

  float lum = 0.0;
  float mat = 2.0;
  if (t < 60.0) {
    vec3 p = ro + rd * t;
    vec3 n = normalAt(p);
    vec3 ld = normalize(vec3(-0.4, 1.0, -0.3));
    float diff = max(dot(n, ld), 0.0);
    float face = max(dot(n, -rd), 0.0);
    float ao = 1.0 - steps / 180.0;
    float fog = exp(-t * 0.055);
    float pings = ping(p.y, uPings.x) + ping(p.y, uPings.y) + ping(p.y, uPings.z) + ping(p.y, uPings.w);
    mat = h.y;
    if (h.y < 0.5) {                                 // walls: steel panels, seams, corner light strips
      float m = max(abs(p.x), abs(p.z));
      float along = abs(p.x) > abs(p.z) ? p.z : p.x;
      vec2 pan = abs(fract(vec2(along * 1.25, p.y * 1.0)) - 0.5);
      float seam = 1.0 - smoothstep(0.0, 0.05, 0.5 - max(pan.x, pan.y));
      float corner = 1.0 - smoothstep(0.0, 0.22, (W - abs(p.x)) + (W - abs(p.z)));
      lum = (0.1 + 0.22 * diff + 0.22 * face) * ao * fog + 0.12 * seam * fog + 0.9 * pings;
      if (corner > 0.4 && m > W - 0.3) { mat = 3.0; lum = (0.55 + 0.4 * corner) * fog; }
    } else if (h.y < 1.5) {                          // the phase's centrepiece
      lum = (0.2 + 0.42 * diff + 0.22 * face) * ao * mix(1.0, fog, 0.5);
    } else if (h.y < 2.5) {                          // the ground around the mouth: a dim lattice
      vec2 gl = abs(fract(p.xz * 1.0 + 0.5) - 0.5);
      float lattice = 1.0 - smoothstep(0.0, 0.05, min(gl.x, gl.y));
      float r = max(abs(p.x), abs(p.z));
      lum = (0.03 + 0.07 * lattice) * (1.0 - smoothstep(W + 1.0, W + 9.0, r));
    } else if (h.y < 4.5) {                          // hatch doors: plates, centre seam, recon radar
      float k = clamp(floor(-p.y / H + 0.5), 1.0, 7.0);
      float g = k < 6.5 ? max(openAt(-H * k) * W, 0.09) : 0.0;
      vec2 pl = abs(fract(p.xz * 1.6) - 0.5);
      float plate = 1.0 - smoothstep(0.0, 0.05, 0.5 - max(pl.x, pl.y));
      float edge = 1.0 - smoothstep(0.0, 0.08, abs(abs(p.x) - g));
      lum = (0.2 + 0.2 * diff) * fog + 0.12 * plate * fog;
      if (edge > 0.3 && uSeal < 0.5 && k < 6.5) { mat = 3.0; lum = 0.9 * mix(1.0, fog, 0.4); }
      if (k < 1.5 && uSeal < 0.5) {                  // chamber 1 floor: the recon sweep
        float r = length(p.xz);
        float trail = r > 0.001 ? fract((uSweep - atan(p.z, p.x)) / TAU) : 0.5;
        float beam = exp(-trail * 6.0) * (1.0 - smoothstep(W - 0.2, W, r));
        float rings = 1.0 - smoothstep(0.0, 0.04, abs(fract(r / 0.8) - 0.5) - 0.46);
        lum += (0.85 * beam + 0.22 * rings) * fog;
      }
    }
  }
  lum = clamp(lum, 0.0, 1.0);
  gl_FragColor = vec4(lum, mat / 8.0, 0.0, 1.0);
}
`;

export const GLYPH = /* glsl */ `
precision highp float;
uniform sampler2D tScene;
uniform sampler2D tAtlas;
uniform vec2 uCell;
uniform vec2 uGrid;
uniform float uGlyphs;  // glyphs in the atlas
uniform float uRamp;    // ramp glyphs; then look-alikes; the last glyph is the streak rule
uniform float uDim;
uniform float uFall;    // 0..1 how fast the camera is falling
uniform float uWipe;    // 0..1: a sheet of glyphs drops over the screen
uniform float uClear;   // 0..1: it drops away again
uniform float uBand;    // 1 = only the top band shows (manual page)
uniform float uTime;
varying vec2 vUv;

float hash(vec2 p) { return fract(sin(dot(p, vec2(41.3, 289.1))) * 15731.743); }

void main() {
  vec2 px = gl_FragCoord.xy;
  vec2 cell = floor(px / uCell);
  vec2 cuv = fract(px / uCell);
  vec4 s = texture2D(tScene, (cell + 0.5) / uGrid);
  float lum = s.r;
  float mat = floor(s.g * 8.0 + 0.5);
  // falling: light smears upward (the scene rushes up past the camera)
  float streak = 0.0;
  if (uFall > 0.02) {
    for (int k = 1; k <= 6; k++) {
      float fk = float(k);
      if (fk > uFall * 6.0 + 0.5) break;
      vec4 a = texture2D(tScene, (cell + vec2(0.0, -fk) + 0.5) / uGrid);
      float w = (1.0 - fk / 7.0) * uFall;
      streak = max(streak, a.r * w);
    }
    lum = max(lum, streak);
  }
  float sy = (cell.y + 0.5) / uGrid.y;

  lum *= mix(1.0, smoothstep(0.45, 0.92, sy), uBand);
  lum *= uDim;
  lum *= 0.93 + 0.07 * hash(cell + floor(uTime * 6.0)); // phosphor shimmer

  // page transition: a sheet of glyphs falls over the screen from the top, then on through
  float jag = 0.03 * hash(vec2(cell.x, 0.0)) + 0.02 * sin(cell.x * 0.31 + uTime * 4.0);
  float top = 1.0 - sy;
  float covered = step(top, uWipe * 1.12 - jag) * step(uClear * 1.12 - jag, top);
  float crest = covered * max(smoothstep(uWipe * 1.12 - jag - 0.06, uWipe * 1.12 - jag, top), 1.0 - smoothstep(uClear * 1.12 - jag, uClear * 1.12 - jag + 0.06, top) * step(0.001, uClear));
  float body = 0.36 + 0.2 * hash(cell + floor(uTime * 12.0));
  lum = mix(lum, mix(body, 0.97, crest), covered);

  bool hot = mat > 0.5 && mat < 1.5 && covered < 0.5 && lum > 0.58;
  bool rule = covered < 0.5 && streak > 0.12 && streak >= s.r * uDim && uFall > 0.25;
  float look = uGlyphs - uRamp - 1.0;
  float idx;
  if (rule) idx = uGlyphs - 1.0;
  else if (hot) idx = uRamp + floor(fract(hash(cell) + floor(uTime * 2.0) * 0.37) * look);
  else idx = floor(clamp(lum, 0.0, 0.999) * uRamp);
  vec2 at = vec2((idx + cuv.x) / uGlyphs, 1.0 - cuv.y);
  float gl = texture2D(tAtlas, at).a;

  vec3 ground = vec3(0.075, 0.035, 0.067);
  vec3 col;
  if (covered > 0.5 || (mat > 0.5 && mat < 1.5) || mat > 2.5) {
    col = mix(vec3(0.30, 0.07, 0.13), vec3(1.0, 0.35, 0.37), smoothstep(0.05, 0.62, lum));   // red phosphor
    col = mix(col, vec3(1.0, 0.86, 0.84), smoothstep(0.8, 1.0, lum));
  } else if (mat < 0.5) {
    col = mix(vec3(0.24, 0.10, 0.17), vec3(0.78, 0.42, 0.48), smoothstep(0.05, 0.6, lum));   // steel walls, warm
  } else {
    col = mix(vec3(0.20, 0.12, 0.18), vec3(0.43, 0.34, 0.41), smoothstep(0.0, 0.2, lum));   // ground outside
  }
  gl_FragColor = vec4(mix(ground, col, gl), 1.0);
}
`;
