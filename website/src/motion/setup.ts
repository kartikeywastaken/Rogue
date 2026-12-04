// Global motion for Rogue. Runs once on the client, before the first page initializes.
import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import {
  onPage, setLoaderFormat, setLoaderExit, setTransition, loaderTask,
  ease, isMobile, isTouch, prefersReducedMotion,
} from '../engine';
import { initField, state, ping, glReady, fieldOn, redraw, PHASES } from './field';

// Latin letters and their Greek / Cyrillic look-alikes (the wordmark's trick, applied to text).
const LOOK: Record<string, string> = {
  A: 'Λ', B: 'Б', C: 'С', D: 'Ð', E: 'Σ', F: 'Ғ', G: 'Ԍ', H: 'Н', I: 'І', J: 'Ј', K: 'К', L: 'Ł', M: 'М',
  N: 'И', O: 'Θ', P: 'Р', Q: 'Ǫ', R: 'Я', S: 'Ѕ', T: 'Т', U: 'Ц', V: 'Ѵ', W: 'Ш', X: 'Ж', Y: 'Ү', Z: 'Ζ',
  a: 'а', b: 'ь', c: 'с', d: 'ԁ', e: 'ё', f: 'ғ', g: 'ɡ', h: 'һ', i: 'і', j: 'ј', k: 'κ', l: 'ӏ', m: 'м',
  n: 'п', o: 'σ', p: 'р', q: 'ԛ', r: 'г', s: 'ѕ', t: 'т', u: 'ц', v: 'ν', w: 'ш', x: 'х', y: 'у', z: 'ʐ',
};

/** A scan cursor passes left to right; letters ahead of it show their look-alikes, behind it the
 *  real word settles. The effect is an aria-hidden pseudo-element over the real text, so assistive
 *  tech and copy always get the real words. */
const running = new WeakMap<HTMLElement, gsap.core.Tween>();
export function decode(el: HTMLElement, duration = 0.5) {
  const real = el.textContent || '';
  running.get(el)?.kill();
  const o = { p: 0 };
  const done = () => { el.classList.remove('is-decoding'); delete el.dataset.fx; running.delete(el); };
  el.classList.add('dc', 'is-decoding');
  const t = gsap.to(o, {
    p: 1, duration, ease: 'none',
    onUpdate: () => {
      const n = Math.floor(o.p * (real.length + 1));
      const ahead = [...real.slice(n + 1)].map((c) => LOOK[c] ?? c).join('');
      el.dataset.fx = real.slice(0, n) + (n < real.length ? '▍' : '') + ahead;
    },
    onComplete: done,
    onInterrupt: done,
  });
  running.set(el, t);
  return t;
}

type Mode = { seal: number; band: number; depth: number; shift: number; lift: number; dim: number; fall: number };
const modes: Record<string, () => Mode> = {
  home: () => ({ seal: 0, band: 0, depth: -1, shift: isMobile() ? 0 : 0.3, lift: isMobile() ? 0.12 : 0, dim: 1, fall: 0 }),
  manual: () => ({ seal: 0, band: 1, depth: -0.55, shift: isMobile() ? 0 : 0.22, lift: isMobile() ? 0.3 : 0.26, dim: 0.95, fall: 0 }),
  dry: () => ({ seal: 1, band: 0, depth: -0.95, shift: isMobile() ? 0 : 0.28, lift: isMobile() ? 0.2 : 0, dim: isMobile() ? 0.6 : 0.9, fall: 0 }),
};

function applyMode() {
  const name = document.querySelector<HTMLElement>('main')?.dataset.field || 'home';
  Object.assign(state, (modes[name] || modes.home)());
  if (prefersReducedMotion()) redraw();
}

/** The beam uncovers the screen: one clockwise turn from 12 o'clock. */
function uncover(duration = 1.3) {
  return gsap.timeline()
    .set(state, { clear: 0 })
    .to(state, { clear: 1, duration, ease: ease.inOut })
    .set(state, { wipe: 0, clear: 0 });
}

export function setupMotion() {
  const reduced = prefersReducedMotion();
  initField(document.getElementById('gl'));
  loaderTask(glReady());

  if (!document.getElementById('loader')) glReady().then(() => uncover(1.2));

  setLoaderFormat((p) => `${String(Math.round(p)).padStart(3, '0')}%`);
  setLoaderExit((root) => {
    const tl = gsap.timeline();
    tl.to(root.querySelectorAll('[data-loader-out]'), { yPercent: -120, duration: 0.45, ease: ease.inOut, stagger: 0.04 })
      .to(root, { autoAlpha: 0, duration: 0.3, ease: 'power2.out' }, '-=0.15')
      .add(() => { glReady().then(() => uncover(1.3)); }, '-=0.3');
    return tl;
  });

  // Page transition: one turn of the beam covers the screen, the page swaps, the next turn clears it.
  setTransition({
    leave: (c) => {
      const html = document.documentElement;
      if (!fieldOn()) {
        return gsap.timeline().set(c, { autoAlpha: 1 })
          .fromTo(c.querySelector('.curtain__panel'), { clipPath: 'inset(0 100% 0 0)' }, { clipPath: 'inset(0 0% 0 0)', duration: 0.7, ease: ease.inOut });
      }
      html.classList.add('is-swept');
      return gsap.timeline()
        .set(state, { clear: 0 })
        .to(state, { dim: Math.max(state.dim, 0.7), duration: 0.3 }, 0)
        .fromTo(state, { wipe: 0 }, { wipe: 1, duration: 0.8, ease: ease.inOut }, 0);
    },
    enter: (c) => {
      const html = document.documentElement;
      if (!fieldOn()) {
        return gsap.timeline()
          .to(c.querySelector('.curtain__panel'), { clipPath: 'inset(0 0 0 100%)', duration: 0.8, ease: ease.inOut })
          .set(c, { autoAlpha: 0 });
      }
      html.classList.remove('is-swept');
      uncover(1.0);
      return gsap.timeline().to({}, { duration: 0.3 });
    },
  });

  // Fixed corners step aside while reading downwards, return on the way up.
  let last = 0;
  const frame = () => {
    const y = scrollY;
    if (Math.abs(y - last) < 4) return;
    document.documentElement.classList.toggle('frame-away', y > 160 && y > last);
    last = y;
  };
  gsap.ticker.add(frame);

  onPage(() => {
    applyMode();
    document.querySelectorAll<HTMLAnchorElement>('[data-nav] a').forEach((a) => {
      const here = a.pathname === location.pathname && !a.hash;
      if (here) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
  });

  // Hover and focus: the look-alike sweep on primary text targets.
  onPage(() => {
    if (reduced) return;
    const off: (() => void)[] = [];
    document.querySelectorAll<HTMLElement>('[data-decode]').forEach((host) => {
      const label = host.querySelector<HTMLElement>('[data-decode-text]') || host;
      const run = () => { if (isTouch()) return; decode(label); };
      const runFocus = () => { if (host.matches(':focus-visible')) decode(label); };
      const stop = () => running.get(label)?.progress(1);
      host.addEventListener('pointerenter', run);
      host.addEventListener('focus', runFocus);
      host.addEventListener('blur', stop);
      off.push(() => { stop(); host.removeEventListener('pointerenter', run); host.removeEventListener('focus', runFocus); host.removeEventListener('blur', stop); });
    });
    return () => off.forEach((f) => f());
  });

  // The wordmark changes spelling, as the TUI does: a beam passes and the next one is left behind.
  onPage(() => {
    const wm = document.querySelector<HTMLElement>('[data-wordmark]');
    if (!wm || reduced) return;
    const faces = [...wm.querySelectorAll<HTMLElement>('[data-face]')];
    const note = wm.querySelector<HTMLElement>('[data-wordmark-note]');
    const notes = (wm.dataset.notes || '').split('|');
    let at = 0;
    const next = () => {
      const from = faces[at];
      at = (at + 1) % faces.length;
      const to = faces[at];
      gsap.set(to, { clipPath: 'inset(0 100% 0 0)' });
      to.hidden = false;
      gsap.timeline()
        .to(from, { clipPath: 'inset(0 0 0 100%)', duration: 0.7, ease: ease.inOut }, 0)
        .to(to, { clipPath: 'inset(0 0% 0 0)', duration: 0.7, ease: ease.inOut }, 0)
        .add(() => {
          from.hidden = true;
          gsap.set(from, { clearProps: 'clipPath' });
          if (note && notes[at]) { note.textContent = notes[at]; decode(note, 0.6); }
        });
    };
    const loop = gsap.delayedCall(6, function repeat() { next(); loop.restart(true); });
    return () => loop.kill();
  });

  // Copy buttons: a probe goes out from the target host.
  onPage(() => {
    const off: (() => void)[] = [];
    document.querySelectorAll<HTMLButtonElement>('[data-copy]').forEach((btn) => {
      const src = document.getElementById(btn.dataset.copy || '');
      const label = btn.querySelector<HTMLElement>('[data-copy-label]');
      const click = async () => {
        const text = src?.textContent?.trim() || '';
        try { await navigator.clipboard.writeText(text); } catch { return; }
        if (label) { label.textContent = 'Copied'; setTimeout(() => (label.textContent = 'Copy'), 1600); }
        ping(1.3);
      };
      btn.addEventListener('click', click);
      off.push(() => btn.removeEventListener('click', click));
    });
    return () => off.forEach((f) => f());
  });

  // Install tabs.
  onPage(() => {
    const tabs = [...document.querySelectorAll<HTMLButtonElement>('[data-tab]')];
    if (!tabs.length) return;
    const out = document.getElementById('install-cmd');
    const select = (btn: HTMLButtonElement) => {
      tabs.forEach((t) => t.setAttribute('aria-pressed', String(t === btn)));
      if (out) { out.textContent = btn.dataset.tab || ''; if (!reduced) decode(out, 0.6); }
      ping(0.8);
    };
    const off = tabs.map((t) => {
      const fn = () => select(t);
      t.addEventListener('click', fn);
      return () => t.removeEventListener('click', fn);
    });
    return () => off.forEach((f) => f());
  });

  // HOME: the descent. The hero lowers the camera into the shaft mouth; every [data-chamber] block
  // below drops it one chamber (one kill-chain phase) as its top crosses the viewport. The fall's
  // speed streaks the glyphs; the shaft brightens for the drop and dims again to read.
  onPage(({ intro }) => {
    const hero = document.querySelector<HTMLElement>('[data-hero]');
    if (!hero) return;
    const readout = document.querySelector<HTMLElement>('[data-phase-readout]');
    const chip = document.querySelector<HTMLElement>('[data-phase-chip]');
    const chipText = chip?.querySelector<HTMLElement>('[data-phase-chip-text]');
    const phaseEls = [...document.querySelectorAll<HTMLElement>('[data-chain] [data-phase]')];
    const blocks = [...document.querySelectorAll<HTMLElement>('[data-chamber]')].map((el) => ({ el, n: Number(el.dataset.chamber) }));
    const base = state.shift;
    const inOut = gsap.parseEase('power2.inOut');
    const clamp = gsap.utils.clamp(0, 1);
    let last = state.depth;
    let landed = -1;
    let hideChip: gsap.core.Tween | null = null;
    const label = (d: number) => {
      const n = Math.max(0, Math.min(6, Math.round(d)));
      return `${String(n + 1).padStart(2, '0')}/07 · ${PHASES[n]} · −${(Math.max(0, d) * 12).toFixed(1)} m`;
    };
    const tick = () => {
      const vh = innerHeight;
      const hr = hero.getBoundingClientRect();
      const hp = clamp(-hr.top / Math.max(1, hr.height - vh));
      let depth = -1 + hp;
      let wave = 0;
      for (const b of blocks) {
        const f = clamp((0.75 * vh - b.el.getBoundingClientRect().top) / (0.4 * vh));
        if (f > 0) { depth = b.n - 1 + inOut(f); wave = Math.sin(Math.PI * f); }
      }
      if (readout) { const txt = label(depth); if (readout.textContent !== txt) readout.textContent = txt; }
      const now = PHASES[Math.max(0, Math.min(6, Math.round(depth)))];
      phaseEls.forEach((el) => el.classList.toggle('is-now', el.dataset.phase === now));
      if (reduced) {
        const step = depth < 0 ? -1 : Math.round(depth);
        if (step !== state.depth) { state.depth = step; state.dim = step < 0 ? 1 : 0.5; redraw(); }
        return;
      }
      const speed = clamp(Math.abs(depth - last) * 26 / Math.max(0.5, gsap.ticker.deltaRatio()));
      last = depth;
      state.depth = depth;
      state.fall += (speed - state.fall) * 0.18;
      state.shift = base * (1 - inOut(Math.min(hp * 1.6, 1)));
      state.dim = depth < 0 ? 1 : 0.32 + 0.68 * wave;
      // land: flash the phase you have just reached
      const n = depth < 0 ? -1 : Math.round(depth);
      if (n !== landed && chip && chipText) {
        landed = n;
        if (n >= 0 && Math.abs(depth - n) < 0.35) {
          chipText.textContent = `${String(n + 1).padStart(2, '0')} ${PHASES[n].toUpperCase()}`;
          chip.classList.add('is-on');
          decode(chipText, 0.5);
          ping(1);
          hideChip?.kill();
          hideChip = gsap.delayedCall(2.2, () => chip.classList.remove('is-on'));
        } else if (n < 0) chip.classList.remove('is-on');
      }
    };
    gsap.ticker.add(tick);
    if (!reduced) {
      intro.from('[data-hero-meta]', { autoAlpha: 0, y: 16, duration: 1, ease: ease.out, stagger: 0.08 }, 0.35);
      intro.from('.hero__word .wordmark__face:not([hidden])', { clipPath: 'inset(0 100% 0 0)', duration: 1.1, ease: ease.inOut }, 0.05);
      gsap.to('[data-hero-a]', { autoAlpha: 0, yPercent: -18, ease: 'none', scrollTrigger: { trigger: hero, start: 'top top', end: '28% top', scrub: true } });
      gsap.fromTo('[data-hero-b]', { autoAlpha: 0, y: 40 }, { autoAlpha: 1, y: 0, ease: 'none', scrollTrigger: { trigger: hero, start: '55% bottom', end: '80% bottom', scrub: true } });
    }
    return () => { gsap.ticker.remove(tick); hideChip?.kill(); };
  });

  // HOME: the mission. Each operator's chapter types its feed and sends a ping down the shaft.
  onPage(() => {
    const chapters = [...document.querySelectorAll<HTMLElement>('[data-chapter]')];
    const outs = [...document.querySelectorAll<HTMLElement>('[data-out]')];
    if (!chapters.length || !outs.length) return;
    const tab = document.querySelector<HTMLElement>('[data-session-name]');
    const roleEls = [...document.querySelectorAll<HTMLElement>('[data-role]')];
    const crew: Record<string, string[]> = { specialists: ['exploiter', 'infiltrator', 'exfiltrator', 'ghost'] };
    let active = -1;
    const show = (i: number) => {
      if (i === active) return;
      active = i;
      const name = chapters[i].dataset.chapter || '';
      chapters.forEach((c, j) => c.classList.toggle('is-active', j === i));
      roleEls.forEach((r) => r.classList.toggle('is-on', (crew[name] || [name]).includes(r.dataset.role || '')));
      outs.forEach((o, j) => {
        const on = j === i;
        o.hidden = !on;
        if (!on || reduced) return;
        const cmd = o.querySelector<HTMLElement>('.ln--cmd .ln__t');
        if (cmd) decode(cmd, 0.6);
        gsap.fromTo(o.querySelectorAll('.ln:not(.ln--cmd)'), { autoAlpha: 0, x: -6 }, { autoAlpha: 1, x: 0, duration: 0.4, ease: ease.soft, stagger: 0.08, delay: 0.3 });
      });
      if (tab) tab.textContent = `◆ ROGUE / WAR ROOM · ${name}`;
      ping(1.2);
    };
    show(0);
    chapters.forEach((c, i) => ScrollTrigger.create({ trigger: c, start: 'top 60%', end: 'bottom 60%', onToggle: (s) => s.isActive && show(i) }));
  });

  // HOME: flag rows send a small probe where you point.
  onPage(() => {
    const rows = [...document.querySelectorAll<HTMLElement>('[data-ping-row]')];
    if (!rows.length || reduced) return;
    const off = rows.map((r) => {
      const fn = () => ping(0.6);
      r.addEventListener('pointerenter', fn);
      return () => r.removeEventListener('pointerenter', fn);
    });
    return () => off.forEach((f) => f());
  });

  // MANUAL: the scope shows in the top band, then sinks as you read.
  onPage(() => {
    const head = document.querySelector('.man__head');
    if (!head || reduced) return;
    gsap.fromTo(state, { dim: 0.9 }, { dim: 0, ease: 'none', immediateRender: false, scrollTrigger: { trigger: head, start: 'top top', end: 'bottom top', scrub: true } });
  });

  // MANUAL: the index follows the reader.
  onPage(() => {
    const links = [...document.querySelectorAll<HTMLAnchorElement>('[data-toc] a')];
    if (!links.length) return;
    links.forEach((a) => {
      const sec = document.getElementById(a.hash.slice(1));
      if (!sec) return;
      ScrollTrigger.create({
        trigger: sec, start: 'top 40%', end: 'bottom 40%',
        onToggle: (s) => {
          if (!s.isActive) return;
          links.forEach((l) => l.removeAttribute('aria-current'));
          a.setAttribute('aria-current', 'location');
        },
      });
    });
    const lastLink = links[links.length - 1];
    ScrollTrigger.create({
      trigger: document.body, start: 'bottom-=2 bottom', end: 'bottom bottom',
      onEnter: () => { links.forEach((l) => l.removeAttribute('aria-current')); lastLink.setAttribute('aria-current', 'location'); },
    });
  });
}
