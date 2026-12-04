// Port of internal/tui/wordmark.go: block masks for the ROGUE look-alikes, laid out with a gap,
// and the ANSI Shadow outline computed (XOR of unit-cell edges), never hand-drawn.
const glyphs: Record<string, string[]> = {
  R: ['', '', '######', '##...##', '######', '##...##', '##...##', ''],
  Θ: ['', '', '.######', '##....##', '########', '##....##', '.######', ''],
  Ԍ: ['', '', '.######', '##', '##...###', '##....##', '.######', ''],
  Ц: ['', '', '##....##', '##....##', '##....##', '##....##', '##########', '........##'],
  Σ: ['', '', '#######', '###', '.###', '###', '#######', ''],
  Ф: ['', '', '...##', '.######', '##.##.##', '.######', '...##', ''],
  Б: ['', '', '########', '##', '#######', '##....##', '#######', ''],
  Џ: ['', '', '##....##', '##....##', '##....##', '##....##', '########', '...##'],
  Ξ: ['', '', '########', '', '.######', '', '########', ''],
  Ё: ['.##..##', '', '#######', '##', '#####', '##', '#######', ''],
};
const ROWS = 8;

export function mask(word: string, gap = 2): boolean[][] {
  let px: boolean[][] = Array.from({ length: ROWS }, () => []);
  [...word].forEach((ch, i) => {
    const g = glyphs[ch];
    const w = Math.max(...g.map((r) => r.length));
    for (let y = 0; y < ROWS; y++) {
      if (i > 0) px[y].push(...Array(gap).fill(false));
      const row = g[y].padEnd(w, '.');
      for (const c of row) px[y].push(c === '#');
    }
  });
  const used = (y: number) => px[y].some(Boolean);
  while (px.length && !used(0)) px = px.slice(1);
  while (px.length && !used(px.length - 1)) px = px.slice(0, -1);
  return px;
}

/** Shadow edges: the block outline, as unit lattice segments [x1, y1, x2, y2]. */
export function outline(px: boolean[][]): number[][] {
  const edges = new Map<string, boolean>();
  const toggle = (a: [number, number], b: [number, number]) => {
    if (b[0] < a[0] || b[1] < a[1]) [a, b] = [b, a];
    const k = `${a[0]},${a[1]},${b[0]},${b[1]}`;
    edges.set(k, !edges.get(k));
  };
  px.forEach((row, y) => row.forEach((on, x) => {
    if (!on) return;
    toggle([x, y], [x + 1, y]);
    toggle([x + 1, y], [x + 1, y + 1]);
    toggle([x, y + 1], [x + 1, y + 1]);
    toggle([x, y], [x, y + 1]);
  }));
  return [...edges].filter(([, on]) => on).map(([k]) => k.split(',').map(Number));
}

export const CELL_H = 2; // a terminal cell is about twice as tall as it is wide

function hex(h: string) { return [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)); }
export function ramp(n: number, ...stops: string[]) {
  return Array.from({ length: n }, (_, i) => {
    const t = n > 1 ? i / (n - 1) : 0;
    const seg = t * (stops.length - 1);
    const k = Math.min(Math.floor(seg), stops.length - 2);
    const f = seg - k;
    const a = hex(stops[k]), b = hex(stops[k + 1]);
    return '#' + a.map((v, j) => Math.round(v + (b[j] - v) * f).toString(16).padStart(2, '0')).join('');
  });
}

/** SVG for one spelling: shadow (double line through a mask) under row-graded blocks. */
export function wordmarkSvg(word: string, id: string) {
  const px = mask(word);
  const w = px[0].length + 1;
  const h = (px.length + 1) * CELL_H;
  const cols = ramp(px.length, '#FF8A80', '#FF5A5F', '#C81E3A');
  const segs = outline(px)
    .map(([x1, y1, x2, y2]) => `M${x1 + 0.5} ${(y1 + 0.5) * CELL_H}L${x2 + 0.5} ${(y2 + 0.5) * CELL_H}`)
    .join('');
  const rects: string[] = [];
  px.forEach((row, y) => {
    let run = -1;
    for (let x = 0; x <= row.length; x++) {
      const on = row[x];
      if (on && run < 0) run = x;
      if (!on && run >= 0) { rects.push(`<rect x="${run}" y="${y * CELL_H}" width="${x - run}" height="${CELL_H + 0.02}" fill="${cols[y]}"/>`); run = -1; }
    }
  });
  return {
    w, h,
    svg: `<svg class="wm" viewBox="0 0 ${w} ${h}" aria-hidden="true" shape-rendering="crispEdges">` +
      `<defs><mask id="${id}" maskUnits="userSpaceOnUse" x="-1" y="-1" width="${w + 2}" height="${h + 2}">` +
      `<path d="${segs}" stroke="#fff" stroke-width="0.46" stroke-linecap="square" fill="none"/>` +
      `<path d="${segs}" stroke="#000" stroke-width="0.2" stroke-linecap="square" fill="none"/></mask></defs>` +
      `<rect class="wm__shadow" x="-1" y="-1" width="${w + 2}" height="${h + 2}" mask="url(#${id})"/>` +
      `<g class="wm__blocks">${rects.join('')}</g></svg>`,
  };
}
