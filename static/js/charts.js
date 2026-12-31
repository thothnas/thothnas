// Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Line charts for time series, drawn as SVG with no library.
//
//   const chart = lineChart(el, {
//     series: [{label: 'Received'}, {label: 'Sent'}],   // colors --series-1, --series-2
//     format: v => fmtRate(v),   // values in the tooltip, legend and table
//     axis: v => ...,            // y-axis ticks (defaults to format)
//     max: 100,                  // fixed top of the scale; otherwise a round number above the data
//   });
//   chart.update({start, step, values: [[...], [...]]});   // one array per series, null = no data
//   chart.showTable(true);
//
// One series gets a light area under its line and no legend (the card title
// names it). Hovering, or the arrow keys once the chart has focus, moves a
// crosshair that lists every series at that time. The table view lists the
// same values for anyone who can't use the graph.

const CHART_H = 132, AXIS_H = 20, PAD_TOP = 6;
const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  return el;
}

// A round number at or above v: 1, 2, 2.5 or 5 times a power of `base`
// steps (1000 for counts, 1024 for bytes) so ticks read as 0 / 50 / 100.
function niceMax(v, base = 10) {
  if (!(v > 0)) return 1;
  let unit = 1;
  if (base === 1024) while (v / unit >= 1024) unit *= 1024;
  const x = v / unit;
  const pow = Math.pow(10, Math.floor(Math.log10(x)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * pow >= x) return m * pow * unit;
  return 10 * pow * unit;
}

function chartTime(ts, span) {
  const d = new Date(ts * 1000);
  const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return span > 86400 ? `${d.toLocaleDateString([], { weekday: 'short' })} ${hm}` : hm;
}

function lineChart(root, opts) {
  const series = opts.series;
  const format = opts.format || (v => String(v));
  const axisFmt = opts.axis || format;
  const color = i => `var(--series-${i + 1})`;
  let data = null, width = 0, hover = null, tableShown = false;

  root.classList.add('lc');
  root.innerHTML = '';
  const legend = document.createElement('div');
  legend.className = 'lc-legend';
  const plot = document.createElement('div');
  plot.className = 'lc-plot';
  const tip = document.createElement('div');
  tip.className = 'lc-tip';
  tip.hidden = true;
  const table = document.createElement('div');
  table.className = 'lc-table';
  table.hidden = true;
  const empty = document.createElement('div');
  empty.className = 'lc-empty text-muted text-sm';
  empty.hidden = true;
  root.append(legend, plot, table, empty);
  plot.append(tip);
  const svg = svgEl('svg', { class: 'lc-svg', tabindex: '0', role: 'img' });
  plot.prepend(svg);

  const last = arr => { for (let i = arr.length - 1; i >= 0; i--) if (arr[i] !== null) return arr[i]; return null; };

  function renderLegend() {
    legend.replaceChildren();
    if (series.length < 2) return;
    series.forEach((s, i) => {
      const item = document.createElement('span');
      item.className = 'lc-key';
      const line = document.createElement('i');
      line.style.background = color(i);
      const label = document.createElement('span');
      label.textContent = s.label;
      item.append(line, label);
      legend.append(item);
    });
  }

  function geometry() {
    const n = data.values[0].length;
    const all = data.values.flat().filter(v => v !== null);
    const top = opts.max ?? niceMax(Math.max(0, ...all), opts.base);
    const left = opts.axisWidth || 44, right = width - 6;
    const x = i => left + (n > 1 ? (i / (n - 1)) * (right - left) : 0);
    const y = v => PAD_TOP + (1 - Math.min(v, top) / top) * (CHART_H - PAD_TOP);
    return { n, top, left, right, x, y };
  }

  function render() {
    svg.replaceChildren();
    if (!data || !width) return;
    const g = geometry();
    svg.setAttribute('viewBox', `0 0 ${width} ${CHART_H + AXIS_H}`);
    svg.setAttribute('width', width);
    svg.setAttribute('height', CHART_H + AXIS_H);
    svg.setAttribute('aria-label', opts.title || series.map(s => s.label).join(', '));

    // Hairline grid at 0, half and the top, with their values
    for (const f of [0, 0.5, 1]) {
      const yy = Math.round(g.y(g.top * f)) + 0.5;
      svg.append(svgEl('line', { x1: g.left, x2: g.right, y1: yy, y2: yy,
        class: f === 0 ? 'lc-base' : 'lc-grid' }));
      const t = svgEl('text', { x: g.left - 6, y: yy + 4, class: 'lc-tick', 'text-anchor': 'end' });
      t.textContent = axisFmt(g.top * f);
      svg.append(t);
    }
    // Times at both ends and the middle
    const span = data.step * (g.n - 1);
    [[0, 'start'], [Math.floor((g.n - 1) / 2), 'middle'], [g.n - 1, 'end']].forEach(([i, anchor]) => {
      const t = svgEl('text', { x: g.x(i), y: CHART_H + AXIS_H - 4, class: 'lc-tick', 'text-anchor': anchor });
      t.textContent = chartTime(data.start + i * data.step, span);
      svg.append(t);
    });

    data.values.forEach((vals, si) => {
      // A null breaks the line: no data for that stretch
      let d = '', area = '', run = [];
      const flush = () => {
        if (!run.length) return;
        // A lone point between gaps: a zero-length segment, which the round
        // cap draws as a dot
        if (run.length === 1) run.push(run[0]);
        d += run.map(([i, v], k) => `${k ? 'L' : 'M'}${g.x(i).toFixed(1)},${g.y(v).toFixed(1)}`).join('');
        if (series.length === 1) {
          area += `M${g.x(run[0][0]).toFixed(1)},${g.y(0)}` +
            run.map(([i, v]) => `L${g.x(i).toFixed(1)},${g.y(v).toFixed(1)}`).join('') +
            `L${g.x(run[run.length - 1][0]).toFixed(1)},${g.y(0)}Z`;
        }
        run = [];
      };
      vals.forEach((v, i) => { if (v === null) flush(); else run.push([i, v]); });
      flush();
      if (area) svg.append(svgEl('path', { d: area, class: 'lc-area', style: `fill:${color(si)}` }));
      svg.append(svgEl('path', { d, class: 'lc-line', style: `stroke:${color(si)}` }));
    });

    const cross = svgEl('line', { class: 'lc-cross', y1: PAD_TOP, y2: CHART_H, visibility: 'hidden' });
    svg.append(cross);
    const dots = data.values.map((_, si) => {
      const c = svgEl('circle', { r: 4, class: 'lc-dot', style: `fill:${color(si)}`, visibility: 'hidden' });
      svg.append(c);
      return c;
    });
    svg._hover = { g, cross, dots };
    if (hover !== null) showHover(Math.min(hover, g.n - 1));
  }

  function showHover(i) {
    const h = svg._hover;
    if (!h || !data) return;
    hover = i;
    const xx = h.g.x(i);
    h.cross.setAttribute('x1', xx);
    h.cross.setAttribute('x2', xx);
    h.cross.setAttribute('visibility', 'visible');
    tip.replaceChildren();
    const when = document.createElement('div');
    when.className = 'lc-tip-time';
    when.textContent = new Date((data.start + i * data.step) * 1000).toLocaleString([], {
      weekday: 'short', hour: '2-digit', minute: '2-digit' });
    tip.append(when);
    data.values.forEach((vals, si) => {
      const v = vals[i];
      const dot = h.dots[si];
      if (v === null) dot.setAttribute('visibility', 'hidden');
      else {
        dot.setAttribute('cx', xx);
        dot.setAttribute('cy', h.g.y(v));
        dot.setAttribute('visibility', 'visible');
      }
      const row = document.createElement('div');
      row.className = 'lc-tip-row';
      const key = document.createElement('i');
      key.style.background = color(si);
      const val = document.createElement('strong');
      val.textContent = v === null ? _('no data') : format(v);
      const label = document.createElement('span');
      label.textContent = series[si].label;
      row.append(key, val, label);
      tip.append(row);
    });
    tip.hidden = false;
    // Beside the crosshair, flipped to the left near the right edge
    const w = tip.offsetWidth;
    tip.style.left = `${xx + 12 + w > width ? xx - 12 - w : xx + 12}px`;
  }

  function hideHover() {
    hover = null;
    tip.hidden = true;
    const h = svg._hover;
    if (!h) return;
    h.cross.setAttribute('visibility', 'hidden');
    h.dots.forEach(d => d.setAttribute('visibility', 'hidden'));
  }

  function indexAt(clientX) {
    const h = svg._hover;
    const r = svg.getBoundingClientRect();
    const px = (clientX - r.left) * (width / r.width);
    return Math.max(0, Math.min(h.g.n - 1, Math.round((px - h.g.left) / (h.g.right - h.g.left) * (h.g.n - 1))));
  }

  svg.addEventListener('pointermove', e => { if (svg._hover) showHover(indexAt(e.clientX)); });
  svg.addEventListener('pointerleave', () => { if (document.activeElement !== svg) hideHover(); });
  svg.addEventListener('blur', hideHover);
  svg.addEventListener('focus', () => { if (svg._hover && hover === null) showHover(svg._hover.g.n - 1); });
  svg.addEventListener('keydown', e => {
    if (!svg._hover) return;
    const n = svg._hover.g.n;
    const moves = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10 };
    if (e.key in moves) showHover(Math.max(0, Math.min(n - 1, (hover ?? n - 1) + moves[e.key])));
    else if (e.key === 'Home') showHover(0);
    else if (e.key === 'End') showHover(n - 1);
    else if (e.key === 'Escape') { hideHover(); return; }
    else return;
    e.preventDefault();
  });

  function renderTable() {
    if (!data) return;
    const rows = [];
    for (let i = data.values[0].length - 1; i >= 0; i--) {
      if (data.values.every(v => v[i] === null)) continue;
      rows.push(`<tr><td>${esc(new Date((data.start + i * data.step) * 1000).toLocaleString([], {
        weekday: 'short', hour: '2-digit', minute: '2-digit' }))}</td>${data.values.map(v =>
        `<td class="num">${v[i] === null ? '–' : esc(format(v[i]))}</td>`).join('')}</tr>`);
    }
    table.innerHTML = `<table data-no-colcfg data-no-filter><thead><tr><th>${esc(_('Time'))}</th>${series.map(s =>
      `<th class="num">${esc(s.label)}</th>`).join('')}</tr></thead><tbody>${rows.join('') ||
      `<tr><td colspan="9" class="text-muted">${esc(_('No data yet'))}</td></tr>`}</tbody></table>`;
  }

  function hasData() {
    return data && data.values.some(v => v.some(x => x !== null));
  }

  function refresh() {
    const ok = hasData();
    empty.hidden = ok;
    plot.hidden = !ok || tableShown;
    table.hidden = !ok || !tableShown;
    legend.hidden = !ok;
    if (!ok) return;
    if (tableShown) renderTable(); else render();
  }

  new ResizeObserver(() => {
    const w = Math.floor(plot.clientWidth || root.clientWidth);
    if (w && w !== width) { width = w; if (!tableShown) render(); }
  }).observe(root);

  renderLegend();
  return {
    update(d) {
      data = d;
      width = Math.floor(plot.clientWidth || root.clientWidth);
      refresh();
    },
    showTable(on) { tableShown = on; refresh(); },
    setEmpty(text) { empty.textContent = text; },
    latest() { return data ? data.values.map(last) : []; },
  };
}
