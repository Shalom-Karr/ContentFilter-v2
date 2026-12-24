// Charts as plain SVG and HTML. Everything they show can also be read as text.

/** Why something was blocked, as a heading. Needs events.js and presets.js. */
function categoryName(category) {
  const name = CATEGORIES[category] || REASONS[category] || category || 'No reason given';
  return name[0].toUpperCase() + name.slice(1);
}

const count = n => Number(n).toLocaleString();

/** The next round number above the largest value, so that half of it is a whole number too. */
function axisTop(largest) {
  const step = 10 ** Math.floor(Math.log10(Math.max(largest, 1)));
  return Math.max(2, [1, 2, 4, 6, 8, 10].map(n => n * step).find(n => n >= largest));
}

/**
 * One bar for each value. `slots` holds { short, long }: the text under a bar, and its full name.
 * The arrow keys go from bar to bar. The same numbers are in a table under the chart.
 */
function barChart(box, { values, slots, what }) {
  const height = 200, left = 48, bottom = 24, top = 8;
  const width = Math.max(box.clientWidth, 240);
  const max = axisTop(Math.max(...values));
  const band = (width - left) / values.length;
  const bar = Math.max(2, Math.min(24, band - 2));
  const y = value => top + (height - top - bottom) * (1 - value / max);
  // As many labels as fit without touching.
  const every = Math.ceil(56 / band);
  const x = i => left + band * i + (band - bar) / 2;
  const shape = (value, i) => {
    const r = Math.min(4, bar / 2, y(0) - y(value));
    return `M${x(i)} ${y(0)}V${y(value) + r}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}V${y(0)}z`;
  };

  box.innerHTML = `
    <div class="chart-plot">
      <svg width="${width}" height="${height}" role="application" tabindex="0" aria-roledescription="bar chart" aria-label="${escapeHtml(what)}. Use the arrow keys to read each bar.">
        ${[0, max / 2, max].map(v => `<line class="chart-grid" x1="${left}" x2="${width}" y1="${y(v)}" y2="${y(v)}"/><text class="chart-text" x="${left - 8}" y="${y(v) + 4}" text-anchor="end">${count(v)}</text>`).join('')}
        ${values.map((v, i) => v ? `<path class="chart-bar" data-bar="${i}" d="${shape(v, i)}"/>` : '').join('')}
        ${slots.map((s, i) => i % every === 0 && left + band * (i + .5) + 20 < width ? `<text class="chart-text" x="${left + band * (i + .5)}" y="${height - 6}" text-anchor="middle">${escapeHtml(s.short)}</text>` : '').join('')}
      </svg>
      <div class="chart-tip" hidden><strong></strong><span></span></div>
    </div>
    <p class="sr-only" role="status"></p>
    <details class="chart-table"><summary>Show as a table</summary><div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Blocked lookups</th></tr></thead>
      <tbody>${values.map((v, i) => `<tr><td>${escapeHtml(slots[i].long)}</td><td>${count(v)}</td></tr>`).join('')}</tbody>
    </table></div></details>`;

  const svg = box.querySelector('svg'), tip = box.querySelector('.chart-tip'), spoken = box.querySelector('[role=status]');
  let shown = -1;
  const show = i => {
    if (i === shown) return;
    shown = i;
    box.querySelector('.chart-bar.on')?.classList.remove('on');
    tip.hidden = i < 0;
    if (i < 0) return;
    box.querySelector(`[data-bar="${i}"]`)?.classList.add('on');
    tip.firstChild.textContent = count(values[i]);
    tip.lastChild.textContent = slots[i].long;
    const middle = left + band * (i + .5), half = tip.offsetWidth / 2;
    tip.style.left = `${Math.min(Math.max(middle, half), width - half)}px`;
    tip.style.top = `${Math.max(y(values[i]) - tip.offsetHeight - 8, 0)}px`;
  };
  svg.addEventListener('pointermove', e => {
    const i = Math.floor((e.clientX - svg.getBoundingClientRect().left - left) / band);
    show(i >= 0 && i < values.length ? i : -1);
  });
  svg.addEventListener('pointerleave', () => show(-1));
  svg.addEventListener('blur', () => show(-1));
  svg.addEventListener('keydown', e => {
    const last = values.length - 1;
    const to = { ArrowRight: Math.min(shown + 1, last), ArrowLeft: shown < 0 ? last : Math.max(shown - 1, 0), Home: 0, End: last }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    show(to);
    spoken.textContent = `${slots[to].long}: ${count(values[to])}`;
  });
}

/** Rows with a bar as long as their share of the largest. `rows` holds { name, n, search }: a click searches the activity for it. */
function rankedBars(box, rows, empty) {
  const most = Math.max(...rows.map(r => r.n), 1);
  box.innerHTML = rows.map(r => `<li><a href="/admin/logs.html?${escapeHtml(r.search)}">
    <span class="rank-name">${escapeHtml(r.name)}</span><span class="rank-count">${count(r.n)}</span>
    <span class="rank-bar" style="width:${Math.max(100 * r.n / most, 1)}%"></span></a></li>`).join('')
    || `<li class="empty-state">${escapeHtml(empty)}</li>`;
}

/** A line without axes, for one row of a table. `most` is the top of the scale, the same for all rows. */
function sparkline(values, most) {
  const width = 120, height = 28;
  const points = values.map((v, i) => `${(2 + i * (width - 4) / Math.max(values.length - 1, 1)).toFixed(1)},${(height - 3 - (height - 6) * v / Math.max(most, 1)).toFixed(1)}`);
  return `<svg class="spark" width="${width}" height="${height}" aria-hidden="true"><polyline points="${points.join(' ')}"/></svg>`;
}
