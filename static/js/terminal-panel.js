// Copyright (c) 2026 Aaron Murray <aaron@thothnas.org>
//
// SPDX-License-Identifier: GPL-3.0-only
//
// The terminal panel at the bottom of every page (Terminal › Settings). It
// shows the same kept shells as the Terminal page: a page change only
// detaches, and the next page reattaches and replays the output. base.html
// loads this, xterm and terminal.js the first time the panel is opened.
// Only the shown tab is connected; the others attach when clicked.
// Per browser: open or not, height, and the tab shown.

window.TerminalPanel = (function () {
  const root = document.getElementById('tpanel');
  const bar = document.getElementById('tpanel-bar');
  const KEY_OPEN = 'tpanel-open', KEY_HEIGHT = 'tpanel-height', KEY_TAB = 'tpanel-tab';

  root.insertAdjacentHTML('beforeend', `
    <div class="tpanel-body" id="tpanel-body" hidden>
      <div class="tpanel-grip" title="Drag to resize"></div>
      <div class="tpanel-head">
        <div class="tpanel-tabs" role="tablist"></div>
        <div class="tpanel-new">
          <button type="button" class="tpanel-btn" data-act="new" title="New terminal" aria-label="New terminal"
                  aria-haspopup="true" aria-expanded="false"><i class="fa fa-plus"></i></button>
          <div class="tpanel-menu" role="menu" hidden></div>
        </div>
        <span class="tpanel-status"></span>
        <button type="button" class="tpanel-btn" data-act="reconnect" title="Reconnect" hidden>
          <i class="fa fa-rotate-right"></i> Reconnect</button>
        <a class="tpanel-btn" href="${tnUrl('/terminal/')}" title="Open the Terminal page" aria-label="Open the Terminal page">
          <i class="fa fa-up-right-and-down-left-from-center"></i></a>
        <button type="button" class="tpanel-btn" data-act="hide" title="Hide (Ctrl+\`)" aria-label="Hide the terminal">
          <i class="fa fa-chevron-down"></i></button>
      </div>
      <div class="tpanel-panes">
        <div class="tpanel-empty">No terminal open. Click <b>+</b> to open one; it keeps running while you
          move between pages.</div>
      </div>
    </div>`);
  const body = root.querySelector('.tpanel-body');
  const tabBar = root.querySelector('.tpanel-tabs');
  const panes = root.querySelector('.tpanel-panes');
  const menu = root.querySelector('.tpanel-menu');
  const newBtn = root.querySelector('[data-act="new"]');
  const statusEl = root.querySelector('.tpanel-status');
  const reconnectBtn = root.querySelector('[data-act="reconnect"]');

  let xterm = {};  // the look from Terminal › Settings
  const tabs = [];  // {id, target, type, button, pane, terminal (once shown), ended}
  let active = null, isOpen = false, loaded = false;

  const label = t => (t.type === 'host' ? 'Host' : t.target);

  function relabel() {
    const seen = {};
    for (const t of tabs) {
      const base = label(t);
      seen[base] = (seen[base] || 0) + 1;
      t.button.querySelector('.tab-label').textContent = seen[base] > 1 ? `${base} (${seen[base]})` : base;
    }
    const n = tabs.filter(t => !t.ended).length;
    bar.querySelector('.tpanel-count').textContent = n ? ` · ${n} running` : '';
    root.querySelector('.tpanel-empty').hidden = tabs.length > 0;
  }

  function showStatus() {
    const t = active, on = !!(t && t.terminal && t.terminal.connected);
    statusEl.textContent = !t ? '' : t.ended ? 'Ended' : on ? '' : 'Disconnected';
    reconnectBtn.hidden = !t || on || t.ended || !t.id;
  }

  // A tab's terminal is made, and connected, the first time it is shown
  function ensureTerminal(t) {
    if (t.terminal) return;
    t.terminal = createTerminal(t.pane, () => { if (t === active) showStatus(); }, {
      persistent: true,
      xterm,
      onSession: info => { t.id = info.id; if (t === active) localStorage.setItem(KEY_TAB, t.id); },
      onExit: () => { t.ended = true; t.button.classList.add('ended'); relabel(); showStatus(); },
    });
    if (t.id) t.terminal.attach(t.id, label(t));
  }

  function select(t) {
    active = t;
    for (const o of tabs) {
      o.pane.hidden = o !== t;
      o.button.classList.toggle('active', o === t);
      o.button.setAttribute('aria-selected', o === t);
    }
    if (t) {
      if (t.id) localStorage.setItem(KEY_TAB, t.id);
      if (isOpen) {
        ensureTerminal(t);
        if (!t.terminal.connected && t.id && !t.ended) t.terminal.attach(t.id, label(t));
        requestAnimationFrame(() => { t.terminal.fit(); t.terminal.term.focus(); });
      }
    }
    showStatus();
  }

  function addTab(target, type, id = null) {
    const pane = document.createElement('div');
    pane.className = 'tpanel-pane';
    pane.hidden = true;
    panes.appendChild(pane);
    const button = document.createElement('div');
    button.className = 'terminal-tab';
    button.setAttribute('role', 'tab');
    button.innerHTML = '<span class="tab-label"></span>' +
      '<button class="tab-close" title="Close this terminal" aria-label="Close this terminal">&times;</button>';
    tabBar.appendChild(button);
    const t = { id, target, type, pane, button, terminal: null, ended: false };
    button.onclick = () => select(t);
    button.querySelector('.tab-close').onclick = e => { e.stopPropagation(); close(t); };
    tabs.push(t);
    relabel();
    return t;
  }

  function close(t) {
    if (t.terminal && t.terminal.connected) t.terminal.disconnect();
    else if (t.id && !t.ended) del(`/terminal/api/sessions/${t.id}`).catch(() => {});
    t.pane.remove();
    t.button.remove();
    const i = tabs.indexOf(t);
    tabs.splice(i, 1);
    relabel();
    select(active === t ? tabs[Math.min(i, tabs.length - 1)] || null : active);
  }

  async function openMenu() {
    if (!menu.hidden) { menu.hidden = true; return; }
    menu.innerHTML = '<div class="text-muted text-sm" style="padding:6px 10px">Loading...</div>';
    menu.hidden = false;
    newBtn.setAttribute('aria-expanded', 'true');
    try {
      const list = await get('/terminal/api/containers');
      const icon = { host: 'fa fa-server', docker: 'fa-brands fa-docker', kvm: 'fa fa-desktop', microvm: 'fa fa-bolt' };
      const what = { kvm: ' (VM console)', microvm: ' (microVM console)', lxc: ' (container console)' };
      menu.innerHTML = list.map((c, i) => `<button type="button" role="menuitem" data-i="${i}">
        <i class="${icon[c.type] || 'fa fa-box'}" aria-hidden="true"></i>${esc(c.type === 'host' ? 'Host shell' : c.name)}${what[c.type] || ''}</button>`).join('');
      menu.querySelectorAll('button').forEach(b => b.onclick = () => {
        const c = list[+b.dataset.i];
        hideMenu();
        const t = addTab(c.name, c.type);
        select(t);
        t.terminal.connect(c.name, c.type, { keep: true });
      });
    } catch (e) {
      hideMenu();
      showToast(e.message, 'error');
    }
  }
  function hideMenu() { menu.hidden = true; newBtn.setAttribute('aria-expanded', 'false'); }
  newBtn.onclick = e => { e.stopPropagation(); openMenu(); };
  document.addEventListener('click', e => { if (!menu.hidden && !menu.contains(e.target)) hideMenu(); });
  reconnectBtn.onclick = () => { if (active && active.id) active.terminal.attach(active.id, label(active)); };
  root.querySelector('[data-act="hide"]').onclick = () => toggle(false);

  // Height: dragged by the grip, kept per browser, never more than most of the window
  function setHeight(h) {
    h = Math.max(120, Math.min(h, window.innerHeight - 120));
    body.style.height = h + 'px';
    return h;
  }
  setHeight(+localStorage.getItem(KEY_HEIGHT) || 300);
  root.querySelector('.tpanel-grip').addEventListener('pointerdown', e => {
    e.preventDefault();
    const startY = e.clientY, startH = body.offsetHeight;
    const move = ev => setHeight(startH + startY - ev.clientY);
    const up = () => {
      document.removeEventListener('pointermove', move);
      document.removeEventListener('pointerup', up);
      localStorage.setItem(KEY_HEIGHT, body.offsetHeight);
    };
    document.addEventListener('pointermove', move);
    document.addEventListener('pointerup', up);
  });
  new ResizeObserver(() => { if (isOpen && active && active.terminal) active.terminal.fit(); }).observe(panes);

  // The look, and the kept shells as tabs (none connected yet)
  async function load() {
    const [settings, kept] = await Promise.all([get('/terminal/api/settings'), get('/terminal/api/sessions')]);
    xterm = settings.xterm;
    for (const s of kept) addTab(s.target, s.type, s.id);
    loaded = true;
  }

  async function toggle(show = !isOpen) {
    if (show && !loaded) {
      try { await load(); } catch (e) { showToast(e.message, 'error'); return; }
    }
    isOpen = show;
    body.hidden = !show;
    root.classList.toggle('open', show);
    bar.hidden = show;
    bar.setAttribute('aria-expanded', show);
    localStorage.setItem(KEY_OPEN, show ? '1' : '0');
    if (show) {
      const want = localStorage.getItem(KEY_TAB);
      select(tabs.find(t => t.id === want) || active || tabs[0] || null);
    } else {
      // Hidden, the panel holds no connections; shells go on running
      for (const t of tabs) if (t.terminal) t.terminal.detach();
      hideMenu();
      bar.focus();
    }
  }

  return { toggle };
})();
