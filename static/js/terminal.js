// Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
//
// SPDX-License-Identifier: GPL-3.0-only
//
// A browser terminal (xterm.js over Socket.IO, modules/terminal.py), used by
// the Terminal page and the bare console page that other pages show in a
// dialog or a tab of its own. Needs xterm, its fit addon and socket.io loaded.
//
//   const t = createTerminal(element, (connected, text) => ...);
//   t.connect('mycontainer', 'docker');       // ends with the page
//   t.connect('host', 'host', { keep: true }); // kept on the server; see attach
//   t.attach(id);                              // a kept one, by its id
//
// opts.onSession(info) hears of the session the terminal shows, opts.onExit()
// of its end. With opts.persistent, leaving the page only detaches.
// opts.xterm holds the Terminal settings (fontFamily, fontSize, scrollback,
// cursorStyle, cursorBlink); t.setOptions() applies changed ones.

function createTerminal(el, onStatus = () => {}, opts = {}) {
  // The terminal draws on a canvas, so it takes the code font from main.css's
  // --font-mono token rather than from CSS
  // unless a font of its own is set in the Terminal settings
  let xopts = { fontSize: 14, scrollback: 1000, cursorStyle: 'block', cursorBlink: true, ...(opts.xterm || {}) };
  const monoFont = () => xopts.fontFamily ||
    getComputedStyle(document.documentElement).getPropertyValue('--font-mono').trim() || 'monospace';

  const term = new Terminal({
    fontFamily: monoFont(),
    fontSize: xopts.fontSize,
    scrollback: xopts.scrollback,
    cursorStyle: xopts.cursorStyle,
    cursorBlink: xopts.cursorBlink,
    convertEol: true,
    theme: {
      background: '#0d1117',
      foreground: '#c9d1d9',
      cursor: '#58a6ff',
      selectionBackground: 'rgba(88,166,255,.3)',
    },
  });
  const fitAddon = new FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(el);
  fitAddon.fit();
  // Also when only the space around it changes (a sidebar, a dialog, the
  // panel's edge). A hidden terminal has no size and keeps its last one.
  let fitting = 0;
  new ResizeObserver(() => {
    cancelAnimationFrame(fitting);
    fitting = requestAnimationFrame(() => { if (el.clientWidth && el.clientHeight) fitAddon.fit(); });
  }).observe(el);

  // Re-measure once a web font has loaded, and when the code font is changed
  function applyFont() {
    document.fonts.ready.then(() => {
      term.options.fontFamily = monoFont();
      fitAddon.fit();
    });
  }
  applyFont();
  document.addEventListener('appearancechange', applyFont);

  let socket = null;
  term.onData(data => { if (socket) socket.emit('terminal_input', { data }); });
  term.onResize(({ rows, cols }) => { if (socket) socket.emit('resize', { rows, cols }); });

  // Say so in the terminal too, or the old prompt stays there with its
  // cursor blinking and typing goes nowhere
  function ended(text) {
    term.write(`\r\n\x1b[31m${text}\x1b[0m\r\n`);
    onStatus(false, _('Disconnected'));
  }

  let sessionId = null;

  // A new socket that, once connected, sends `first` (start or attach)
  function open(first, label) {
    drop();
    // Run from another system (main.js), the connection comes through the
    // server the browser is on, which passes on plain requests, not WebSockets
    const s = socket = window.TN_BASE
      ? io('/terminal', { path: `${window.TN_BASE}/socket.io`, transports: ['polling'] })
      : io('/terminal', { transports: ['websocket'] });
    // Events from a socket that has since been replaced or closed are dropped
    const on = (ev, fn) => s.on(ev, (...a) => { if (socket === s) fn(...a); });
    on('connect', () => {
      onStatus(true, _('Connected to {name}', { name: label }));
      fitAddon.fit();
      s.emit(first.event, { ...first.data, rows: term.rows, cols: term.cols });
      term.focus();
    });
    on('session', info => {
      // Reattaching replays the scrollback into a clean screen
      if (sessionId === info.id) term.reset();
      sessionId = info.id;
      onStatus(true, _('Connected to {name}', { name: label }));
      (opts.onSession || (() => {}))(info);
    });
    on('output', data => term.write(data.data));
    on('terminal_exit', data => {
      socket = null;
      s.disconnect();
      sessionId = null;
      ended(data && data.gone ? _('This session has ended.') : _('Session ended.'));
      (opts.onExit || (() => {}))();
    });
    on('disconnect', () => {
      socket = null;
      s.disconnect();  // no reconnecting by itself; attach() does that
      ended(_('Connection lost.'));
    });
    on('connect_error', err => {
      socket = null;
      s.disconnect();
      ended(_('Connection error: {error}', { error: err.message }));
    });
  }

  function connect(container, type, { keep = false } = {}) {
    sessionId = null;
    term.write(`\r\n\x1b[32m${_('Connecting...')}\x1b[0m\r\n`);
    open({ event: 'start_terminal', data: { container, type, keep } }, container);
  }

  function attach(id, label = '') {
    sessionId = id;
    open({ event: 'attach_terminal', data: { id } }, label);
  }

  // Close the socket only; a kept shell goes on running
  function drop() {
    if (!socket) return false;
    const s = socket;
    socket = null;
    s.disconnect();
    return true;
  }

  // End the shell
  function disconnect() {
    if (!socket) return;
    socket.emit('close_terminal');
    drop();
    sessionId = null;
    ended(_('Disconnected.'));
  }

  // Closing the tab or the dialog's frame ends the shell straight away,
  // unless it is one to keep
  window.addEventListener('pagehide', () => { if (opts.persistent) drop(); else disconnect(); });

  return {
    term, connect, attach, disconnect, detach: drop,
    setOptions(o) {
      xopts = { ...xopts, ...o };
      for (const k of ['fontSize', 'scrollback', 'cursorStyle', 'cursorBlink']) term.options[k] = xopts[k];
      applyFont();
    },
    clear: () => term.clear(), fit: () => fitAddon.fit(),
    get id() { return sessionId; },
    get connected() { return !!socket; },
  };
}
