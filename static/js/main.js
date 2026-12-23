/* ThothNAS - Main JavaScript */

// ---- Theme ----
// Appearance is saved per user (Settings > Appearance; see appearance.py and
// prefs.py): light/dark mode, plus the theme and fonts, which are CSS files
// the server links into every page. localStorage keeps a copy of the mode so
// the login page, where nobody is logged in yet, matches the last one used.
(function () {
  const root = document.documentElement;
  if (root.hasAttribute('data-theme')) return;     // set from the user's prefs
  const stored = localStorage.getItem('theme');
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  root.setAttribute('data-theme', stored || (prefersDark ? 'dark' : 'light'));
})();

// ---- Translations ----
// Text a page's JavaScript shows goes through _() (and _n() for counts), as in
// templates and Python (i18n.py). For any language but English the server
// loads /i18n/<lang>.js before this file, which sets TN_I18N. Placeholders
// are {name}: _('Delete {name}?', { name: j.server }). The result is text,
// so esc() it when building HTML, as with any other string.
const TN_I18N = window.TN_I18N || {};
const I18N_KEEP = /\{\w+\}|<[^>]*>|&#?\w+;/g;
function i18nPseudo(s) {
  const plain = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const accented = [...'àƀçđéƒĝĥíĵķĺɱñóþǫŕšţúṽŵẋýžÀßÇĐÉƑĜĤÍĴĶĹṀÑÓÞǪŔŠŢÚṼŴẊÝŽ'];
  const swap = part => part.replace(/[a-zA-Z]/g, c => accented[plain.indexOf(c)]);
  let out = '', last = 0;
  for (const m of s.matchAll(I18N_KEEP)) {
    out += swap(s.slice(last, m.index)) + m[0];
    last = m.index + m[0].length;
  }
  return `⟦${out + swap(s.slice(last))}⟧`;
}
function i18nFill(s, vars) {
  return vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s;
}
function _(msg, vars) {
  if (TN_I18N.pseudo) return i18nFill(i18nPseudo(msg), vars);
  const s = TN_I18N.messages?.[msg];
  return i18nFill(typeof s === 'string' && s ? s : msg, vars);
}
// _n('{n} task running', '{n} tasks running', count): {n} is the count
function _n(one, many, n, vars) {
  vars = { n, ...vars };
  if (TN_I18N.pseudo) return i18nFill(i18nPseudo(n === 1 ? one : many), vars);
  const forms = TN_I18N.messages?.[one];
  const s = Array.isArray(forms) && TN_I18N.plural ? forms[TN_I18N.plural(n)] : null;
  return i18nFill(s || (n === 1 ? one : many), vars);
}

// ---- Other systems ----
// The pages of another ThothNAS run from this one (modules/systems.py) are
// served under TN_BASE (/systems/<id>), which the server sets before this
// script. Addresses the server renders already have it; the ones pages build
// themselves get it here: fetch (below), XHR, window.open and links. A link
// marked data-tn-root is for the system the browser is on.
const TN_BASE = window.TN_BASE || '';

function tnUrl(url) {
  if (!TN_BASE || (typeof url !== 'string' && !(url instanceof URL))) return url;
  let u;
  try { u = new URL(url, location.href); } catch (e) { return url; }
  if (u.origin !== location.origin || u.pathname === TN_BASE || u.pathname.startsWith(TN_BASE + '/')) return url;
  const s = String(url);
  return s.startsWith('/') && !s.startsWith('//') ? TN_BASE + s : u.origin + TN_BASE + u.pathname + u.search + u.hash;
}

// Where the browser reaches this system itself, for what can't come through
// the server it's on (an APT mirror on its own port)
function nodeOrigin(port) {
  return `${window.TN_NODE || `${location.protocol}//${location.hostname}`}:${port}`;
}

if (TN_BASE) {
  const xhrOpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function (method, url, ...rest) { return xhrOpen.call(this, method, tnUrl(url), ...rest); };
  const winOpen = window.open;
  window.open = (url, ...rest) => winOpen.call(window, tnUrl(url), ...rest);
  // Before the browser follows (or copies) the link
  ['click', 'auxclick', 'contextmenu'].forEach(ev => document.addEventListener(ev, e => {
    const a = e.target.closest?.('a[href]');
    if (a && !a.hasAttribute('data-tn-root')) a.setAttribute('href', tnUrl(a.getAttribute('href')));
  }, true));
}

// The host name at the top switches system. The list comes from the server
// the browser is on, and its links go there, not through TN_BASE.
async function openSystemsMenu() {
  const btn = document.getElementById('systems-btn');
  let menu = document.getElementById('systems-menu');
  const close = () => {
    document.getElementById('systems-menu')?.remove();
    btn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    document.removeEventListener('keydown', onKey, true);
  };
  const outside = e => { if (!e.target.closest('#systems-menu, #systems-btn')) close(); };
  const onKey = e => { if (e.key === 'Escape') { close(); btn.focus(); } };
  if (menu) { close(); return; }
  let data;
  try {
    const res = await rootFetch('/systems/api/menu', { cache: 'no-store', headers: { 'X-Background': '1' } });
    data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  } catch (e) {
    showToast(_("Couldn't list the systems: {error}", { error: e.message }), 'error');
    return;
  }
  const here = id => TN_BASE === `/systems/${id}` || TN_BASE.startsWith(`/systems/${id}/`);
  const item = (href, label, current, version) => `<a href="${href}" data-tn-root role="menuitem"${current ? ' class="current" aria-current="page"' : ''}>
    <i class="fa ${current ? 'fa-check' : 'fa-server'}" aria-hidden="true"></i>${esc(label)}${
    version ? `<span class="systems-menu-version">${esc(version)}</span>` : ''}</a>`;
  menu = document.createElement('div');
  menu.id = 'systems-menu';
  menu.className = 'systems-menu';
  menu.setAttribute('role', 'menu');
  menu.innerHTML = item('/', data.hostname, !TN_BASE, data.version)
    + data.systems.map(s => item(`/systems/${s.id}/`, s.name, here(s.id), s.version)).join('')
    + `<hr><a href="/systems/" data-tn-root role="menuitem"><i class="fa fa-sitemap" aria-hidden="true"></i>${esc(_('Add or manage systems…'))}</a>`;
  document.body.appendChild(menu);
  const r = btn.getBoundingClientRect();
  menu.style.top = `${r.bottom + 4}px`;
  menu.style.right = `${Math.max(8, window.innerWidth - r.right)}px`;
  btn.setAttribute('aria-expanded', 'true');
  document.addEventListener('pointerdown', outside, true);
  document.addEventListener('keydown', onKey, true);
  menu.querySelector('a')?.focus();
}

// The avatar's menu (templates/base.html): Settings, light/dark, log out
function openUserMenu() {
  const btn = document.getElementById('user-btn');
  const menu = document.getElementById('user-menu');
  const close = () => {
    menu.hidden = true;
    btn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    document.removeEventListener('keydown', onKey, true);
  };
  const outside = e => { if (!e.target.closest('#user-menu, #user-btn')) close(); };
  const onKey = e => { if (e.key === 'Escape') { close(); btn.focus(); } };
  if (!menu.hidden) { close(); return; }
  markMode(document.body.dataset.mode || '');
  menu.hidden = false;
  const r = btn.getBoundingClientRect();
  menu.style.top = `${r.bottom + 4}px`;
  menu.style.right = `${Math.max(8, window.innerWidth - r.right)}px`;
  btn.setAttribute('aria-expanded', 'true');
  document.addEventListener('pointerdown', outside, true);
  document.addEventListener('keydown', onKey, true);
  menu.querySelector('a, button')?.focus();
}
function markMode(mode) {
  document.querySelectorAll('#user-menu [data-mode]').forEach(b => {
    const on = b.dataset.mode === mode;
    b.classList.toggle('current', on);
    b.setAttribute('aria-checked', on);
  });
}
function pickMode(btn) {
  const mode = btn.dataset.mode;
  document.body.dataset.mode = mode;
  markMode(mode);
  const sel = document.getElementById('set-mode');  // the Settings page's own menu
  if (sel) sel.value = mode;
  return setMode(mode || null);
}

// Saves preferences for the logged-in user; a no-op on the login page
function savePrefs(updates) {
  if (!document.body.dataset.user) return Promise.resolve();
  return put('/settings/api/prefs', updates).catch(e => showToast(_("Couldn't save: {error}", { error: e.message }), 'error'));
}

// Applies a browser tab title layout to this page (the Settings page, where
// the menu is) and saves it; other pages pick it up when they next load.
function setTabTitle(sel) {
  const opt = sel.selectedOptions[0];
  if (!opt) return;
  document.title = opt.textContent.trim();
  return savePrefs({ 'tab-title': opt.index === 0 ? null : opt.value });
}

// Saves the language (Settings) and reloads: the server renders the page's text
async function setLanguage(sel) {
  try { await put('/settings/api/prefs', { language: sel.value || null }); location.reload(); }
  catch (e) { showToast(_("Couldn't save: {error}", { error: e.message }), 'error'); }
}

// mode: 'light', 'dark', or null to follow the operating system
function setMode(mode) {
  if (document.body.dataset.mode !== undefined) document.body.dataset.mode = mode || '';
  const shown = mode || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', shown);
  if (mode) localStorage.setItem('theme', mode);
  else localStorage.removeItem('theme');
  setThemeIcons(shown);
  return savePrefs({ mode });
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme');
  setMode(current === 'dark' ? 'light' : 'dark');
}

// Applies a theme or font choice without reloading: points its <link> at the
// option's stylesheet (none for the built-in default) and saves it.
function setAppearance(sel) {
  const opt = sel.selectedOptions[0];
  const link = document.getElementById(`appearance-${sel.dataset.key}`);
  if (!opt || !link) return;
  // Tell listeners (e.g. the terminal) once the new stylesheet has applied
  const changed = () => document.dispatchEvent(new CustomEvent('appearancechange'));
  if (opt.dataset.css) {
    link.addEventListener('load', changed, { once: true });
    link.href = opt.dataset.css;
  } else {
    link.removeAttribute('href');
    changed();
  }
  return savePrefs({ [sel.dataset.key]: opt.dataset.css ? opt.value : null });
}

function setThemeIcons(theme) {
  document.querySelectorAll('.theme-icon').forEach(el => {
    el.classList.toggle('fa-sun', theme === 'dark');
    el.classList.toggle('fa-moon', theme !== 'dark');
  });
}

// ---- Toast Notifications ----
// Errors stay up longer, with buttons to copy or close them, and don't go
// away while the pointer is over them: they are what people paste into a
// question or bug report.
function showToast(msg, type = 'info', duration) {
  if (type === 'error' && showErrorInPlace(msg)) return;
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    document.body.appendChild(container);
  }
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  // Plain text: messages carry names and server errors (process, file and
  // package names) that anyone could have chosen, so they're never markup
  toast.innerHTML = '<span class="toast-dot"></span><span class="toast-msg"></span>';
  toast.querySelector('.toast-msg').textContent = String(msg ?? '');
  const hide = () => {
    toast.classList.add('hiding');
    setTimeout(() => toast.remove(), 300);
  };
  if (type === 'error') {
    duration ??= 10000;
    const copy = document.createElement('button');
    copy.className = 'toast-btn';
    copy.title = _('Copy message');
    copy.innerHTML = '<i class="fa fa-copy"></i>';
    copy.onclick = async () => {
      try {
        await copyText(toast.querySelector('.toast-msg').textContent);
        copy.innerHTML = '<i class="fa fa-check"></i>';
      } catch { copy.title = _('Copy failed: select the text instead'); }
    };
    const close = document.createElement('button');
    close.className = 'toast-btn';
    close.title = _('Close');
    close.innerHTML = '&times;';
    close.onclick = hide;
    toast.append(copy, close);
  }
  container.appendChild(toast);
  let timer = setTimeout(hide, duration ?? 3500);
  toast.onmouseenter = () => clearTimeout(timer);
  toast.onmouseleave = () => { timer = setTimeout(hide, 3000); };
}

// ---- Tabs ----
// Opening a tab fires a bubbling 'tabshow' event on its panel, so a page can
// load that tab's data on demand: panel.addEventListener('tabshow', load)
function initTabs(container) {
  const tabs = container.querySelectorAll('.tab');
  const panels = container.querySelectorAll('.tab-panel');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      panels.forEach(p => p.classList.remove('active'));
      tab.classList.add('active');
      // Remembered in the address, so a reload (pages reload after saving) stays on this tab
      history.replaceState(history.state, '', '#' + tab.dataset.tab);
      const target = container.querySelector('#' + tab.dataset.tab);
      if (target) {
        target.classList.add('active');
        target.dispatchEvent(new CustomEvent('tabshow', { bubbles: true }));
      }
    });
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('[data-tabs]').forEach(initTabs);
  // Reopen the tab named in the address. Deferred so the page's own 'tabshow'
  // handlers are in place to load it; a tab inside another tab opens its parent first.
  const id = decodeURIComponent(location.hash.slice(1));
  if (!/^[\w-]+$/.test(id)) return;
  setTimeout(() => {
    const tab = document.querySelector(`.tab[data-tab="${id}"]`);
    if (!tab || tab.classList.contains('active')) return;
    const chain = [tab];
    for (let p = tab.closest('.tab-panel'); p; p = p.parentElement.closest('.tab-panel')) {
      const outer = document.querySelector(`.tab[data-tab="${p.id}"]`);
      if (outer) chain.unshift(outer);
    }
    chain.forEach(t => { if (!t.classList.contains('active')) t.click(); });
  });
});

// ---- Modal ----
function openModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  // A reopened output modal starts without the previous run's status badge,
  // and a task still being followed into it stops writing there
  el.querySelector('#output-status')?.remove();
  if (id === 'output-modal') { outputTaskId = null; outputFollow++; }
  // a password shown last time is hidden again
  el.querySelectorAll('input[data-genpass-ready]').forEach(i => setPasswordShown(i, false));
  fieldsSaved(el);
  el.querySelectorAll('.form-error').forEach(d => d.remove());
  showModal(el);
}
function closeModal(id) {
  const el = document.getElementById(id);
  if (el) hideModal(el);
}

// The keyboard and screen readers follow: into the dialog when it opens, back
// to what opened it when it closes. The dialog gets the focus, not its first
// field, which would bring up a phone's keyboard.
let modalCount = 0;
function showModal(el) {
  const box = el.querySelector('.modal'), title = box?.querySelector('.modal-title');
  if (box) {
    box.tabIndex = -1;
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    if (title && !box.hasAttribute('aria-labelledby')) {
      title.id ||= `modal-title-${++modalCount}`;
      box.setAttribute('aria-labelledby', title.id);
    }
  }
  if (!el.classList.contains('open')) el.returnTo = document.activeElement;
  el.classList.add('open');
  if (box && !el.contains(document.activeElement)) box.focus({ preventScroll: true });
}
function hideModal(el) {
  const now = document.activeElement;
  el.classList.remove('open');
  if ((el.contains(now) || now === document.body) && el.returnTo?.isConnected) el.returnTo.focus({ preventScroll: true });
  el.returnTo = null;
}

// ---- Unsaved changes in dialogs ----
// A click outside a dialog or Escape closes it, and asks first only when
// something typed or chosen in it would be lost: a field that differs from
// what it held when the user first got to it. Closing with a button never asks.
// Fields that apply at once or only filter go in an element with data-no-guard.
// A dialog that saves and stays open calls fieldsSaved().
const fieldStart = new Map();    // field -> its value when first focused
const fieldEdited = new Set();   // fields the user changed

// A CodeMirror types into a hidden textarea; what counts is its text
const guardedField = t => t.closest?.('.CodeMirror') || t;
const fieldValue = f => f.CodeMirror ? f.CodeMirror.getValue()
  : f.type === 'checkbox' || f.type === 'radio' ? f.checked : f.value;

// The settings form on a page that a field outside a dialog belongs to: the
// card (or the element with data-guard, for a form of several cards) around
// the field and its Save button, which has data-save
function guardBox(el) {
  if (el.closest?.('.modal-backdrop, dialog')) return null;
  const box = el.closest?.('[data-guard]') || el.closest?.('.card-body');
  return box?.querySelector('[data-save]') ? box : null;
}

function noteEdited(target) {
  if (target.type === 'search' || target.closest?.('[data-no-guard]')) return;
  if (!target.closest?.('.modal-backdrop') && !guardBox(target)) return;
  fieldEdited.add(guardedField(target));
  showUnsaved();
}

function fieldsSaved(box) {
  for (const f of [...fieldStart.keys()]) if (!f.isConnected || box?.contains(f)) fieldStart.delete(f);
  for (const f of [...fieldEdited]) if (!f.isConnected || box?.contains(f)) fieldEdited.delete(f);
  // still in the field: what it holds now is what's saved
  const now = document.activeElement;
  if (now?.matches?.('input, select, textarea') && box?.contains(now)) {
    fieldStart.set(guardedField(now), fieldValue(guardedField(now)));
  }
  showUnsaved();
}

function hasUnsaved(modal) {
  return [...fieldEdited].some(f => modal.contains(f)
    && !(fieldStart.has(f) && fieldStart.get(f) === fieldValue(f)));
}

document.addEventListener('focusin', e => {
  if (!e.target.matches?.('input, select, textarea') || !(e.target.closest('.modal-backdrop') || guardBox(e.target))) return;
  const f = guardedField(e.target);
  if (!fieldStart.has(f)) fieldStart.set(f, fieldValue(f));
});
// Events a page's own code sends aren't the user's changes
['input', 'change'].forEach(type => document.addEventListener(type, e => { if (e.isTrusted) noteEdited(e.target); }, true));

// ---- Unsaved settings on a page ----
// Such a form says "Unsaved changes" beside its Save button, and leaving the
// page asks first. A change request sent by that button counts as saving it.
const unsavedBoxes = () => [...document.querySelectorAll('[data-save]')]
  .map(b => guardBox(b)).filter((b, i, all) => b && all.indexOf(b) === i && hasUnsaved(b));

function showUnsaved() {
  const boxes = unsavedBoxes();
  document.querySelectorAll('[data-save]').forEach(btn => {
    let note = btn.nextElementSibling;
    const on = boxes.includes(guardBox(btn));
    if (!note?.classList.contains('unsaved-note')) {
      if (!on) return;
      note = document.createElement('span');
      note.className = 'unsaved-note';
      note.setAttribute('role', 'status');
      btn.after(note);
    }
    note.textContent = on ? _('Unsaved changes') : '';
  });
}

let savingBox = null;    // the form whose Save was clicked last
document.addEventListener('click', e => {
  // A question asked before saving is part of it
  if (e.target.closest?.('.confirm-dialog')) return;
  const btn = e.target.closest?.('[data-save]');
  savingBox = btn && guardBox(btn);
}, true);

// Called when a change request starts; what it returns gets whether it worked.
// What was changed while it ran is still unsaved.
function savingStarted() {
  const box = savingBox;
  if (!box) return null;
  const sent = [...fieldEdited].filter(f => box.contains(f)).map(f => [f, fieldValue(f), fieldStart.get(f)]);
  return ok => {
    sent.forEach(([f, value, before]) => {
      if (ok) {
        fieldStart.set(f, value);
        if (fieldValue(f) === value) fieldEdited.delete(f);
      } else if (before !== undefined) {   // an earlier part was saved, this one wasn't
        fieldStart.set(f, before);
        fieldEdited.add(f);
      }
    });
    showUnsaved();
  };
}

document.addEventListener('click', async e => {
  const a = e.target.closest?.('a[href]');
  if (!a || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey
      || (a.target && a.target !== '_self') || a.hasAttribute('download')) return;
  const to = new URL(a.href, location.href);
  if (!/^https?:$/.test(to.protocol) || to.href.split('#')[0] === location.href.split('#')[0]) return;
  if (!unsavedBoxes().length) return;
  e.preventDefault();
  if (!await confirmDiscard()) return;
  fieldsSaved(document);
  location.href = a.href;
});
// Closing the tab or reloading: only the browser can ask then
window.addEventListener('beforeunload', e => { if (unsavedBoxes().length) e.preventDefault(); });

// The open dialog that is drawn on top
function topModal() {
  const z = el => parseInt(getComputedStyle(el).zIndex, 10) || 0;
  return [...document.querySelectorAll('.modal-backdrop.open')].reduce((top, m) => !top || z(m) >= z(top) ? m : top, null);
}

async function dismissModal(modal) {
  // The choosers hand an answer back to whoever opened them
  if (modal.classList.contains('path-picker')) {
    modal.querySelector('[data-pp="cancel"], [data-ap="cancel"]')?.click();
    return;
  }
  if (hasUnsaved(modal) && !await confirmDiscard()) return;
  hideModal(modal);
}

// Close on a click outside. The press has to start there too: selecting text
// and letting go outside the dialog isn't a click on the backdrop
let pressedOn = null;
document.addEventListener('mousedown', e => { pressedOn = e.target; }, true);
document.addEventListener('click', e => {
  if (e.target.classList.contains('modal-backdrop') && !e.target.classList.contains('path-picker')
      && pressedOn === e.target) dismissModal(e.target);
});

// ---- Errors where they happened ----
// An error after a click in a dialog is shown in that dialog, and one after a
// page's Save button beside it, and stays until something is changed or clicked
// there: a toast in the corner is gone before the mistake is put right.
let errorPlace = null;    // the button clicked last, if errors after it have a place
document.addEventListener('click', e => {
  if (e.target.closest?.('.confirm-dialog, .toast, .action-menu, .form-error')) return;
  const btn = e.target.closest?.('button');
  errorPlace = btn?.closest('.modal-backdrop.open') || btn?.matches('[data-save]') ? btn : null;
  clearError(btn);
}, true);
['input', 'change'].forEach(type => document.addEventListener(type, e => { if (e.isTrusted) clearError(e.target); }, true));

function clearError(el) {
  (el?.closest?.('.modal-backdrop') || (el && guardBox(el)))?.querySelectorAll('.form-error').forEach(d => d.remove());
}

function showErrorInPlace(msg) {
  const btn = errorPlace;
  if (!btn?.isConnected) return false;
  const modal = btn.closest('.modal-backdrop');
  // Closed since, or another dialog is in front of it
  if (modal ? topModal() !== modal : topModal() || !btn.offsetParent) return false;
  clearError(btn);
  const box = document.createElement('div');
  box.className = 'form-error';
  box.setAttribute('role', 'alert');
  box.innerHTML = `<i class="fa fa-circle-exclamation" aria-hidden="true"></i><span></span>
    <button type="button" class="toast-btn" title="${esc(_('Copy message'))}" aria-label="${esc(_('Copy message'))}"><i class="fa fa-copy"></i></button>`;
  box.querySelector('span').textContent = String(msg ?? '');
  box.querySelector('button').onclick = () => copyText(String(msg ?? '')).then(() => showToast(_('Copied'), 'success'), () => {});
  const foot = modal?.querySelector('.modal-footer');
  if (foot) foot.before(box);
  else if (modal) (modal.querySelector('.modal-body') || modal.firstElementChild).append(box);
  else (btn.closest('.flex') || (btn.nextElementSibling?.matches('.unsaved-note') ? btn.nextElementSibling : btn)).after(box);
  box.scrollIntoView({ block: 'nearest' });
  return true;
}

// ---- Search box clear button ----
// A search box with text shows an × at its right end (main.css). A click there, or
// Escape, empties it and sends an input event, so the page's filter follows. Escape is
// caught first so it clears the box instead of closing the dialog it is in.
(() => {
  const isSearch = el => el instanceof HTMLInputElement && el.type === 'search';
  const onX = (el, e) => el.value && e.clientX >= el.getBoundingClientRect().right - 28;
  const clear = el => {
    el.value = '';
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.focus();
  };
  document.addEventListener('mousedown', e => {
    if (isSearch(e.target) && onX(e.target, e)) { e.preventDefault(); clear(e.target); }
  });
  document.addEventListener('mousemove', e => {
    if (isSearch(e.target)) e.target.style.cursor = onX(e.target, e) ? 'pointer' : '';
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && isSearch(e.target) && e.target.value) { e.stopPropagation(); clear(e.target); }
  }, true);
})();

// Escape closes the dialog on top, not the ones under it
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape' || e.repeat) return;
  const modal = topModal();
  if (!modal) return;
  // or the same press would also close the question dismissModal may open
  e.preventDefault();
  dismissModal(modal);
});

// Tab goes round in the dialog on top, not on to the page behind it
document.addEventListener('keydown', e => {
  if (e.key !== 'Tab' || e.defaultPrevented || e.ctrlKey || e.altKey || e.metaKey) return;
  const modal = topModal(), now = document.activeElement;
  // Something else in front has the focus: a question, or a menu
  if (!modal || (now !== document.body && !modal.contains(now))) return;
  const all = [...modal.querySelectorAll('a[href], button, input, select, textarea, iframe, [tabindex]')]
    .filter(x => !x.disabled && x.tabIndex >= 0 && x.offsetParent);
  const first = all[0], last = all[all.length - 1];
  if (!first) { e.preventDefault(); return; }
  if (e.shiftKey ? now === first || !all.includes(now) : now === last || now === document.body) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
  }
});

// ---- Names for fields and buttons ----
// A label beside its field gets tied to it: clicking the label then goes to the
// field, and screen readers say what the field is. Done here for every page, and
// again for what pages draw later. A field in a label of its own is left alone,
// so the heading over a row of checkboxes doesn't tick the first one.
let fieldCount = 0;
function nameFields() {
  document.querySelectorAll('.form-label:not([for])').forEach(label => {
    if (label.tagName !== 'LABEL' || label.control) return;
    const fields = [];
    for (let el = label.nextElementSibling; el && !el.matches('.form-label'); el = el.nextElementSibling) {
      if (el.querySelector('.form-label')) break;      // another field's
      fields.push(...(el.matches('input, select, textarea') ? [el] : el.querySelectorAll('input, select, textarea')));
    }
    const own = fields.filter(f => f.type !== 'hidden' && !f.labels?.length && !f.closest('.CodeMirror'));
    own.forEach((f, i) => {
      if (!i) {
        f.id ||= `field-${++fieldCount}`;
        label.htmlFor = f.id;
      } else if (!f.title && !f.hasAttribute('aria-label')) f.setAttribute('aria-label', label.textContent.trim());
    });
  });
  // One without a label is named after its row, or the card or dialog it's in
  document.querySelectorAll('main select, main input, main textarea, .modal select, .modal input, .modal textarea').forEach(f => {
    if (f.type === 'hidden' || f.labels?.length || f.title || f.placeholder || f.hasAttribute('aria-label')
        || f.hasAttribute('aria-labelledby') || f.closest('.CodeMirror')) return;
    const cell = f.closest('tr')?.cells[0], near = cell && !cell.contains(f) ? cell
      : f.closest('.card, .modal')?.querySelector('.card-title, .modal-title');
    const name = (near?.innerText || near?.textContent || '').trim().split('\n')[0];
    if (name) f.setAttribute('aria-label', name);
  });
  document.querySelectorAll('.modal-close:not([aria-label]):not([title])').forEach(b => b.setAttribute('aria-label', _('Close')));
}
(() => {
  let queued = false;
  new MutationObserver(() => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; nameFields(); });
  }).observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener('DOMContentLoaded', nameFields);
})();

// ---- Console dialog ----
// A page with a live session (a container shell, a VM console) in a dialog,
// with full screen and a button that moves it to a tab of its own. However
// the dialog closes, its page is unloaded, which ends the session.
let consoleDialog = null;

function openConsoleDialog(title, url) {
  if (!consoleDialog) {
    consoleDialog = document.createElement('div');
    consoleDialog.className = 'modal-backdrop console-dialog';
    consoleDialog.id = 'console-dialog';
    consoleDialog.innerHTML = `<div class="modal" role="dialog" aria-modal="true" aria-labelledby="console-dialog-title">
      <div class="modal-header">
        <span class="modal-title" id="console-dialog-title"></span><span style="flex:1"></span>
        <button class="modal-close" data-act="full" title="${esc(_('Full screen'))}" aria-label="${esc(_('Full screen'))}"><i class="fa fa-expand"></i></button>
        <button class="modal-close" data-act="pop" title="${esc(_('Open in a new tab'))}" aria-label="${esc(_('Open in a new tab'))}"><i class="fa fa-up-right-from-square"></i></button>
        <button class="modal-close" data-act="close" title="${esc(_('Close'))}" aria-label="${esc(_('Close'))}">&times;</button>
      </div>
      <div class="modal-body"><iframe allow="fullscreen; clipboard-read; clipboard-write"></iframe></div></div>`;
    document.body.appendChild(consoleDialog);
    const frame = consoleDialog.querySelector('iframe');
    consoleDialog.querySelector('[data-act="full"]').onclick = () =>
      frame.requestFullscreen?.().catch(e => showToast(e.message, 'error'));
    consoleDialog.querySelector('[data-act="pop"]').onclick = () => {
      if (!window.open(consoleDialog.dataset.url, '_blank')) {
        showToast(_('The browser blocked the new tab; allow pop-ups for this site'), 'error');
        return;
      }
      closeModal('console-dialog');
    };
    consoleDialog.querySelector('[data-act="close"]').onclick = () => closeModal('console-dialog');
    new MutationObserver(() => {
      if (!consoleDialog.classList.contains('open') && frame.getAttribute('src') !== 'about:blank') {
        frame.src = 'about:blank';
      }
    }).observe(consoleDialog, { attributes: true, attributeFilter: ['class'] });
  }
  url = tnUrl(url);
  consoleDialog.dataset.url = url;
  consoleDialog.querySelector('#console-dialog-title').textContent = title;
  consoleDialog.querySelector('iframe').title = title;
  consoleDialog.querySelector('iframe').src = url;
  openModal('console-dialog');
}

// ---- API helpers ----
// Set while the page is being left: the browser then cuts off requests still
// waiting, which isn't an error worth a toast. Cleared again in case leaving
// was called off (a page asking about unsaved changes).
let tnLeaving = false;
window.addEventListener('beforeunload', () => {
  tnLeaving = true;
  setTimeout(() => { tnLeaving = false; }, 10000);
});

// An error nobody caught is shown when it's from something the user did: a
// change, or what a click asked for. A page's own polling stays quiet.
let lastClick = 0;
document.addEventListener('click', () => { lastClick = Date.now(); }, true);
window.addEventListener('unhandledrejection', e => {
  const message = e.reason?.message || '';
  const el = document.getElementById('output-status');
  // Otherwise the output dialog's spinner would go on forever
  if (el && el.dataset.state === 'running') {
    setOutputStatus('error');
    if (message) document.getElementById('output-box')?.append(`\n${message}\n`);
  }
  if (e.reason?.asked) showToast(message, 'error');
});

async function api(method, url, body) {
  const asked = method !== 'GET' || Date.now() - lastClick < 1000;
  const opts = { method };
  if (body !== undefined) {
    opts.headers = { 'Content-Type': 'application/json' };
    opts.body = JSON.stringify(body);
  }
  let res;
  try { res = await fetch(url, opts); }
  catch (e) {
    // Never settles: the page is going, and its callers needn't say anything
    if (tnLeaving) return new Promise(() => {});
    e.asked = asked;
    throw e;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // The rest of the answer too, for pages that act on more than the message
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.data = data;
    err.status = res.status;
    err.asked = asked;
    throw err;
  }
  return data;
}

const get  = url       => api('GET',    url);
const post = (url, b)  => api('POST',   url, b);
const put  = (url, b)  => api('PUT',    url, b);
const del  = url       => api('DELETE', url);

// Run fn every ms while the page is shown: a hidden tab doesn't poll, and
// catches up as soon as it's shown again. Returns a function that stops it.
function poll(fn, ms) {
  let last = Date.now();
  const run = () => { last = Date.now(); fn(); };
  const timer = setInterval(() => { if (!document.hidden) run(); }, ms);
  const onShow = () => { if (!document.hidden && Date.now() - last >= ms) run(); };
  document.addEventListener('visibilitychange', onShow);
  return () => { clearInterval(timer); document.removeEventListener('visibilitychange', onShow); };
}

// The Install button of features/_missing_card.html
async function installMissing(btn) {
  const { name, note, packages, url } = btn.dataset;
  if (!await confirmDialog({
    ask: _('Install {name}? This installs: {packages}', { name, packages }) + (note ? `\n\n${note}` : ''),
    confirm: _('Install'),
  })) return;
  // Reload on success so the section itself appears
  runTask(url, {}, _('Install {name}', { name }), ok => { if (ok) setTimeout(() => location.reload(), 1200); });
}

// A link running below what both ends support usually means a bad cable, a
// slow port or a card in the wrong slot, so it's worth pointing out.
function linkSpeed(cur, max, warn = true) {
  if (!cur) return '–';
  if (!max || max === cur) return esc(cur);
  return (warn ? `<span style="color:var(--warning)">${esc(cur)} <i class="fa fa-triangle-exclamation"></i></span>` : esc(cur))
    + `<div class="text-muted text-sm">${esc(_('can do {speed}', { speed: max }))}</div>`;
}

const DISK_BUS = { sata: 'SATA', sas: 'SAS', nvme: 'NVMe', usb: 'USB', virtio: 'Virtio', spi: 'SCSI', ata: 'ATA' };

// Show an action's error as a toast: tryToast(() => put(...)).
async function tryToast(fn) {
  try { return await fn(); }
  catch (e) { showToast(e.message, 'error'); }
}

// Fill a log box from url (which answers {log}) and scroll to its end.
async function loadLogInto(url, box = 'log-box') {
  if (typeof box === 'string') box = document.getElementById(box);
  const r = await get(url);
  setCode(box, r.log || _('(empty)'), 'log');
  box.scrollTop = box.scrollHeight;
  return r;
}

// Form fields named prefix + key: readForm('s-', ['port', 'enabled']) gives
// {port: '…', enabled: true} (checkboxes as booleans); fillForm sets them.
function readForm(prefix, keys) {
  const out = {};
  for (const k of keys) {
    const el = document.getElementById(prefix + k);
    if (el) out[k] = el.type === 'checkbox' ? el.checked : el.value;
  }
  return out;
}

function fillForm(prefix, values) {
  for (const [k, v] of Object.entries(values || {})) {
    const el = document.getElementById(prefix + k);
    if (!el) continue;
    if (el.type === 'checkbox') el.checked = v === true || v === 1 || v === '1' || v === 'true';
    else el.value = v ?? '';
  }
}

// ---- Idle logout ----
// Every fetch to the server is marked as background, so pages polling for
// stats don't keep the login alive (app.py). Real use of the page renews it,
// at most once a minute. A fetch that ends on the login page means the login
// ran out, so reload to show it.
// rootFetch skips TN_BASE, for the server the browser is on.
const rootFetch = window.fetch.bind(window);
(function () {
  const plainFetch = rootFetch;
  window.fetch = async (input, init = {}) => {
    input = tnUrl(input);
    const url = new URL(input instanceof Request ? input.url : input, location.href);
    if (url.origin === location.origin) {
      const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
      headers.set('X-Background', '1');
      // Names the page in System › Config changes (encoded: headers are Latin-1)
      const method = (init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
      const page = document.querySelector('.topbar-title')?.textContent.trim();
      if (method !== 'GET' && page) headers.set('X-Page', encodeURIComponent(page));
      init = { ...init, headers };
    }
    const res = await plainFetch(input, init);
    if (res.redirected && new URL(res.url).pathname.endsWith('/login') && !location.pathname.endsWith('/login')) {
      location.reload();
    }
    return res;
  };

  let renewed = Date.now();      // loading the page renewed it
  const renew = () => {
    if (!document.body?.dataset.user || Date.now() - renewed < 60000) return;
    renewed = Date.now();
    plainFetch('/api/auth/status', { cache: 'no-store' }).catch(() => {});
  };
  ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(ev =>
    window.addEventListener(ev, renew, { capture: true, passive: true }));
})();

// ---- No double submits ----
// A button whose click sends a change (any request but GET) stays disabled
// until that request ends, so a second click on a slow server doesn't do it
// twice. Only requests started during the click itself count.
(function () {
  let clicked = null;
  const pending = new WeakMap();
  document.addEventListener('click', e => {
    clicked = e.target.closest?.('button');
    setTimeout(() => { clicked = null; });   // runs once every handler is done
  }, true);
  const inner = window.fetch;
  window.fetch = (input, init = {}) => {
    const method = (init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    if (method === 'GET' || method === 'HEAD') return inner(input, init);
    const saved = savingStarted();
    const send = () => !saved ? inner(input, init)
      : inner(input, init).then(res => { saved(res.ok); return res; }, err => { saved(false); throw err; });
    const btn = clicked;
    if (!btn) return send();
    const n = pending.get(btn) || 0;
    if (!n && btn.disabled) return send();   // disabled by the page itself
    pending.set(btn, n + 1);
    btn.disabled = true;
    return send().finally(() => {
      const left = pending.get(btn) - 1;
      pending.set(btn, left);
      if (!left) btn.disabled = false;
    });
  };
})();

// ---- Format helpers ----
// A job's last result as svc.job_result keeps it ("OK", "failed (exit code 2)",
// " (trial run)" after either), in the page's language; other text as it is
function jobResultText(text) {
  if (!text) return '';
  const trial = / \(trial run\)$/.test(text);
  const base = trial ? text.slice(0, -12) : text;
  const failed = /^(?:failed \(exit code|FAILED \()(\d+)\)$/.exec(base);
  const out = base === 'OK' ? _('OK') : failed ? _('failed (exit code {rc})', { rc: failed[1] }) : base;
  return trial ? _('{result} (trial run)', { result: out }) : out;
}

function fmtBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  const n = TN_I18N.lang
    ? bytes.toLocaleString(TN_I18N.lang, { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false })
    : bytes.toFixed(1);
  return `${n} ${units[i]}`;
}

function fmtUptime(s) {
  if (!s) return '--';
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const parts = [];
  // Short units: "3d 4h 5m"
  if (d) parts.push(_('{n}d', { n: d }));
  if (h) parts.push(_('{n}h', { n: h }));
  parts.push(_('{n}m', { n: m }));
  return parts.join(' ');
}

function statusBadge(ok, trueLabel = _('Running'), falseLabel = _('Stopped')) {
  return ok
    ? `<span class="badge badge-live badge-dot">${trueLabel}</span>`
    : `<span class="badge badge-muted badge-dot">${falseLabel}</span>`;
}

function progressBar(pct) {
  const cls = pct > 85 ? 'danger' : pct > 65 ? 'warning' : '';
  return `<div class="progress"><div class="progress-bar ${cls}" style="width:${pct}%"></div></div>`;
}

// ---- Confirm dialog ----
// "Delete x? Its files stay." as a title and what follows it, so one text (and
// its translations) does for both. Text that doesn't start with its question is
// all message, under the button's label.
function splitQuestion(ask, label) {
  // Greek asks with ; and Chinese and Japanese put no space after theirs
  const end = document.documentElement.lang === 'el' ? /[?;\u037e](?=\s|$)/ : /[?\u061f](?=\s|$)|\uff1f/;
  const at = ask.search(end);
  const head = ask.slice(0, at + 1), rest = ask.slice(at + 1).trim();
  if (at > 0 && !/\n|[.!] /.test(head)) return [head, rest];
  if (at < 0 && ask.length <= 80 && !ask.includes('\n')) return [ask.replace(/\s*[:\uff1a]$/, ''), ''];
  return [label, ask];
}

// Asks with buttons that say what they do, and resolves to the choice: true (or
// the value of the button clicked), or null when canceled. Texts are plain text.
//   ask               the question and what happens, in one text (splitQuestion), or
//   title, message    each by itself; \n starts a new line
//   confirm           the button's text, e.g. _('Delete')
//   danger            the button destroys something: it is red, and Cancel has the focus
//   type              text to type before the button works, for what can't be undone
//   buttons           [{ value, label, danger }] instead of confirm, for more than one way
//   cancel            the text of the button that does nothing
//   fields            things to fill in; it then resolves to { name: value }:
//                     { name, label, type: 'text' | 'number' | 'password' | 'select' | 'checkbox',
//                       value, choices: [value or [value, label]], suggest: [value],
//                       min, max, placeholder, optional }
//   check             gets those values, returns what's wrong with them, or ''
// A <dialog>, so it is above every other dialog and keeps the keyboard to itself.
function confirmDialog({ ask, title, message = '', confirm: label, danger = false, type = '', buttons, cancel, fields = [], check }) {
  label ||= _('OK');
  if (ask) {
    const [head, rest] = title ? [title, ask] : splitQuestion(ask, label);
    title = head;
    message = [rest, message].filter(Boolean).join('\n\n');
  }
  buttons ??= [{ value: true, label, danger }];
  const el = document.createElement('dialog');
  el.className = 'modal confirm-dialog';
  el.setAttribute('aria-labelledby', 'confirm-title');
  el.setAttribute('aria-describedby', 'confirm-message');
  el.innerHTML = `<form method="dialog">
    <div class="modal-header"><span class="modal-title" id="confirm-title"></span></div>
    <div class="modal-body">
      <div class="confirm-message" id="confirm-message"></div>
      <div class="confirm-fields"></div>
      <div class="confirm-error" role="alert"></div>
    </div>
    <div class="modal-footer"></div></form>`;
  el.querySelector('#confirm-title').textContent = title;
  el.querySelector('#confirm-message').textContent = message;
  el.querySelector('#confirm-message').hidden = !message;
  const error = el.querySelector('.confirm-error');
  if (type) fields = [...fields, { name: ' typed', label: _('Type {name} to confirm', { name: type }), mono: true }];
  const inputs = fields.map((f, i) => {
    const input = document.createElement(f.type === 'select' ? 'select' : 'input');
    const box = f.type === 'checkbox';
    if (f.type !== 'select') input.type = f.type || 'text';
    input.id = `confirm-field-${i}`;
    if (!box) input.className = f.mono ? 'form-control font-mono' : 'form-control';
    (f.choices || []).forEach(c => {
      const [value, text] = Array.isArray(c) ? c : [c, c];
      input.add(new Option(text, value));
    });
    if (box) input.checked = !!f.value;
    else if (f.value != null) input.value = f.value;
    ['min', 'max', 'placeholder'].forEach(k => { if (f[k] != null) input[k] = f[k]; });
    if (f.type === 'number') input.step = 'any';
    input.autocomplete = f.type === 'password' ? 'new-password' : 'off';
    if (!box) { input.spellcheck = false; input.setAttribute('autocapitalize', 'off'); }
    const row = document.createElement('div');
    row.className = 'mt-3';
    const text = document.createElement('label');
    text.htmlFor = input.id;
    if (box) {
      text.className = 'flex items-center gap-2';
      text.append(input, f.label);
      row.append(text);
    } else {
      text.className = 'form-label';
      text.textContent = f.label || '';
      if (f.label) row.append(text); else input.setAttribute('aria-labelledby', 'confirm-title');
      row.append(input);
    }
    if (f.suggest?.length) {
      const list = document.createElement('datalist');
      list.id = `confirm-list-${i}`;
      f.suggest.forEach(v => list.append(new Option('', v)));
      row.append(list);
      input.setAttribute('list', list.id);
    }
    el.querySelector('.confirm-fields').append(row);
    return input;
  });
  const valueOf = i => fields[i].type === 'checkbox' ? inputs[i].checked : inputs[i].value;
  const start = inputs.map((_input, i) => valueOf(i));
  return new Promise(resolve => {
    let answer = null;
    const foot = el.querySelector('.modal-footer');
    const add = (text, cls, onclick) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `btn ${cls}`;
      b.textContent = text;
      b.onclick = onclick;
      foot.appendChild(b);
      return b;
    };
    const no = add(cancel || _('Cancel'), 'btn-secondary', () => el.close());
    const go = buttons.map(o => add(o.label, o.danger ? 'btn-danger' : buttons.length > 1 ? 'btn-secondary' : 'btn-primary', () => {
      const values = Object.fromEntries(fields.map((f, i) => [f.name, valueOf(i)]));
      delete values[' typed'];
      const wrong = check?.(values);
      if (wrong) { error.textContent = wrong; return; }
      answer = Object.keys(values).length ? values : o.value;
      el.close();
    }));
    const ready = () => fields.every((f, i) => f.name === ' typed' ? inputs[i].value.trim() === type
      : f.optional || ['checkbox', 'select'].includes(f.type)
        || (inputs[i].value.trim() !== '' && (f.type !== 'number' || inputs[i].validity.valid)));
    const sync = () => { error.textContent = ''; go.forEach(b => { b.disabled = !ready(); }); };
    sync();
    inputs.forEach(i => { i.oninput = sync; });
    // Closed by accident, it asks before throwing away what was filled in
    const leave = async () => {
      const changed = fields.some((f, i) => f.name !== ' typed' && valueOf(i) !== start[i]);
      if (!changed || await confirmDiscard()) el.close();
    };
    el.addEventListener('keydown', e => {
      e.stopPropagation();   // the page's own Escape and Enter handlers stay out of it
      if (e.key === 'Escape') { e.preventDefault(); if (!e.repeat) leave(); }
      // Enter in a field does it once everything is filled in
      else if (e.key === 'Enter' && inputs.includes(e.target)) { e.preventDefault(); if (go.length === 1 && !go[0].disabled) go[0].click(); }
    });
    // A phone's back gesture asks to close it without a key
    el.addEventListener('cancel', e => { e.preventDefault(); leave(); });
    let pressed = null;
    el.addEventListener('mousedown', e => { pressed = e.target; });
    el.addEventListener('click', e => { if (e.target === el && pressed === el) leave(); });
    el.addEventListener('close', () => { el.remove(); resolve(answer); });
    document.body.appendChild(el);
    el.showModal();
    const first = inputs.find((_input, i) => fields[i].type !== 'checkbox');
    (first || (buttons.some(o => o.danger) || go.length > 1 ? no : go[0])).focus();
    if (first?.select && first.type !== 'number') first.select();
  });
}

function confirmDiscard() {
  return confirmDialog({
    title: _('Discard your changes?'), message: _("What you changed here hasn't been saved."),
    confirm: _('Discard'), cancel: _('Keep editing'), danger: true,
  });
}

// Asks for one thing: takes confirmDialog's options and those of a field, and
// resolves to what was filled in, or null when canceled.
async function promptDialog({ ask, title, message, confirm: label, danger, check, ...field }) {
  const r = await confirmDialog({ ask, title, message, confirm: label, danger,
    fields: [{ ...field, name: 'value' }], check: check && (v => check(v.value)) });
  return r && r.value;
}

// ---- Menu under a button ----
// For a row's rarer or riskier actions, named in words: items are
// { icon, label, danger, disabled, title, run }. A second click on the button closes it.
let closeActionMenu = null;
function actionMenu(btn, items) {
  const again = closeActionMenu?.btn === btn;
  closeActionMenu?.();
  if (again) return;
  const menu = document.createElement('div');
  menu.className = 'systems-menu action-menu';
  menu.setAttribute('role', 'menu');
  items.forEach(item => {
    const b = document.createElement('button');
    b.type = 'button';
    b.setAttribute('role', 'menuitem');
    if (item.danger) b.className = 'danger';
    b.innerHTML = `<i class="fa ${item.icon}" aria-hidden="true"></i><span></span>`;
    b.lastChild.textContent = item.label;
    b.disabled = !!item.disabled;
    if (item.title) b.title = item.title;
    b.onclick = () => { close(); btn.focus(); item.run(); };
    menu.appendChild(b);
  });
  const close = () => {
    menu.remove();
    btn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
    document.removeEventListener('keydown', onKey, true);
    window.removeEventListener('scroll', moved, true);
    window.removeEventListener('resize', close);
    closeActionMenu = null;
  };
  const outside = e => { if (!menu.contains(e.target) && !btn.contains(e.target)) close(); };
  const moved = e => { if (!menu.contains(e.target)) close(); };   // not its own scrolling
  const onKey = e => {
    const all = [...menu.querySelectorAll('button:enabled')], at = all.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.stopPropagation(); close(); btn.focus(); }
    else if (e.key === 'Tab') close();
    else if (e.key === 'ArrowDown') { e.preventDefault(); all[(at + 1) % all.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); all[(at - 1 + all.length) % all.length].focus(); }
  };
  close.btn = btn;
  closeActionMenu = close;
  document.body.appendChild(menu);
  // Under the button, or above it when there's no room
  const r = btn.getBoundingClientRect(), h = menu.offsetHeight, w = menu.offsetWidth;
  const top = r.bottom + 4 + h > window.innerHeight && r.top > h + 4 ? r.top - h - 4 : r.bottom + 4;
  menu.style.top = `${Math.max(8, Math.min(top, window.innerHeight - h - 8))}px`;
  menu.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - w - 8))}px`;
  btn.setAttribute('aria-expanded', 'true');
  menu.querySelector('button:enabled')?.focus({ preventScroll: true });
  document.addEventListener('pointerdown', outside, true);
  document.addEventListener('keydown', onKey, true);
  window.addEventListener('scroll', moved, true);
  window.addEventListener('resize', close);
}

// The "⋯" at the end of a row: the row's one or two everyday actions are
// buttons with words, and the rest are in the html given here, which stays
// hidden: buttons and links, listed by that menu under their text or title, and
// a select, whose options are listed. Red ones (options with class "danger") go
// last. A page's own template can write the same markup.
function rowMore(html) {
  // Nothing in it, or nothing for this user's role: no button either
  const tags = [...html.matchAll(/<(?:button|a|select) [^>]*/g)].map(m => m[0]);
  if (!tags.length) return '';
  const level = tags.every(t => t.includes('needs-manage')) ? ' needs-manage' : tags.every(t => t.includes('needs-')) ? ' needs-operate' : '';
  return `<button type="button" class="btn btn-sm btn-secondary${level}" onclick="rowMenu(this)" aria-haspopup="menu" aria-expanded="false"
    title="${esc(_('More'))}" aria-label="${esc(_('More'))}"><i class="fa fa-ellipsis"></i></button><span hidden>${html}</span>`;
}

function rowMenu(btn) {
  const shown = el => getComputedStyle(el).display !== 'none';   // not for this user's role
  const items = [...btn.nextElementSibling.querySelectorAll('button, a, option')].filter(shown).flatMap(b => {
    if (b.tagName === 'OPTION') {
      const sel = b.closest('select');
      if (!b.value || !shown(sel)) return [];
      return { icon: b.dataset.icon || '', label: b.textContent.trim(), danger: b.classList.contains('danger'), disabled: b.disabled,
        run: () => { sel.value = b.value; sel.dispatchEvent(new Event('change', { bubbles: true })); } };
    }
    const label = b.textContent.trim() || b.title;
    return { icon: [...(b.querySelector('i')?.classList || [])].filter(c => c !== 'fa').join(' '), label,
      danger: b.classList.contains('btn-danger'), disabled: b.disabled, title: b.title === label ? '' : b.title, run: () => b.click() };
  });
  actionMenu(btn, items.sort((a, b) => a.danger - b.danger));
}

// ---- HTML escaping ----
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

// ---- Syntax highlighting ----
// Small highlighters for read-only output boxes. Each returns escaped HTML;
// the colors are the --hl-* tokens, picked for the dark output background.
const hlSpan = (cls, t) => `<span class="hl-${cls}">${esc(t)}</span>`;
const HL_MAX = 2000000;  // past this, plain text is quicker to read than to wait for

const JSON_RE = /("(?:[^"\\\n]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b|([{}[\],])|(\s+|[\s\S])/g;
function hlJson(src) {
  return src.replace(JSON_RE, (m, str, colon, num, kw, punc) => {
    if (str) return colon ? hlSpan('key', str) + hlSpan('punc', colon) : hlSpan('str', str);
    if (num) return hlSpan('num', num);
    if (kw) return hlSpan('kw', kw);
    if (punc) return hlSpan('punc', punc);
    return esc(m);
  });
}

// A YAML scalar: quoted strings, numbers, booleans/null, anchors and aliases, trailing comment.
function hlYamlValue(v) {
  const c = v.match(/^(.*?)(\s+#.*)$/) || (v.startsWith('#') ? ['', '', v] : null);
  const body = c ? c[1] : v, com = c ? hlSpan('com', c[2]) : '';
  const t = body.trim(), lead = body.slice(0, body.indexOf(t)), tail = body.slice(lead.length + t.length);
  let out;
  if (!t) out = '';
  else if (/^(["']).*\1$/.test(t)) out = hlSpan('str', t);
  else if (/^[-+]?(\d[\d_]*(\.\d+)?([eE][-+]?\d+)?|0x[\da-fA-F]+|\.inf|\.nan)$/.test(t)) out = hlSpan('num', t);
  else if (/^(true|false|yes|no|on|off|null|~)$/i.test(t)) out = hlSpan('kw', t);
  else if (/^[&*!]\S+/.test(t)) out = t.replace(/^([&*!]\S+)(.*)$/, (_, a, r) => hlSpan('kw', a) + (r ? hlYamlValue(r) : ''));
  else if (/^[|>][-+]?\d*$/.test(t) || /^[{}[\]]$/.test(t)) out = hlSpan('punc', t);
  else out = hlSpan('str', t);
  return esc(lead) + out + esc(tail) + com;
}

function hlYaml(src) {
  return src.split('\n').map(line => {
    let m;
    if (/^\s*#/.test(line)) return hlSpan('com', line);
    if (/^(---|\.\.\.)\s*$/.test(line)) return hlSpan('punc', line);
    m = line.match(/^(\s*)((?:- )*)(?:("[^"]*"|'[^']*'|[^\s#'"][^:#]*?)(:)(?=\s|$))?(.*)$/);
    if (!m) return esc(line);
    const [, ind, dash, key, colon, rest] = m;
    return esc(ind) + (dash ? hlSpan('punc', dash) : '') +
      (key ? hlSpan('key', key) + hlSpan('punc', colon) : '') + hlYamlValue(rest);
  }).join('\n');
}

// One line of a log or task output: timestamps and prefixes dimmed, levels colored,
// ansible's ok/changed/failed, apt's E:/W: lines and Python tracebacks marked.
const LOG_TS = /^((?:[\w.-]+\s+\|\s)?)(\d{4}-\d\d-\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?\s?)?/;
const LOG_LEVEL = /\b(EMERG|ALERT|CRIT(?:ICAL)?|FATAL|PANIC|ERROR|ERR|WARN(?:ING)?|NOTICE|INFO|DEBUG|TRACE)\b|\[(error|crit|fatal|warn(?:ing)?|notice|info|debug)\]|\b(level=)((?:&quot;)?)(\w+)\4/g;
function logLevelClass(l) {
  l = l.toLowerCase();
  if (/^(emerg|alert|crit|fatal|panic|err)/.test(l)) return 'err';
  if (l.startsWith('warn')) return 'warn';
  if (l === 'notice' || l === 'info') return 'info';
  return 'dim';
}
function hlLogLine(line) {
  let m;
  if ((m = line.match(/^(fatal|failed|unreachable|changed|ok|skipping)(: \[)/)))
    return hlSpan({ ok: 'ok', changed: 'warn', skipping: 'dim' }[m[1]] || 'err', line);
  if (/^(TASK|PLAY|RUNNING HANDLER|PLAY RECAP) \[?|^▶ /.test(line)) return hlSpan('head', line);
  if (/^Traceback \(most recent call last\):|^[\w.]+(Error|Exception|Exit|Interrupt)(: |$)/.test(line)) return hlSpan('err', line);
  if (/^\s+File ".*", line \d+/.test(line)) return hlSpan('dim', line);
  if (line === '--- STDERR ---') return hlSpan('warn', line);
  if (/: .+ FOUND$/.test(line)) return hlSpan('err', line);
  if (/^(E|Err):? /.test(line) || /^─+ Failed /.test(line)) return hlSpan('err', line);
  if (/^W: /.test(line)) return hlSpan('warn', line);
  if (/^─+ Completed /.test(line)) return hlSpan('ok', line);
  m = line.match(LOG_TS);
  const pre = m[1] ? hlSpan('key', m[1]) : '', ts = m[2] ? hlSpan('dim', m[2]) : '';
  const rest = esc(line.slice(m[0].length)).replace(LOG_LEVEL, (all, up, br, lvKey, q, lv) => {
    const cls = logLevelClass(up || br || lv);
    return lvKey ? `${lvKey}${q}<span class="hl-${cls}">${lv}</span>${q}` : `<span class="hl-${cls}">${all}</span>`;
  });
  return pre + ts + rest;
}
const hlLog = src => src.split('\n').map(hlLogLine).join('\n');

// Highlights text as 'json', 'yaml' or 'log'; 'auto' picks JSON when it parses.
function hlCode(text, lang = 'auto') {
  text = String(text ?? '');
  if (text.length > HL_MAX) return esc(text);
  if (lang === 'auto') {
    const t = text.trim();
    lang = /^[[{]/.test(t) && (() => { try { JSON.parse(t); return true; } catch { return false; } })() ? 'json' : 'log';
  }
  return lang === 'json' ? hlJson(text) : lang === 'yaml' ? hlYaml(text) : lang === 'log' ? hlLog(text) : esc(text);
}

function setCode(el, text, lang) {
  if (typeof el === 'string') el = document.getElementById(el);
  el.innerHTML = hlCode(text, lang);
}

// "Listens on ..." for a service's settings form; the choice is made on the Network page
function listenHint(listen) {
  const names = String(listen || '').split(/\s+/).filter(Boolean);
  const where = names.length
    ? _('Listens on <span translate="no">{names}</span> only.', { names: esc(names.join(', ')) })
    : _('Listens on all network interfaces.');
  return `<i class="fa fa-network-wired"></i> ${where}
    <a href="/network#tab-listen">${esc(_('Change on the Network page'))}</a>`;
}

// JS string literal that is safe inside an HTML attribute, e.g. onclick="f(${jsq(name)})"
function jsq(s) {
  return esc(JSON.stringify(String(s ?? '')));
}

// ---- Background tasks ----
// Shows a status badge in the #output-modal header next to the title.
// state: 'running' | 'ok' | 'error'; label overrides the default text.
function setOutputStatus(state, label) {
  const close = document.querySelector('#output-modal .modal-header .modal-close');
  if (!close) return;
  let el = document.getElementById('output-status');
  if (!el) {
    el = document.createElement('span');
    el.id = 'output-status';
    (close.parentElement.querySelector('.output-ai, .output-copy') || close).before(el);
  }
  el.dataset.state = state;
  const stop = document.querySelector('#output-modal .output-stop');
  if (stop) {
    el.after(stop);
    // Only tasks can be stopped, not the pages that show a plain request here
    stop.style.display = state === 'running' && outputTaskId ? '' : 'none';
  }
  if (state === 'running') {
    el.className = 'badge badge-info output-status';
    el.innerHTML = `<span class="spinner spinner-sm"></span>${esc(label || _('Running'))}`;
  } else {
    el.className = `badge badge-dot output-status ${state === 'ok' ? 'badge-success' : 'badge-danger'}`;
    el.textContent = label || (state === 'ok' ? _('Completed') : _('Failed'));
  }
}

// Copies text to the clipboard. navigator.clipboard only exists in secure
// contexts, so plain-HTTP installs fall back to a hidden textarea.
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.cssText = 'position:fixed;opacity:0';
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand('copy');
  ta.remove();
  if (!ok) throw new Error(_('Copy failed'));
}

// Pages without their own #output-modal get this one, so a task picked from
// the tasks list can be shown anywhere.
function ensureOutputModal() {
  if (document.getElementById('output-modal')) return;
  document.body.insertAdjacentHTML('beforeend', `
    <div class="modal-backdrop" id="output-modal">
      <div class="modal" style="max-width:760px">
        <div class="modal-header">
          <span class="modal-title" id="output-title">${esc(_('Output'))}</span>
          <button class="modal-close" onclick="closeModal('output-modal')">&times;</button>
        </div>
        <div class="modal-body">
          <div class="output-box" id="output-box" style="max-height:480px;overflow:auto;white-space:pre-wrap"></div>
        </div>
      </div>
    </div>`);
}

// Every #output-modal gets a Stop button (shown while its task runs) and a
// copy button for its #output-box
document.addEventListener('DOMContentLoaded', () => {
  ensureOutputModal();
  const close = document.querySelector('#output-modal .modal-header .modal-close');
  if (!close) return;
  const btn = document.createElement('button');
  btn.className = 'modal-close output-copy';
  btn.title = _('Copy output');
  btn.innerHTML = '<i class="fa fa-copy"></i>';
  btn.onclick = async () => {
    try {
      await copyText(document.getElementById('output-box')?.textContent || '');
      showToast(_('Copied to clipboard'), 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
  close.before(btn);
  const ai = document.createElement('button');
  ai.className = 'modal-close output-ai';
  ai.title = _('Ask an AI chat about this output');
  ai.innerHTML = '<i class="fa fa-wand-magic-sparkles"></i>';
  ai.onclick = () => askAi(document.getElementById('output-box')?.textContent, {
    about: (title => title ? _('This is the output of "{title}".', { title }) : _('This is the output of a task.'))(
      document.getElementById('output-title')?.textContent.trim()),
    tail: true,
  });
  btn.before(ai);
  const stop = document.createElement('button');
  stop.className = 'btn btn-sm btn-danger output-stop';
  stop.style.display = 'none';
  stop.innerHTML = `<i class="fa fa-stop"></i> ${esc(_('Stop'))}`;
  stop.onclick = () => stopTask(outputTaskId);
  ai.before(stop);
});

// ---- Ask AI ----
// Hands an error or log to an AI chat in a new tab, through the ?q= link
// parameter these chats read as the first message. Nothing goes through
// ThothNAS, and the text is shown first so it can be checked and changed.
const AI_CHATS = {
  claude: { name: 'Claude', url: 'https://claude.ai/new?q=' },
  chatgpt: { name: 'ChatGPT', url: 'https://chatgpt.com/?q=' },
  grok: { name: 'Grok', url: 'https://grok.com/?q=' },
};
// Longer links are refused by some of these sites; such text is copied and
// the chat opened empty, to paste it in
const AI_URL_MAX = 8000;

function aiChat() {
  let v = '';
  try { v = localStorage.getItem('ask-ai-chat') || ''; } catch (e) { /* not remembered */ }
  return AI_CHATS[v] ? v : 'claude';
}

function aiPrompt(about, details) {
  const os = document.body.dataset.os;
  // In the page's language, so the chat answers in it too
  return `${os ? _('I run a home NAS on {os}.', { os }) : _('I run a home NAS.')} ${about} ` +
    _('Explain what this means, whether it points to a real problem, and how to fix it, with the commands to run ' +
      'where that helps.') + `\n\n\`\`\`\n${details.trim()}\n\`\`\`\n`;
}

const aiFits = text => (AI_CHATS[aiChat()].url + encodeURIComponent(text)).length <= AI_URL_MAX;

function ensureAiModal() {
  if (document.getElementById('ai-modal')) return;
  document.body.insertAdjacentHTML('beforeend', `
    <div class="modal-backdrop" id="ai-modal">
      <div class="modal" style="max-width:760px">
        <div class="modal-header"><span class="modal-title">${esc(_('Ask AI'))}</span>
          <button class="modal-close" onclick="closeModal('ai-modal')">&times;</button></div>
        <div class="modal-body">
          <div class="form-group"><label class="form-label" for="ai-chat">${esc(_('Ask'))}</label>
            <select class="form-control" id="ai-chat" data-no-guard style="width:auto">${Object.entries(AI_CHATS)
              .map(([k, c]) => `<option value="${k}" translate="no">${esc(c.name)}</option>`).join('')}</select></div>
          <div class="form-group"><label class="form-label" for="ai-text">${esc(_("What it's sent (you can change it)"))}</label>
            <textarea class="form-control font-mono" id="ai-text" rows="14" spellcheck="false" style="font-size:.8rem"></textarea>
            <div class="text-sm text-muted mt-1" id="ai-note"></div></div>
          <p class="text-sm text-muted mb-3">${esc(_("This can hold user names, IP addresses, host and folder names: " +
            "remove anything you'd rather not share. You need to be signed in to that site."))}</p>
          <div class="flex gap-2" style="justify-content:flex-end">
            <button class="btn btn-secondary" onclick="closeModal('ai-modal')">${esc(_('Cancel'))}</button>
            <button class="btn btn-secondary" id="ai-copy"><i class="fa fa-copy"></i> ${esc(_('Copy'))}</button>
            <button class="btn btn-primary" id="ai-open"></button>
          </div>
        </div>
      </div>
    </div>`);
  const sel = document.getElementById('ai-chat');
  const label = () => {
    document.getElementById('ai-open').innerHTML =
      `<i class="fa fa-arrow-up-right-from-square"></i> ${esc(_('Open in {chat}', { chat: AI_CHATS[aiChat()].name }))}`;
  };
  sel.onchange = () => {
    try { localStorage.setItem('ask-ai-chat', sel.value); } catch (e) { /* not remembered */ }
    label();
  };
  document.getElementById('ai-copy').onclick = async () => {
    try {
      await copyText(document.getElementById('ai-text').value);
      showToast(_('Copied to clipboard'), 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
  document.getElementById('ai-open').onclick = openAiChat;
  label();
}

// about: one sentence on what the details are ("These are messages in its
// system journal."). note: shown under the text. With tail, the start of a
// long text is left out so the rest fits in a link (errors come last).
function askAi(details, { about = '', note = '', tail = false } = {}) {
  details = String(details || '').trim();
  if (!details) { showToast(_('There is nothing to ask about.'), 'error'); return; }
  ensureAiModal();
  document.getElementById('ai-chat').value = aiChat();
  document.getElementById('ai-chat').onchange();
  let text = aiPrompt(about, details);
  if (tail && !aiFits(text)) {
    let lines = details.split('\n');
    // A command's output starts with the command ("$ ..."), which says
    // what the rest is, so it's kept
    const head = lines[0].startsWith('$ ') ? [lines.shift().slice(0, 500), '[...]'] : [];
    const part = n => [...head, ...lines.slice(-n)].join('\n');
    let lo = 1, hi = lines.length;  // the most lines (from the end) that fit
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (aiFits(aiPrompt(about, part(mid)))) lo = mid; else hi = mid - 1;
    }
    text = aiPrompt(about, part(lo));
    const cut = _('This has the last {n} of {total} lines, as many as fit in a link.', { n: lo, total: lines.length });
    note = note ? `${note} ${cut}` : cut;
  }
  document.getElementById('ai-text').value = text;
  document.getElementById('ai-note').textContent = note;
  openModal('ai-modal');
}

async function openAiChat() {
  const chat = AI_CHATS[aiChat()];
  const text = document.getElementById('ai-text').value.trim();
  if (!text) { showToast(_('There is nothing to send.'), 'error'); return; }
  let url = chat.url + encodeURIComponent(text);
  if (url.length > AI_URL_MAX) {
    url = chat.url.replace(/[?&]q=$/, '');
    try {
      await copyText(text);
    } catch (e) {
      showToast(_('This is too long to send in a link and could not be copied. Copy it yourself, or shorten it.'), 'error');
      return;
    }
    showToast(_("Too long to send in a link: it's copied, so paste it into {chat}.", { chat: chat.name }), 'success');
  }
  const w = window.open(url, '_blank');
  if (!w) { showToast(_('The browser blocked the new tab; allow pop-ups for this page.'), 'error'); return; }
  w.opener = null;
  closeModal('ai-modal');
}

async function stopTask(taskId) {
  if (!taskId || !await confirmDialog({
    ask: _('Stop this task?') + '\n\n' + _('Stopping partway can leave a change half done ' +
      '(for example a package half installed or a config file half written). It is usually safer to let it finish.'),
    confirm: _('Stop'), danger: true,
  })) return;
  try {
    await post(`/tasks/api/${taskId}/cancel`);
    showToast(_('Stopping…'), 'info');
  } catch (e) { showToast(e.message, 'error'); }
}

// Task currently shown in #output-modal; an older followTask loop whose
// modal was reused by a newer one (or by the same task reopened from the
// tasks list) stops writing to it.
let outputTaskId = null;
let outputFollow = 0;
// Tasks whose done/failed toast has been shown, so a reopened task doesn't toast twice
const toastedTasks = new Set();

// Streams a server-side task's output into the page's #output-modal.
// Task output comes in chunks that can end mid-line: whole lines are highlighted
// and the unfinished one stays a plain text node until the rest arrives.
function appendTaskOutput(box, text) {
  const last = box.lastChild;
  if (last && last.nodeType === Node.TEXT_NODE) { text = last.data + text; last.remove(); }
  const cut = text.lastIndexOf('\n') + 1;
  if (cut) box.insertAdjacentHTML('beforeend', hlCode(text.slice(0, cut), 'log'));
  if (cut < text.length) box.append(text.slice(cut));
}

// The server keeps only the start and end of a long task's output; a window
// that follows it live drops its oldest lines to stay about that size.
const TASK_OUTPUT_MAX = 8 * 1024 * 1024;

function trimTaskOutput(box, shown) {
  if (shown <= TASK_OUTPUT_MAX) return shown;
  const note = box.querySelector(':scope > .output-cut');
  if (note) { shown -= note.textContent.length; note.remove(); }
  while (shown > TASK_OUTPUT_MAX * 0.9 && box.firstChild) {
    shown -= box.firstChild.textContent.length;
    box.firstChild.remove();
  }
  const cut = document.createElement('span');
  cut.className = 'output-cut text-muted';
  cut.textContent = `[... ${_('earlier output left out')} ...]\n`;
  box.prepend(cut);
  return shown + cut.textContent.length;
}

// Progress bars a task reports (Task.set_progress), kept above its output.
// Bars are updated in place so their width animates between polls.
function renderTaskProgress(box, items) {
  let panel = document.getElementById('output-progress');
  if (!panel) {
    panel = document.createElement('div');
    panel.id = 'output-progress';
    panel.className = 'task-progress';
    box.before(panel);
  }
  panel.hidden = !items?.length;
  if (!items?.length) { panel.textContent = ''; return; }
  const keep = new Set();
  for (const p of items) {
    keep.add(p.key);
    let row = [...panel.children].find(r => r.dataset.key === p.key);
    if (!row) {
      row = document.createElement('div');
      row.className = 'task-progress-item';
      row.dataset.key = p.key;
      row.innerHTML = `<div class="task-progress-head"><span class="task-progress-label"></span>
        <span class="task-progress-info text-muted"></span></div>
        <div class="progress"><div class="progress-bar"></div></div>`;
      panel.append(row);
    }
    const done = p.state === 'done';
    const pct = done ? 100 : p.total ? Math.min(100, Math.round(p.current * 100 / p.total)) : 0;
    const amount = p.total && !done ? _('{done} of {total}', p.bytes ? { done: fmtBytes(p.current), total: fmtBytes(p.total) }
      : { done: p.current, total: p.total }) : '';
    row.querySelector('.task-progress-label').textContent = p.label || p.key;
    row.querySelector('.task-progress-info').textContent = [p.status, amount, p.note].filter(Boolean).join(' · ');
    const bar = row.querySelector('.progress-bar');
    bar.style.width = `${pct}%`;
    bar.classList.toggle('danger', p.state === 'failed');
    row.classList.toggle('done', done);
  }
  for (const row of [...panel.children]) if (!keep.has(row.dataset.key)) row.remove();
}

// How long a task is still asked for while the server can't be reached: the task
// runs on there, and a phone that slept or a restarted network soon answers again
const TASK_LOST_MS = 60000;

async function followTask(taskId, title, onDone) {
  ensureOutputModal();
  const titleEl = document.getElementById('output-title');
  const box = document.getElementById('output-box');
  if (titleEl) titleEl.textContent = title;
  box.textContent = '';
  renderTaskProgress(box, []);
  openModal('output-modal');
  outputTaskId = taskId;
  const follow = ++outputFollow;
  setOutputStatus('running');
  refreshTasks();
  const owns = () => outputFollow === follow;
  let offset = 0, shown = 0, lostAt = 0;
  for (;;) {
    let t;
    try {
      t = await get(`/tasks/api/${taskId}?offset=${offset}`);
      lostAt = 0;
    } catch (e) {
      lostAt ||= Date.now();
      if ((!e.status || [502, 503, 504].includes(e.status)) && Date.now() - lostAt < TASK_LOST_MS) {
        await new Promise(r => setTimeout(r, 2000));
        continue;
      }
      if (owns()) {
        appendTaskOutput(box, `\n${e.message}\n`);
        setOutputStatus('error');
      }
      return false;
    }
    if (owns() && (t.progress?.length || document.getElementById('output-progress')?.children.length)) {
      renderTaskProgress(box, t.progress);
    }
    if (t.output && owns()) {
      const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
      appendTaskOutput(box, t.output);
      shown = trimTaskOutput(box, shown + t.output.length);
      if (atBottom) box.scrollTop = box.scrollHeight;
    }
    offset = t.offset;
    if (t.done) {
      const ok = t.rc === 0;
      if (owns()) {
        setOutputStatus(ok ? 'ok' : 'error', ok ? _('Completed') : t.cancelled ? _('Stopped') : _('Failed (exit {rc})', { rc: t.rc }));
        const sep = '─'.repeat(12);
        const end = ok ? _('Completed') : t.cancelled ? _('Stopped') : _('Failed with exit code {rc}', { rc: t.rc });
        appendTaskOutput(box, `\n${sep} ${end} ${sep}\n`);
        box.scrollTop = box.scrollHeight;
      }
      if (!toastedTasks.has(taskId)) {
        toastedTasks.add(taskId);
        showToast(ok ? _('{task}: done', { task: title }) : t.cancelled ? _('{task}: stopped', { task: title })
          : _('{task}: failed', { task: title }), ok ? 'success' : 'error');
      }
      refreshTasks();
      if (onDone) onDone(ok);
      return ok;
    }
    await new Promise(r => setTimeout(r, 1000));
  }
}

// POSTs to an endpoint that answers {task: id} and follows the task's output.
async function runTask(url, body, title, onDone) {
  // Started from a dialog that stays open: what was filled in there is submitted
  const from = topModal();
  try {
    const r = await post(url, body);
    if (r.task) fieldsSaved(from?.querySelector('.tab-panel.active') || from);
    if (r.task) return followTask(r.task, title, onDone);
    showToast(r.ok ? _('Done') : (r.stderr || _('Failed')), r.ok ? 'success' : 'error');
    return r.ok;
  } catch (e) {
    showToast(e.message, 'error');
    return false;
  }
}

// ---- Tasks list ----
// The top bar's tasks button lists the server's background tasks from the
// last hour, so a closed output dialog can be reopened from any page.
let tasksTimer = null;

async function refreshTasks() {
  const btn = document.getElementById('tasks-btn');
  if (!btn) return;
  clearTimeout(tasksTimer);
  let tasks = [];
  try { tasks = await get('/tasks/api/'); } catch (e) { /* keep the last state */ }
  const running = tasks.filter(t => !t.done).length;
  btn.style.display = tasks.length ? '' : 'none';
  btn.classList.toggle('running', running > 0);
  btn.title = running ? _n('{n} task running', '{n} tasks running', running) : _('Recent tasks');
  btn.querySelector('.tasks-count').textContent = running || '';
  if (document.getElementById('tasks-modal')?.classList.contains('open')) renderTasks(tasks);
  // Poll faster while something runs; not at all while the tab is hidden
  tasksTimer = setTimeout(() => { if (!document.hidden) refreshTasks(); }, running ? 3000 : 15000);
}
document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshTasks(); });
document.addEventListener('DOMContentLoaded', refreshTasks);

function taskAge(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return _('just now');
  if (s < 3600) return _('{n} min ago', { n: Math.floor(s / 60) });
  return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function renderTasks(tasks) {
  const body = document.getElementById('tasks-list');
  if (!tasks.length) { body.innerHTML = `<div class="text-muted text-sm">${esc(_('No tasks in the last hour.'))}</div>`; return; }
  body.innerHTML = tasks.map(t => {
    const badge = !t.done ? `<span class="badge badge-info"><span class="spinner spinner-sm"></span> ${esc(_('Running'))}</span>`
      : t.rc === 0 ? `<span class="badge badge-dot badge-success">${esc(_('Completed'))}</span>`
      : `<span class="badge badge-dot badge-danger">${esc(t.cancelled ? _('Stopped') : _('Failed'))}</span>`;
    return `<button type="button" class="task-row" onclick="openTask('${esc(t.id)}', ${esc(JSON.stringify(t.title))})">
      <span class="task-title">${esc(t.title)}</span>
      <span class="text-muted text-sm">${taskAge(t.started)}</span>${badge}</button>`;
  }).join('');
}

async function openTasks() {
  openModal('tasks-modal');
  document.getElementById('tasks-list').innerHTML = '<span class="spinner"></span>';
  try { renderTasks(await get('/tasks/api/')); }
  catch (e) { document.getElementById('tasks-list').textContent = e.message; }
}

function openTask(id, title) {
  closeModal('tasks-modal');
  followTask(id, title);
}

// ---- About ----
async function openAbout() {
  openModal('about-modal');
  const set = (id, v) => { document.getElementById(id).textContent = v || _('unknown'); };
  try {
    const r = await get('/api/about');
    set('about-version', r.version);
    set('about-os', r.os);
    set('about-kernel', r.kernel);
  } catch (e) {
    ['about-version', 'about-os', 'about-kernel'].forEach(id => set(id, ''));
  }
}

// ---- Reboot / shut down ----
async function openPower() {
  document.getElementById('power-buttons').style.display = '';
  // A previous reboot that failed to happen left its status text here
  const text = document.getElementById('power-text');
  text.dataset.intro ??= text.innerHTML;
  text.innerHTML = text.dataset.intro;
  const warn = document.getElementById('power-tasks');
  warn.style.display = 'none';
  const upd = document.getElementById('power-updates');
  upd.style.display = 'none';
  openModal('power-modal');
  get('/updates/api/pending').then(p => {
    if (!p.count || p.running) return;
    document.getElementById('power-updates-text').textContent = _n(
      '{n} update is waiting. Install it first, and the NAS restarts or shuts down once it is in. If installing fails, it stays on.',
      '{n} updates are waiting. Install them first, and the NAS restarts or shuts down once they are in. If installing fails, it stays on.',
      p.count);
    upd.style.display = '';
  }).catch(() => { /* the update buttons are only an extra */ });
  try {
    const running = (await get('/tasks/api/')).filter(t => !t.done);
    if (running.length) {
      warn.querySelector('span').textContent = _('Still running: {tasks}. Restarting now stops it partway.',
        { tasks: running.map(t => t.title).join(', ') });
      warn.style.display = '';
    }
  } catch (e) { /* the warning is only a courtesy */ }
}

async function powerAction(action, update = false) {
  let r;
  try { r = await post('/api/system/power', { action, update }); }
  catch (e) { showToast(e.message, 'error'); return; }
  if (update) {
    // The updates' output first; the power action follows once they are in
    closeModal('power-modal');
    const title = action === 'reboot' ? _('Install updates, then restart') : _('Install updates, then shut down');
    followTask(r.task, title, ok => { if (ok) { openModal('power-modal'); powerWait(action); } });
    return;
  }
  powerWait(action);
}

function powerWait(action) {
  document.getElementById('power-updates').style.display = 'none';
  document.getElementById('power-buttons').style.display = 'none';
  document.getElementById('power-tasks').style.display = 'none';
  document.getElementById('power-restart')?.remove();
  const text = document.getElementById('power-text');
  if (action === 'poweroff') {
    text.textContent = _('Shutting down. You can close this page.');
    return;
  }
  text.innerHTML = `<span class="spinner spinner-sm"></span> ${esc(_('Restarting. This page reloads when the NAS is back.'))}`;
  // Reload once the server has gone away and answers again
  let wentDown = false;
  const poll = async () => {
    try {
      const res = await fetch('/api/system/stats', { cache: 'no-store' });
      if (wentDown && (res.ok || res.redirected)) { location.reload(); return; }
    } catch (e) { wentDown = true; }
    setTimeout(poll, 5000);
  };
  setTimeout(poll, 5000);
}

// ---- Path picker ----
// Any input or textarea with data-pick="file" or data-pick="dir" gets a Browse button that
// opens a server-side file chooser (via the file browser's list API).
//   data-pick-ext=".pem,.crt"   file mode: only offer these extensions
//                               (a "Show all files" box lifts the filter)
//   data-pick-start="/etc/ssl"  folder to open when the input is empty
//   data-pick-join=":"          add the pick to a list joined by this string
//                               instead of replacing the value
// pickPath(opts) can also be called directly; it resolves to the chosen path,
// or null if the dialog was canceled.
let pathPicker = null;

function buildPathPicker() {
  const el = document.createElement('div');
  el.className = 'modal-backdrop path-picker';
  el.innerHTML = `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="pp-title">
      <div class="modal-header">
        <span class="modal-title" id="pp-title" data-pp="title"></span>
        <button type="button" class="modal-close" data-pp="cancel" aria-label="${esc(_('Close'))}">&times;</button>
      </div>
      <div class="pp-bar">
        <button type="button" class="btn btn-sm btn-secondary" data-pp="up" title="${esc(_('Parent folder'))}" aria-label="${esc(_('Parent folder'))}">
          <i class="fa fa-arrow-up"></i></button>
        <input class="form-control font-mono" data-pp="path" aria-label="${esc(_('Folder'))}" spellcheck="false" translate="no">
        <button type="button" class="btn btn-sm btn-secondary" data-pp="go">${esc(_('Go'))}</button>
      </div>
      <div class="pp-list" data-pp="list" role="listbox" aria-labelledby="pp-title"></div>
      <div class="modal-footer pp-foot">
        <label class="pp-opt" data-pp="all-wrap"><input type="checkbox" data-pp="all"> ${esc(_('Show all files'))}</label>
        <label class="pp-opt"><input type="checkbox" data-pp="hidden"> ${esc(_('Show hidden'))}</label>
        <span class="pp-picked font-mono text-sm" data-pp="picked" translate="no"></span>
        <button type="button" class="btn btn-secondary" data-pp="cancel">${esc(_('Cancel'))}</button>
        <button type="button" class="btn btn-primary" data-pp="ok">${esc(_('Select'))}</button>
      </div>
    </div>`;
  document.body.appendChild(el);
  const q = name => el.querySelector(`[data-pp="${name}"]`);
  const state = { dir: '/', entries: [], picked: null, opts: {}, resolve: null };

  const finish = value => {
    hideModal(el);
    const resolve = state.resolve;
    state.resolve = null;
    resolve?.(value);
  };
  const extOk = name => {
    const exts = state.opts.extensions;
    if (!exts?.length || q('all').checked) return true;
    const lower = name.toLowerCase();
    return exts.some(x => lower.endsWith(x));
  };
  const setPicked = path => {
    state.picked = path;
    q('picked').textContent = path || '';
    q('ok').disabled = state.opts.type === 'file' && !path;
    el.querySelectorAll('.pp-item.selected').forEach(i => i.classList.remove('selected'));
    if (path) el.querySelector(`.pp-item[data-path="${CSS.escape(path)}"]`)?.classList.add('selected');
  };
  const render = () => {
    const showHidden = q('hidden').checked;
    const isFile = state.opts.type === 'file';
    const rows = state.entries
      .filter(e => showHidden || !e.name.startsWith('.'))
      .filter(e => e.is_dir || (isFile && extOk(e.name)))
      .map(e => `<div class="pp-item${e.is_dir ? ' dir' : ''}${e.error ? ' denied' : ''}" role="option"
                      tabindex="0" data-path="${esc(e.path)}" data-dir="${e.is_dir ? 1 : ''}">
          <i class="fa ${e.is_dir ? 'fa-folder' : 'fa-file'}"></i>
          <span translate="no">${esc(e.name)}</span>${e.error ? `<span class="pp-note">${esc(e.error)}</span>` : ''}
        </div>`).join('');
    q('list').innerHTML = rows || `<div class="pp-empty">${esc(isFile ? _('No matching files here') : _('No sub-folders'))}</div>`;
    if (!isFile) setPicked(state.dir);
    else setPicked(state.entries.some(e => e.path === state.picked) ? state.picked : null);
  };
  const load = async dir => {
    try {
      const r = await get(`/filebrowser/api/list?path=${encodeURIComponent(dir)}`);
      state.dir = r.path;
      state.parent = r.parent;
      state.entries = r.entries;
      q('path').value = r.path;
      q('up').disabled = !r.parent;
      render();
      return true;
    } catch (e) {
      q('list').innerHTML = `<div class="pp-empty">${esc(e.message)}</div>`;
      return false;
    }
  };
  const open = item => {
    if (item.dataset.dir) load(item.dataset.path);
    else finish(item.dataset.path);
  };

  el.addEventListener('click', e => {
    if (e.target === el) return finish(null);           // backdrop
    const act = e.target.closest('[data-pp]')?.dataset.pp;
    if (act === 'cancel') return finish(null);
    if (act === 'up' && state.parent) return load(state.parent);
    if (act === 'go') return load(q('path').value.trim() || '/');
    if (act === 'ok') return finish(state.opts.type === 'file' ? state.picked : state.dir);
    const item = e.target.closest('.pp-item');
    if (!item) return;
    // files: click selects, double-click picks. folders: click opens
    if (item.dataset.dir) load(item.dataset.path);
    else setPicked(item.dataset.path);
  });
  el.addEventListener('dblclick', e => {
    const item = e.target.closest('.pp-item');
    if (item && !item.dataset.dir) finish(item.dataset.path);
  });
  el.addEventListener('keydown', e => {
    // keep Escape from also closing the dialog the picker was opened from
    if (e.key === 'Escape') { e.stopPropagation(); finish(null); }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (e.target === q('path')) load(q('path').value.trim() || '/');
      else if (e.target.closest('.pp-item')) open(e.target.closest('.pp-item'));
    }
  });
  q('all').addEventListener('change', render);
  q('hidden').addEventListener('change', render);

  return {
    async show(opts, startCandidates) {
      state.opts = opts;
      state.picked = null;
      q('title').textContent = opts.title || (opts.type === 'file' ? _('Choose a file') : _('Choose a folder'));
      q('ok').textContent = opts.type === 'file' ? _('Select') : _('Select this folder');
      q('all-wrap').classList.toggle('hidden', !(opts.type === 'file' && opts.extensions?.length));
      q('all').checked = false;
      showModal(el);
      // open the first candidate folder that exists; for files, select it
      for (const c of startCandidates) {
        if (await load(c.dir)) {
          if (c.file) setPicked(c.file);
          break;
        }
      }
      q('path').focus();
      return new Promise(resolve => { state.resolve = resolve; });
    },
  };
}

function parentDir(path) {
  const trimmed = path.replace(/\/+$/, '');
  const i = trimmed.lastIndexOf('/');
  return i > 0 ? trimmed.slice(0, i) : '/';
}

// opts: { type: 'file'|'dir', value, start, extensions: ['.pem'], title }
function pickPath(opts) {
  pathPicker ??= buildPathPicker();
  const value = (opts.value || '').trim();
  const candidates = [];
  if (value.startsWith('/')) {
    // the value may be a folder, or a file whose folder we want
    candidates.push({ dir: value }, { dir: parentDir(value), file: opts.type === 'file' ? value : null });
  }
  if (opts.start) candidates.push({ dir: opts.start });
  candidates.push({ dir: '/' });
  return pathPicker.show(opts, candidates);
}

function attachPathPicker(input) {
  if (input.dataset.pickReady) return;
  input.dataset.pickReady = '1';
  const wrap = document.createElement('div');
  wrap.className = 'input-pick';
  // the wrapper takes over the input's own sizing (e.g. flex:1 or a width)
  ['flex', 'width', 'maxWidth', 'minWidth'].forEach(prop => {
    if (input.style[prop]) { wrap.style[prop] = input.style[prop]; input.style[prop] = ''; }
  });
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-secondary';
  btn.title = input.dataset.pick === 'file' ? _('Browse for a file') : _('Browse for a folder');
  btn.setAttribute('aria-label', btn.title);
  btn.innerHTML = '<i class="fa fa-folder-open"></i>';
  wrap.appendChild(btn);

  btn.addEventListener('click', async () => {
    const join = input.dataset.pickJoin;
    const parts = join ? input.value.split(join).map(s => s.trim()).filter(Boolean) : [];
    const picked = await pickPath({
      type: input.dataset.pick,
      value: join ? parts[parts.length - 1] : input.value,
      start: input.dataset.pickStart,
      extensions: input.dataset.pickExt?.split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
      title: input.dataset.pickTitle,
    });
    if (picked == null) return;
    input.value = join ? [...parts.filter(p => p !== picked), picked].join(join) : picked;
    noteEdited(input);
    // let page code that watches the field react as if it had been typed
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    input.focus();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('input[data-pick], textarea[data-pick]').forEach(attachPathPicker);
});

// ---- Password generator ----
// <input type="password" data-genpass> gets a button that shows what was
// typed and one that makes a random password. A made-up password is no use
// unless people can see it, so it is shown and copied to the clipboard.
//   data-genpass-confirm="pw-2"   also fill this "Again" field (by id)
// Opening a modal hides the passwords in it again (see openModal).
const PW_ALPHABET = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';  // no l/1/I/O/0/o

// Groups of four letters and digits, e.g. "Kq7w-RmZ3-pX9d-4tHn" (about 93 bits).
// No symbols, so it is safe in every config file and easy to type on a phone.
function randomPassword(groups = 4) {
  const n = PW_ALPHABET.length;
  const limit = Math.floor(256 / n) * n;     // drop bytes that would bias the pick
  const out = [];
  while (out.length < groups * 4) {
    for (const b of crypto.getRandomValues(new Uint8Array(32))) {
      if (b < limit && out.length < groups * 4) out.push(PW_ALPHABET[b % n]);
    }
  }
  return out.join('').match(/.{4}/g).join('-');
}

function setPasswordShown(input, shown) {
  input.type = shown ? 'text' : 'password';
  const eye = input.parentNode.querySelector('[data-pw="show"]');
  if (!eye) return;
  eye.innerHTML = `<i class="fa ${shown ? 'fa-eye-slash' : 'fa-eye'}"></i>`;
  eye.title = shown ? _('Hide the password') : _('Show the password');
  eye.setAttribute('aria-label', eye.title);
}

function attachPasswordTools(input) {
  if (input.dataset.genpassReady) return;
  input.dataset.genpassReady = '1';
  const wrap = document.createElement('div');
  wrap.className = 'input-pick';
  ['flex', 'width', 'maxWidth', 'minWidth'].forEach(prop => {
    if (input.style[prop]) { wrap.style[prop] = input.style[prop]; input.style[prop] = ''; }
  });
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  wrap.insertAdjacentHTML('beforeend', `
    <button type="button" class="btn btn-secondary" data-pw="show"></button>
    <button type="button" class="btn btn-secondary" data-pw="make" title="${esc(_('Make a random password'))}"
            aria-label="${esc(_('Make a random password'))}"><i class="fa fa-dice"></i></button>`);
  setPasswordShown(input, false);

  wrap.querySelector('[data-pw="show"]').addEventListener('click', () =>
    setPasswordShown(input, input.type === 'password'));
  wrap.querySelector('[data-pw="make"]').addEventListener('click', async () => {
    const pw = randomPassword();
    const fields = [input];
    const again = input.dataset.genpassConfirm && document.getElementById(input.dataset.genpassConfirm);
    if (again) fields.push(again);
    fields.forEach(f => {
      f.value = pw;
      noteEdited(f);
      f.dispatchEvent(new Event('input', { bubbles: true }));
    });
    setPasswordShown(input, true);
    input.select();
    try {
      await copyText(pw);
      showToast(_('Password made and copied. Keep it somewhere safe before saving.'), 'success');
    } catch (e) {
      showToast(_('Password made. Write it down before saving.'), 'info');
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('input[data-genpass]').forEach(attachPasswordTools);
});

// ---- Help panel ----
// The ? in the top bar opens this page's section of the user guide in a
// panel (modules/guide.py, HELP), narrowed to the open tab when the guide
// has a part about it. Links in it go to the full guide.
let helpPanel = null;

function buildHelpPanel() {
  const el = document.createElement('aside');
  el.className = 'help-panel';
  el.setAttribute('aria-label', _('Help'));
  el.innerHTML = `
    <div class="help-panel-head">
      <i class="fa fa-circle-question" aria-hidden="true"></i>
      <span class="help-panel-title" data-hp="title">${esc(_('Help'))}</span>
      <a class="btn btn-sm btn-secondary" data-hp="full" title="${esc(_('Open this in the user guide'))}"><i class="fa fa-book-open"></i> ${esc(_('Guide'))}</a>
      <button type="button" class="modal-close" data-hp="close" aria-label="${esc(_('Close help'))}">&times;</button>
    </div>
    <div class="help-panel-body guide-text" data-hp="body"></div>`;
  document.body.appendChild(el);
  el.querySelector('[data-hp="close"]').addEventListener('click', closeHelp);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && el.classList.contains('open') && !document.querySelector('.modal-backdrop.open')) closeHelp();
  });
  return el;
}

async function openHelp() {
  helpPanel ??= buildHelpPanel();
  if (helpPanel.classList.contains('open')) return closeHelp();
  const q = name => helpPanel.querySelector(`[data-hp="${name}"]`);
  const tab = document.querySelector('[data-tabs] .tab.active, .tabs .tab.active')?.textContent.trim() || '';
  q('body').innerHTML = `<p class="text-muted">${esc(_('Loading…'))}</p>`;
  helpPanel.classList.add('open');
  document.getElementById('help-btn')?.setAttribute('aria-expanded', 'true');
  try {
    const r = await get(`/guide/api/help?page=${encodeURIComponent(document.body.dataset.helpPage || '')}`
      + `&tab=${encodeURIComponent(tab)}`);
    q('title').textContent = r.title;
    q('full').href = r.url;
    q('body').innerHTML = r.html || `<p class="text-muted">${esc(_("The user guide isn't installed on this system."))}</p>`;
    q('body').scrollTop = 0;
  } catch (e) {
    q('body').innerHTML = `<p class="text-muted">${esc(e.message)}</p>`;
  }
}

function closeHelp() {
  helpPanel?.classList.remove('open');
  document.getElementById('help-btn')?.setAttribute('aria-expanded', 'false');
}

// ---- Account picker ----
// <input data-account="..."> gets a button that picks users or groups from
// this system instead of typing their names:
//   user / group           one name
//   users / groups         several, joined by data-account-sep (default ",")
//   users+groups           several of both; groups get data-account-prefix
//                          (Samba writes them as "@group")
// pickAccount(opts) can also be called directly; it resolves to the chosen
// names (an array), or null if the dialog was canceled.
let accountPicker = null;

function buildAccountPicker() {
  const el = document.createElement('div');
  el.className = 'modal-backdrop path-picker account-picker';
  el.innerHTML = `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="ap-title">
      <div class="modal-header">
        <span class="modal-title" id="ap-title" data-ap="title"></span>
        <button type="button" class="modal-close" data-ap="cancel" aria-label="${esc(_('Close'))}">&times;</button>
      </div>
      <div class="pp-bar">
        <input class="form-control" data-ap="search" placeholder="${esc(_('Search'))}" aria-label="${esc(_('Search'))}" spellcheck="false">
      </div>
      <div class="pp-list" data-ap="list" aria-labelledby="ap-title"></div>
      <div class="modal-footer pp-foot">
        <label class="pp-opt"><input type="checkbox" data-ap="system"> ${esc(_('Show system accounts'))}</label>
        <span class="pp-picked text-sm" data-ap="picked" translate="no"></span>
        <button type="button" class="btn btn-secondary" data-ap="cancel">${esc(_('Cancel'))}</button>
        <button type="button" class="btn btn-primary" data-ap="ok">${esc(_('Select'))}</button>
      </div>
    </div>`;
  document.body.appendChild(el);
  const q = name => el.querySelector(`[data-ap="${name}"]`);
  const state = { opts: {}, accounts: { users: [], groups: [] }, chosen: [], resolve: null };
  // a chosen entry is {kind: 'user'|'group', name}; the key keeps users and
  // groups of the same name apart
  const key = c => `${c.kind}:${c.name}`;

  const finish = value => {
    hideModal(el);
    const resolve = state.resolve;
    state.resolve = null;
    resolve?.(value);
  };
  const isChosen = c => state.chosen.some(x => key(x) === key(c));
  const render = () => {
    const term = q('search').value.trim().toLowerCase();
    const showSystem = q('system').checked;
    const section = (kind, label, rows) => {
      const shown = rows
        .map(a => ({ ...a, kind }))
        // the ones already chosen stay in the list even when they are system accounts
        .filter(a => showSystem || !a.system || isChosen(a))
        .filter(a => !term || a.name.toLowerCase().includes(term)
          || (a.full_name || '').toLowerCase().includes(term));
      if (!shown.length) return '';
      return `<div class="ap-head">${esc(label)}</div>` + shown.map(a => {
        const note = kind === 'user' ? a.full_name : (a.members.length ? a.members.join(', ') : '');
        const on = isChosen(a);
        return `<label class="pp-item${on ? ' selected' : ''}"${state.opts.multi ? '' : ' tabindex="0"'} data-kind="${kind}" data-name="${esc(a.name)}">
            ${state.opts.multi ? `<input type="checkbox"${on ? ' checked' : ''}>` : ''}
            <i class="fa ${kind === 'user' ? 'fa-user' : 'fa-users'}"></i>
            <span translate="no">${esc(a.name)}</span>${note ? `<span class="pp-note" translate="no">${esc(note)}</span>` : ''}
          </label>`;
      }).join('');
    };
    const { kinds } = state.opts;
    const html = (kinds.includes('user') ? section('user', _('Users'), state.accounts.users) : '')
      + (kinds.includes('group') ? section('group', _('Groups'), state.accounts.groups) : '');
    q('list').innerHTML = html || `<div class="pp-empty">${esc(_('Nothing matches'))}</div>`;
    q('picked').textContent = state.chosen.length
      ? state.chosen.map(c => c.name).join(', ') : (state.opts.multi ? _('None chosen') : '');
  };

  el.addEventListener('click', e => {
    if (e.target === el) return finish(null);           // backdrop
    const act = e.target.closest('[data-ap]')?.dataset.ap;
    if (act === 'cancel') return finish(null);
    if (act === 'ok') return finish(state.chosen.slice());
    const item = e.target.closest('.pp-item');
    if (!item) return;
    // a click on the label also clicks its checkbox; handle only that one
    if (state.opts.multi && e.target.tagName !== 'INPUT') return;
    const c = { kind: item.dataset.kind, name: item.dataset.name };
    if (!state.opts.multi) return finish([c]);
    state.chosen = isChosen(c) ? state.chosen.filter(x => key(x) !== key(c)) : [...state.chosen, c];
    render();
  });
  el.addEventListener('keydown', e => {
    // keep Escape from also closing the dialog the picker was opened from
    if (e.key === 'Escape') { e.stopPropagation(); finish(null); }
    if (e.key === 'Enter') {
      e.preventDefault();
      // Enter in the search box takes the only match, or picks what is ticked
      const items = el.querySelectorAll('.pp-item');
      if (!state.opts.multi && e.target.closest('.pp-item')) e.target.closest('.pp-item').click();
      else if (!state.opts.multi && items.length === 1) items[0].click();
      else if (state.opts.multi) finish(state.chosen.slice());
    }
  });
  q('search').addEventListener('input', render);
  q('system').addEventListener('change', render);

  return {
    async show(opts) {
      state.opts = opts;
      state.chosen = (opts.value || []).slice();
      q('title').textContent = opts.title || accountTitle(opts.kinds, opts.multi);
      q('ok').classList.toggle('hidden', !opts.multi);
      q('search').value = '';
      q('system').checked = false;
      q('list').innerHTML = `<div class="pp-empty">${esc(_('Loading…'))}</div>`;
      showModal(el);
      q('search').focus();
      try {
        state.accounts = await get('/users/api/accounts');
        render();
      } catch (e) {
        q('list').innerHTML = `<div class="pp-empty">${esc(e.message)}</div>`;
      }
      return new Promise(resolve => { state.resolve = resolve; });
    },
  };
}

// Whole sentences, so each language can say them its own way
function accountTitle(kinds, multi) {
  if (kinds.length > 1) return _('Choose users and groups');
  if (kinds[0] === 'group') return multi ? _('Choose groups') : _('Choose a group');
  return multi ? _('Choose users') : _('Choose a user');
}

// opts: { kinds: ['user'] | ['group'] | ['user', 'group'], multi,
//         value: [{kind, name}], title }
function pickAccount(opts) {
  accountPicker ??= buildAccountPicker();
  return accountPicker.show(opts);
}

function attachAccountPicker(input) {
  if (input.dataset.accountReady) return;
  input.dataset.accountReady = '1';
  const mode = input.dataset.account;
  const kinds = mode.split('+').map(k => k.replace(/s$/, ''));
  const multi = mode.endsWith('s');
  const sep = input.dataset.accountSep || ',';
  const prefix = input.dataset.accountPrefix || '';
  const wrap = document.createElement('div');
  wrap.className = 'input-pick';
  ['flex', 'width', 'maxWidth', 'minWidth'].forEach(prop => {
    if (input.style[prop]) { wrap.style[prop] = input.style[prop]; input.style[prop] = ''; }
  });
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-secondary';
  btn.title = accountTitle(kinds, multi);
  btn.setAttribute('aria-label', btn.title);
  btn.innerHTML = `<i class="fa ${kinds.includes('group') ? 'fa-users' : 'fa-user'}"></i>`;
  wrap.appendChild(btn);

  // what is typed in the field, as picker entries
  const parse = () => input.value.split(multi ? sep.trim() || sep : /\n/)
    .map(s => s.trim()).filter(Boolean)
    .map(s => prefix && s.startsWith(prefix) ? { kind: 'group', name: s.slice(prefix.length) }
                                            : { kind: kinds.length > 1 ? 'user' : kinds[0], name: s });
  const format = c => (c.kind === 'group' && kinds.length > 1 ? prefix : '') + c.name;

  btn.addEventListener('click', async () => {
    const picked = await pickAccount({ kinds, multi, value: parse(), title: input.dataset.accountTitle });
    if (picked == null) return;
    input.value = picked.map(format).join(sep);
    noteEdited(input);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    input.focus();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('input[data-account]').forEach(attachAccountPicker);
});

// ---- Customizable table columns ----
// Every table with a single-row <thead> gets a column button in its header
// that hides/shows and reorders columns. Layouts are stored per browser in
// localStorage, keyed by page and the table's header labels, and re-applied
// whenever a table is (re)rendered. Opt out with <table data-no-colcfg>.
// <th data-col-default="hidden"> starts hidden until the user shows it.
// Changing a layout fires a 'colschange' event on document.
// Tables with a <thead> also get a search box above them that filters body
// rows; opt out with <table data-no-filter>.
const colCfg = (function () {
  let version = 0;
  let pop = null;   // open popover: {el, key, ids}
  const defHidden = {};   // table key -> ids of columns hidden by default

  function load(key) {
    try { return JSON.parse(localStorage.getItem(key)) || {}; } catch (e) { return {}; }
  }
  function save(key, cfg) {
    try {
      if (cfg) localStorage.setItem(key, JSON.stringify(cfg));
      else localStorage.removeItem(key);
    } catch (e) { /* storage unavailable: layout lasts until reload */ }
  }

  // Saved layout normalized against the table's current columns. A column
  // hidden by default is stored as "shown" once turned on, the others as
  // "hidden" once turned off.
  function layout(key, ids) {
    const cfg = load(key);
    const defs = defHidden[key] || [];
    const order = (cfg.order || []).filter(id => ids.includes(id));
    ids.forEach(id => { if (!order.includes(id)) order.push(id); });
    const hidden = (cfg.hidden || []).filter(id => ids.includes(id) && !defs.includes(id));
    defs.forEach(id => { if (!(cfg.shown || []).includes(id)) hidden.push(id); });
    return { order, hidden };
  }

  // Indexes a table's header the first time it is seen
  function setup(table) {
    if (table._cols !== undefined) return table._cols;
    table._cols = null;
    if (table.hasAttribute('data-no-colcfg') || !table.tHead || table.tHead.rows.length !== 1) return null;
    const ths = Array.from(table.tHead.rows[0].cells);
    if (ths.length < 2 || ths.some(th => th.colSpan > 1)) return null;
    const ids = [];
    ths.forEach((th, i) => {
      th._ci = i;
      const label = th.textContent.trim();
      ids.push(!label || ids.includes(label) ? `${label}#${i}` : label);
    });
    table._cols = { ids, key: `cols:${location.pathname}:${ids.join('|')}` };
    defHidden[table._cols.key] = ths.filter(th => th.dataset.colDefault === 'hidden').map(th => ids[th._ci]);
    return table._cols;
  }

  function applyRow(row, ids, pos, hidden) {
    const cells = Array.from(row.cells);
    if (row._ci === undefined) {
      // Rows that don't match the header (colspan placeholders etc.) are left alone
      row._ci = cells.length === ids.length && cells.every(c => c.colSpan === 1);
      if (row._ci) cells.forEach((c, i) => { c._ci = i; });
    }
    if (!row._ci) return;
    const sorted = cells.slice().sort((a, b) => pos[a._ci] - pos[b._ci]);
    if (sorted.some((c, i) => c !== cells[i])) sorted.forEach(c => row.appendChild(c));
    sorted.forEach(c => c.classList.toggle('col-hidden', hidden.has(c._ci)));
  }

  function applyTable(table) {
    const info = setup(table);
    if (!info) return;
    const { order, hidden } = layout(info.key, info.ids);
    const pos = {};
    order.forEach((id, i) => { pos[info.ids.indexOf(id)] = i; });
    const hid = new Set(hidden.map(id => info.ids.indexOf(id)));
    Array.from(table.rows).forEach(row => {
      if (row._colsv !== version) applyRow(row, info.ids, pos, hid);
      row._colsv = version;
    });

    // Keep the column button in the right-most visible header cell
    const head = table.tHead.rows[0];
    const last = Array.from(head.cells).filter(th => !th.classList.contains('col-hidden')).pop();
    let btn = head.querySelector('.col-cfg-btn');
    if (!btn) {
      btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'col-cfg-btn';
      btn.title = _('Columns');
      btn.innerHTML = '<i class="fa fa-table-columns"></i>';
    }
    if (last && btn.parentNode !== last) last.appendChild(btn);
  }

  // ---- Row filter ----
  const queries = {};         // filter key -> query, survives table re-renders
  let focusedFilter = null;   // last focused filter input

  function filterKey(table) {
    const info = setup(table);
    return info ? info.key : `filter:${location.pathname}:${table.tHead.textContent.replace(/\s+/g, ' ').trim()}`;
  }

  function createFilter(table, key) {
    const bar = document.createElement('div');
    bar.className = 'table-filter';
    bar.innerHTML = `<i class="fa fa-magnifying-glass"></i>
      <input type="search" placeholder="${esc(_('Filter'))}" aria-label="${esc(_('Filter table'))}">
      <span class="table-filter-count"></span>`;
    const input = bar.querySelector('input');
    input._key = key;
    input.value = queries[key] || '';
    input.addEventListener('input', () => {
      queries[key] = input.value;
      applyFilter(table);
    });
    input.addEventListener('focus', () => { focusedFilter = input; });
    input.addEventListener('keydown', e => {
      // Escape clears the filter first instead of closing an enclosing modal
      if (e.key === 'Escape' && input.value) {
        e.stopPropagation();
        input.value = queries[key] = '';
        applyFilter(table);
      }
    });
    const wrap = table.parentElement.classList.contains('table-wrap') ? table.parentElement : table;
    // A table re-rendered inside the same wrapper leaves its old box behind it
    const prev = wrap.previousElementSibling;
    if (prev && prev.classList.contains('table-filter')) prev.remove();
    wrap.parentNode.insertBefore(bar, wrap);
    // The table was rebuilt while its filter had focus: carry focus and caret over
    if (focusedFilter && focusedFilter._key === key && !focusedFilter.isConnected) {
      const { selectionStart, selectionEnd } = focusedFilter;
      input.focus();
      input.setSelectionRange(selectionStart, selectionEnd);
    }
    return bar;
  }

  // What a cell says, without the words on its buttons
  function filterText(cell) {
    if (!cell.querySelector('.btn')) return cell.textContent;
    const copy = cell.cloneNode(true);
    copy.querySelectorAll('.btn, [hidden]').forEach(el => el.remove());
    return copy.textContent;
  }

  function applyFilter(table) {
    if (table.hasAttribute('data-no-filter') || !table.tHead || !table.tBodies.length) return;
    if (!table._filter || !table._filter.isConnected) {
      table._filter = createFilter(table, filterKey(table));
    }
    const key = table._filter.querySelector('input')._key;
    const terms = (queries[key] || '').toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0, total = 0;
    Array.from(table.tBodies).forEach(tb => Array.from(tb.rows).forEach(row => {
      // Placeholder rows ("No items", spinners) never match the header and stay visible
      const placeholder = row._ci === false ||
        (row._ci === undefined && row.cells.length === 1 && row.cells[0].colSpan > 1);
      if (placeholder) { row.classList.remove('filter-hidden'); return; }
      const text = Array.from(row.cells).filter(c => !c.classList.contains('col-hidden'))
        .map(filterText).join(' ').toLowerCase();
      const match = terms.every(t => text.includes(t));
      row.classList.toggle('filter-hidden', !match);
      total++;
      if (match) shown++;
    }));
    const count = terms.length ? _('{shown} of {total}', { shown, total }) : '';
    const el = table._filter.querySelector('.table-filter-count');
    if (el.textContent !== count) el.textContent = count;
  }

  // ---- Sorting ----
  // Clicking a header sorts the body rows by that column: ascending,
  // descending, then back to the order the page gave. The choice is kept per
  // browser and re-applied when the table is re-rendered. Rows that don't match
  // the header (expanded details, colspan notes) and rows marked
  // data-sort-child stay under the row before them; <tr data-sort-group="n">
  // sorts by n first (folders before files). A cell's data-sort-value replaces
  // its text. Opt out with <table data-no-sort>; tables with their own
  // <th data-sort> sorting are left alone.
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const SIZE_UNITS = { b: 0, k: 1, m: 2, g: 3, t: 4, p: 5, e: 6 };
  const NUM_RE = /^([-+]?\d[\d,]*(?:\.\d+)?)\s*([A-Za-z%°µ][^\s]*)?$/;
  const DATE_RE = /^\d{1,2}\/\d{1,2}\/\d{2,4}|^[A-Z][a-z]{2,8},? \d|^\d{1,2} [A-Z][a-z]{2}/;
  const EMPTY = new Set(['', '—', '–', '-', 'n/a']);

  function sortInfo(table) {
    if (table._sortInfo !== undefined) return table._sortInfo;
    table._sortInfo = null;
    if (table.hasAttribute('data-no-sort') || !table.tHead || table.querySelector('th[data-sort]')) return null;
    const cols = setup(table);
    if (cols) return (table._sortInfo = { ids: cols.ids, key: `sort:${cols.key.slice(5)}`, mapped: true });
    if (table.tHead.rows.length !== 1) return null;
    const ths = Array.from(table.tHead.rows[0].cells);
    if (!ths.length || ths.some(th => th.colSpan > 1)) return null;
    const ids = [];
    ths.forEach((th, i) => {
      th._ci = i;
      const label = th.textContent.trim();
      ids.push(!label || ids.includes(label) ? `${label}#${i}` : label);
    });
    return (table._sortInfo = { ids, key: `sort:${location.pathname}:${ids.join('|')}`, mapped: false });
  }

  function sortable(th, info) {
    return th._ci !== undefined && !/#\d+$/.test(info.ids[th._ci]) && !th.hasAttribute('data-no-sort');
  }

  function cellOf(row, ci, info) {
    if (info.mapped) return row._ci === true ? Array.from(row.cells).find(c => c._ci === ci) : null;
    return row.cells.length === info.ids.length && Array.from(row.cells).every(c => c.colSpan === 1)
      ? row.cells[ci] : null;
  }

  function cellText(cell) {
    if (cell.dataset.sortValue !== undefined) return cell.dataset.sortValue;
    const field = cell.querySelector('input:not([type=checkbox]):not([type=radio]):not([type=hidden]), select, textarea');
    if (field && !cell.textContent.trim()) return field.value;
    return cell.textContent.replace(/\s+/g, ' ').trim();
  }

  function numValue(t) {
    const m = NUM_RE.exec(t);
    if (!m) return NaN;
    let n = parseFloat(m[1].replace(/,/g, ''));
    const unit = (m[2] || '').toLowerCase().replace(/\/s$/, '');
    // Sizes as fmtBytes and the tools print them: 1.5 GB, 512K, 3 MiB, 10 bytes
    const s = /^([bkmgtpe])(?:i?b|ib|ytes?)?$/.exec(unit);
    if (s && (s[1] !== 'b' || /^b(ytes?)?$/.test(unit))) n *= 1024 ** SIZE_UNITS[s[1]];
    const b = /^([kmgt]?)(?:bit|bps)$/.exec(unit);   // link speeds: 100 Mbit, 1 Gbps
    if (b) n *= 1000 ** (SIZE_UNITS[b[1]] || 0);
    return n;
  }

  function applySort(table) {
    const info = table.tBodies.length && sortInfo(table);
    if (!info) return;
    const head = table.tHead.rows[table.tHead.rows.length - 1];
    Array.from(head.cells).forEach(th => {
      if (sortable(th, info) && !th.classList.contains('sortable')) {
        th.classList.add('sortable');
        th.tabIndex = 0;
      }
    });
    const state = load(info.key);
    const ci = info.ids.indexOf(state.col);
    Array.from(head.cells).forEach(th => {
      const dir = ci >= 0 && th._ci === ci ? (state.dir < 0 ? 'descending' : 'ascending') : null;
      if (dir) th.setAttribute('aria-sort', dir); else th.removeAttribute('aria-sort');
    });

    Array.from(table.tBodies).forEach(tb => {
      const rows = Array.from(tb.rows);
      // Unsorted: remember the page's own order, so turning sorting off can
      // put it back, and leave the rows where the page put them
      if (ci < 0) {
        rows.forEach((r, i) => { r._sortPos = i; });
        tb._sortN = rows.length;
        return;
      }
      // Each sortable row carries the rows that belong to it. Rows added
      // while sorted count as coming after the page's own.
      const groups = [];
      rows.forEach(row => {
        if (row._sortPos === undefined) row._sortPos = tb._sortN = (tb._sortN || 0) + 1;
        const cell = row.hasAttribute('data-sort-child') ? null : cellOf(row, ci, info);
        if (cell || !groups.length) {
          const text = cell ? cellText(cell) : '';
          groups.push({ rows: [row], text, pos: row._sortPos, grp: +(row.dataset.sortGroup || 0),
                        empty: !cell || EMPTY.has(text.toLowerCase()) });
        } else {
          groups[groups.length - 1].rows.push(row);
        }
      });
      if (groups.length < 2) return;
      // Numbers and sizes sort by value, dates by time, the rest as text
      // ("disk2" before "disk10"). Empty cells go last either way.
      const vals = groups.filter(g => !g.empty);
      let num = vals.length && vals.every(g => !isNaN(g.num = numValue(g.text)));
      if (!num) num = vals.length && vals.every(g => DATE_RE.test(g.text) && !isNaN(g.num = Date.parse(g.text.replace(/,/g, ''))));
      const dir = state.dir < 0 ? -1 : 1;
      const cmp = (a, b) => (a.grp - b.grp) || (a.empty - b.empty) ||
        (a.empty ? 0 : dir * (num ? a.num - b.num : collator.compare(a.text, b.text))) || (a.pos - b.pos);
      reorder(tb, groups, cmp);
    });
  }

  function reorder(tb, groups, cmp) {
    const sorted = groups.slice().sort(cmp);
    if (sorted.every((g, i) => g === groups[i])) return;   // no DOM change, so no observer loop
    sorted.forEach(g => g.rows.forEach(r => tb.appendChild(r)));
  }

  function toggleSort(th) {
    const table = th.closest('table');
    const info = table && sortInfo(table);
    if (!info || !sortable(th, info)) return;
    const id = info.ids[th._ci];
    const state = load(info.key);
    if (state.col !== id) save(info.key, { col: id, dir: 1 });
    else if (state.dir > 0) save(info.key, { col: id, dir: -1 });
    else {
      save(info.key, null);
      // Back to the page's order
      Array.from(table.tBodies).forEach(tb => {
        const rows = Array.from(tb.rows);
        rows.forEach(r => { if (r._sortPos === undefined) r._sortPos = Infinity; });
        reorder(tb, rows.map(r => ({ rows: [r], pos: r._sortPos })), (a, b) => a.pos - b.pos);
      });
    }
    applySort(table);
  }

  document.addEventListener('click', e => {
    const th = e.target.closest('thead th.sortable');
    if (!th || e.target.closest('button, a, input, select, label, textarea')) return;
    toggleSort(th);
  });
  document.addEventListener('keydown', e => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('thead th.sortable')) {
      e.preventDefault();
      toggleSort(e.target);
    }
  });

  function applyAll() {
    document.querySelectorAll('table').forEach(t => { applyTable(t); applySort(t); applyFilter(t); });
  }

  function update(key, ids, cfg) {
    const defs = defHidden[key] || [];
    const def = cfg.order.every((id, i) => id === ids[i]) &&
      cfg.hidden.length === defs.length && defs.every(id => cfg.hidden.includes(id));
    save(key, def ? null : {
      order: cfg.order,
      hidden: cfg.hidden.filter(id => !defs.includes(id)),
      shown: defs.filter(id => !cfg.hidden.includes(id)),
    });
    version++;
    applyAll();
    if (pop) renderPop();
    document.dispatchEvent(new CustomEvent('colschange', { detail: { key } }));
  }

  function closePop() {
    if (pop) pop.el.remove();
    pop = null;
  }

  function renderPop() {
    const { el, key, ids } = pop;
    const { order, hidden } = layout(key, ids);
    const label = id => esc(id.replace(/#\d+$/, '') || _('Column {n}', { n: +id.slice(1) + 1 }));
    el.innerHTML = `<div class="col-cfg-title">${esc(_('Columns'))}</div>
      <ul>${order.map((id, i) => `<li draggable="true" data-id="${esc(id)}">
        <i class="fa fa-grip-vertical col-cfg-grip"></i>
        <label><input type="checkbox" ${hidden.includes(id) ? '' : 'checked'}
          ${!hidden.includes(id) && hidden.length === ids.length - 1 ? 'disabled' : ''}> ${label(id)}</label>
        <button type="button" data-move="-1" ${i ? '' : 'disabled'} title="${esc(_('Move up'))}"><i class="fa fa-chevron-up"></i></button>
        <button type="button" data-move="1" ${i < order.length - 1 ? '' : 'disabled'} title="${esc(_('Move down'))}"><i class="fa fa-chevron-down"></i></button>
      </li>`).join('')}</ul>
      <div class="col-cfg-foot"><button type="button" class="btn btn-sm" data-reset>${esc(_('Reset'))}</button></div>`;
  }

  function openPop(btn) {
    const table = btn.closest('table');
    const info = table && setup(table);
    if (!info) return;
    if (pop && pop.btn === btn) { closePop(); return; }
    closePop();
    const el = document.createElement('div');
    el.className = 'col-cfg-pop';
    document.body.appendChild(el);
    pop = { el, btn, key: info.key, ids: info.ids };
    renderPop();
    const r = btn.getBoundingClientRect();
    el.style.top = `${Math.min(r.bottom + 4, window.innerHeight - el.offsetHeight - 8)}px`;
    el.style.left = `${Math.max(8, Math.min(r.right - el.offsetWidth, window.innerWidth - el.offsetWidth - 8))}px`;
    wirePop(el);
  }

  function wirePop(el) {
    const current = () => layout(pop.key, pop.ids);
    el.addEventListener('change', e => {
      const id = e.target.closest('li').dataset.id;
      const cfg = current();
      cfg.hidden = e.target.checked ? cfg.hidden.filter(h => h !== id) : cfg.hidden.concat(id);
      update(pop.key, pop.ids, cfg);
    });
    el.addEventListener('click', e => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.hasAttribute('data-reset')) {
        update(pop.key, pop.ids, { order: pop.ids.slice(), hidden: (defHidden[pop.key] || []).slice() });
        return;
      }
      const cfg = current();
      const i = cfg.order.indexOf(b.closest('li').dataset.id);
      const j = i + +b.dataset.move;
      [cfg.order[i], cfg.order[j]] = [cfg.order[j], cfg.order[i]];
      update(pop.key, pop.ids, cfg);
    });
    let dragId = null;
    el.addEventListener('dragstart', e => {
      const li = e.target.closest('li');
      dragId = li.dataset.id;
      li.classList.add('dragging');
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', dragId);
    });
    el.addEventListener('dragover', e => {
      if (dragId === null) return;
      e.preventDefault();
      const li = e.target.closest('li');
      el.querySelectorAll('li').forEach(x => x.classList.remove('drop-before', 'drop-after'));
      if (li && li.dataset.id !== dragId) {
        const r = li.getBoundingClientRect();
        li.classList.add(e.clientY < r.top + r.height / 2 ? 'drop-before' : 'drop-after');
      }
    });
    el.addEventListener('drop', e => {
      e.preventDefault();
      const li = el.querySelector('.drop-before, .drop-after');
      if (li && dragId !== null) {
        const cfg = current();
        cfg.order = cfg.order.filter(id => id !== dragId);
        const k = cfg.order.indexOf(li.dataset.id) + (li.classList.contains('drop-after') ? 1 : 0);
        cfg.order.splice(k, 0, dragId);
        update(pop.key, pop.ids, cfg);
      }
    });
    el.addEventListener('dragend', () => {
      dragId = null;
      el.querySelectorAll('li').forEach(x => x.classList.remove('dragging', 'drop-before', 'drop-after'));
    });
  }

  document.addEventListener('click', e => {
    const btn = e.target.closest('.col-cfg-btn');
    if (btn) { e.stopPropagation(); openPop(btn); return; }
    // composedPath: the clicked control may already have been re-rendered away
    if (pop && !e.composedPath().includes(pop.el)) closePop();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closePop(); });
  window.addEventListener('resize', closePop);
  document.addEventListener('scroll', e => { if (pop && !pop.el.contains(e.target)) closePop(); }, true);

  // Tables are often rebuilt via innerHTML; re-apply before the next paint
  let queued = false;
  new MutationObserver(() => {
    if (queued) return;
    queued = true;
    queueMicrotask(() => { queued = false; applyAll(); });
  }).observe(document.documentElement, { childList: true, subtree: true });
  document.addEventListener('DOMContentLoaded', applyAll);
  applyAll();

  return { apply: applyAll };
})();
