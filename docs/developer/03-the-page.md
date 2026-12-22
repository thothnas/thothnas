# 3. The page

Every section's page is a Jinja template in `templates/<name>/` that extends
`base.html`, plus plain JavaScript in the page and the shared helpers in
`static/js/main.js`. There is no build step and no framework: a page loads
its state from one JSON route and draws it.

## The template

Create `templates/example/index.html`. It extends `base.html` and fills the
`title`, `page_title`, `content` and `scripts` blocks (and `head` for page-only CSS).
The `title` block is just the page name: `base.html` adds the hostname and
"ThothNAS" as the user chose in Settings › Appearance.

```html
{% extends "base.html" %}
{% block title %}Example{% endblock %}
{% block page_title %}Example{% endblock %}

{% block content %}
<section class="card">
  <div class="card-header"><span class="card-title">Service</span><span id="status"></span></div>
  <div class="card-body">
    <label class="flex items-center gap-2" style="cursor:pointer">
      <input type="checkbox" id="s-enabled" onchange="saveSettings()"> Turn on Example</label>
  </div>
</section>

<section class="card mt-4">
  <div class="card-header"><span class="card-title">Items</span>
    <button class="btn btn-sm btn-primary" onclick="editItem(null)"><i class="fa fa-plus"></i> Add</button></div>
  <div class="table-wrap"><table>
    <thead><tr><th>Name</th><th>Schedule</th><th>Last result</th><th></th></tr></thead>
    <tbody id="items"></tbody></table></div>
</section>

<!-- Needed by followTask/runTask -->
<div class="modal-backdrop" id="output-modal">
  <div class="modal" style="max-width:760px">
    <div class="modal-header"><span class="modal-title" id="output-title">Output</span>
      <button class="modal-close" onclick="closeModal('output-modal')">&times;</button></div>
    <div class="modal-body"><div class="output-box" id="output-box" style="max-height:480px;overflow:auto;white-space:pre-wrap"></div></div>
  </div>
</div>
{% endblock %}

{% block scripts %}
<script>
async function load() {
  let st;
  try { st = await get('/example/api/state'); } catch (e) { showToast(e.message, 'error'); return; }
  document.getElementById('s-enabled').checked = st.settings.enabled === '1';
  document.getElementById('status').innerHTML = statusBadge(st.active);
  // ... fill #items; put user text in with textContent or esc()
}

async function saveSettings() {
  try {
    const r = await put('/example/api/settings', { enabled: document.getElementById('s-enabled').checked });
    followTask(r.task, 'Example service', load);
  } catch (e) { showToast(e.message, 'error'); }
}

load();
</script>
{% endblock %}
```

## The helpers in main.js

`static/js/main.js` is loaded on every page:

| Helper | What it does |
|---|---|
| `get(url)`, `post(url, body)`, `put(url, body)`, `del(url)` | JSON requests. They throw `Error(message)` from `{"error": ...}` responses. |
| `showToast(msg, type)` | `type` is `info`, `success` or `error`. Error toasts stay longer and have copy and close buttons. |
| `tryToast(fn)` | Runs `fn` (it may be async) and shows any error it throws as an error toast. |
| `poll(fn, ms)` | Runs `fn` every `ms` while the page is visible. A hidden tab doesn't poll, and the page refreshes as soon as it's shown again. Use it instead of `setInterval` for refreshing data. It returns a function that stops the polling. |
| `readForm(prefix, keys)`, `fillForm(prefix, values)` | Read or set the fields whose ids are `prefix + key`. A checkbox gives or takes a boolean, any other field its value. |
| `loadLogInto(url, box)` | Puts the `log` from `url` into a log box (default `#log-box`), highlighted, and scrolls to its end. |
| `openModal(id)`, `closeModal(id)` | Show or hide a `.modal-backdrop`. |
| `await confirmDialog(opts)`, `await promptDialog(opts)` | Ask before anything destructive, or for something to fill in (below). Never the browser's `confirm()` and `prompt()`. |
| `actionMenu(btn, items)` | A menu under a button. Items are `{ icon, label, danger, run }`. |
| `rowMore(html)` | The "⋯" at the end of a table row. `html` holds the row's other buttons and links, and a `<select>` whose options are listed too (class `danger` for red). |
| `fieldsSaved(el)` | What's in the fields of `el` is saved (below). |
| `runTask(url, body, title, onDone)` | POST, then follow the returned task in `#output-modal`. |
| `followTask(taskId, title, onDone)` | Follow a task you already started (e.g. from `put`). |
| `esc(s)`, `jsq(s)` | Escape text for HTML, or for a JS string in an attribute. |
| `statusBadge(ok)`, `progressBar(pct)`, `fmtBytes(n)` | Small display helpers. |
| `pickPath(opts)`, `data-pick="dir"`/`"file"` on an input | Server-side file and folder chooser. `data-pick-join=":"` adds to a list instead. |
| `pickAccount(opts)`, `data-account` on an input | Users and groups chooser (below). |
| `data-genpass` on a password input | Show and random-password buttons (below). |
| `openHelp()` | The help panel; the `?` in the top bar calls it. |
| `copyText(text)`, `initTabs(container)` | Clipboard and tabbed cards. |
| `lineChart(el, opts)` | Time-series line chart from `static/js/charts.js` (load it in the page's `scripts` block); see the comment at its top. Series colors are `--series-1`/`--series-2`. |
| Tables | A table with a one-row `<thead>` gets a filter box and a column chooser by itself. `<th data-col-default="hidden">` makes a column the user has to turn on; a `colschange` event on `document` says the layout changed. Clicking a heading sorts the rows (numbers, sizes and dates by value); rows that don't match the header stay under the row before them, as do `<tr data-sort-child>`, `<tr data-sort-group="n">` sorts by `n` first, a cell's `data-sort-value` replaces its text, and `<table data-no-sort>` turns it off. |

Static files are linked with `url_for('static', filename=...)`, which adds a
fingerprint of the file's content (`main.js?v=…`). Browsers keep a
fingerprinted file for good and fetch it again as soon as it changes, so an
update never needs a forced reload. Never hard-code a `/static/` address.

Anything from the user or the system goes into the page with `textContent` or
`esc()`, never straight into `innerHTML`.

The `data-` attributes are picked up when the page loads. An input a page adds
later gets its button from `attachPathPicker(input)`,
`attachAccountPicker(input)` or `attachPasswordTools(input)`.

### Asking first

```js
if (!await confirmDialog({
  ask: _('Delete VM {name}? Its disk is deleted too.', { name }), confirm: _('Delete'), danger: true,
})) return;

const name = await promptDialog({ ask: _('New name for {name}:', { name: d.name }), value: d.name, confirm: _('Rename') });
if (name === null) return;
```

- `ask` is one text: the question becomes the title and the rest the message. When
  the text doesn't start with its question, give a `title` as well.
- The button says what it does ("Delete"), never "OK" or "Yes". Cancel, Escape
  and a click outside always do nothing at all.
- When there are two ways to do it, give each a button with
  `buttons: [{ value, label, danger }]`, rather than asking twice. Extra choices
  go in `fields` as checkboxes.
- `fields` also takes text, numbers, passwords and lists (see the comment above
  `confirmDialog`). When there is a fixed set of answers, use a list.
- `danger: true` is for what destroys something. It makes the button red and gives
  Cancel the focus. What can be undone (unmount, stop) isn't red.
- `type: device` makes people type a name first. Keep it for what can't be undone
  and hits a whole disk or repository, and say in `message` what is on it.
- Don't forget `await`: a promise counts as yes. `tests/test_dialogs.py` checks it.

### Unsaved changes

A click outside a dialog or Escape closes it, and `main.js` asks first when a
field in it was changed and not saved. Pages do nothing for this, except:

- A dialog that saves and stays open calls `fieldsSaved(el)` after saving, with the
  dialog or the part of it that was saved. `runTask` does it by itself.
- Fields that apply at once, or only filter a list, get `data-no-guard`, on the
  field or anything around it. `type="search"` fields never count.
- Code that changes a field for the user, as the choosers do, calls
  `noteEdited(input)`.

A settings form on the page itself gets the same: put `data-save` on its Save
button. The fields in the same `.card-body` then show "Unsaved changes" beside the
button, and leaving the page asks first. A request the button sends counts as
saving. A form of several cards needs `data-guard` on the element around them all.

### Errors

`showToast(e.message, 'error')` is all a page does. After a click in a dialog the
message is shown in that dialog, and after a `data-save` button beside it, until
something there is changed or clicked. Otherwise it is a toast.

### Buttons in a row

Show the one or two actions people use every day as buttons with words, and put the
others in `rowMore(...)`, the red ones last. A row with two or three actions shows them
all. A button with only an icon needs a `title`.

### Users and groups

Any field that takes the names of users or groups on this system gets a
chooser button, so nobody has to remember or type them:

```html
<input class="form-control" id="u-groups" data-account="groups">
<input class="form-control" id="h-users_rw" data-account="users+groups" data-account-prefix="@" data-account-sep=", ">
```

| `data-account` | Picks |
|---|---|
| `user`, `group` | one name; the dialog closes on a click |
| `users`, `groups` | several, ticked, joined by `data-account-sep` (default `,`) |
| `users+groups` | several of both; groups are written with `data-account-prefix` (Samba's `@group`) |

Names already in the field come up ticked, and names it doesn't know are
kept. System accounts (IDs below 1000, `nobody` and `nogroup`) are hidden
unless ticked or shown. The list comes from `GET /users/api/accounts`. The
server still checks every name: the chooser is a convenience, not validation.

### New passwords

`data-genpass` on a password input adds an eye button that shows what was
typed and a dice button that makes a random password, such as
`Kq7w-RmZ3-pX9d-4tHn` (16 letters and digits, about 93 bits, no characters
that look alike and no symbols, so it's safe in any config file). A made-up
password is useless unless someone can see it, so it is shown and copied to
the clipboard. `data-genpass-confirm="<id>"` fills the "Again" field too.
Opening a modal hides its passwords again.

Use it where ThothNAS sets a password for a person or a client (users, Samba,
rsync, share links). Leave it off encryption passphrases (LUKS, ZFS, backups),
where a forgotten random passphrase loses data for good.

### Help

The `?` in the top bar opens the page's part of the user guide in a side
panel. `base.html` puts the blueprint in `<body data-help-page>`, and the
panel asks `/guide/api/help` for it, with the name of the open tab, so a page
with tabs gets the part about the tab when the guide has one. A page needs
nothing more than its entry in `HELP` (see [The user guide and
help](07-user-guide.md)).

## Through another system

A page may be shown through another ThothNAS (System › Systems), under
`/systems/<id>/` on that server. Addresses from `url_for`, `get`/`post`/...,
`fetch`, `XMLHttpRequest`, `window.open` and `<a href>` get that prefix by
themselves. Anything else that takes an address (`location.href = ...`,
`img.src`, an `<a>` that isn't in the page when it's clicked) goes through
`tnUrl(url)`. Something the browser must reach on the system itself, such as
a port of its own, uses `nodeOrigin(port)` instead of `location.hostname`.

## Styling and text

Use the existing CSS classes (`card`, `card-header`, `grid-2`, `form-group`,
`form-control`, `btn btn-primary|secondary|danger`, `badge`, `table-wrap`,
`text-muted`, `font-mono`, `flex gap-2`, `mt-4`, ...) rather than adding new
styles. Copy the markup from a similar page.

Write UI text for a home NAS owner. Say what something does ("Other machines can
then measure their speed to this one"), not how it's built.
