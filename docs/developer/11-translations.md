# 11. Translations

ThothNAS's text can be translated. The work runs on Python's own `gettext`
and Jinja's i18n extension (`i18n.py`), so the package needs nothing more.
GNU gettext's tools (`apt install gettext`) are needed only to extract text
and to build the package.

Every page of the web UI is marked: `base.html`, the login page, everything in
`main.js`, each section's template and script, and the replies its module sends
the browser (errors, statuses, the names and descriptions of features,
notification events and channel kinds). `modules/iperf3.py` and its template are
the small example to follow. A new section is marked from the start (see
[Converting a section](#converting-a-section)), and a new page goes into
`CONVERTED` in `tests/test_i18n.py`.

Some text stays English on purpose: logs, task output and task titles kept in
the server, notification texts (they go to people and channels that have no
language of their own), terminal output, what the Errors page copies for a bug
report, the refusals one ThothNAS system sends another (Systems), the reasons a
feature can't be installed, and the user guide's own content (the guide page
around it is translated).

German (`translations/de`) covers all of that. It uses the formal *Sie*, and
the sidebar names that are products (Samba, ZFS, WireGuard...) stay as they are.

## How a page gets its language

`i18n.locale()` chooses once per request, in this order:

1. the user's own choice, Settings › Account › Appearance › Language (the
   `language` pref in `prefs.py`)
2. the `language` cookie, a copy of that pref that `modules/settings.py`
   keeps for the login page, where nobody is signed in yet
3. the browser's `Accept-Language`, if ThothNAS has that language
4. English

Outside a request (cron jobs, notifications, the task runner) it is always
English. A page run from another system (`modules/systems.py`) gets the
browser's `Accept-Language`, which is passed on, and the user's prefs on
that system.

## Two catalogs

| Domain     | Holds                                                     | Used by                                    |
|------------|-----------------------------------------------------------|--------------------------------------------|
| `messages` | Python strings, and the text of templates outside scripts | the server, while it renders and replies   |
| `js`       | `static/js/*.js`, and the `<script>` blocks of templates  | the browser                                |

The browser gets the `js` catalog as `/i18n/<lang>.js?v=<hash>`, loaded
before `main.js` and kept by the browser until it changes. English loads
nothing: `_()` in `main.js` returns its text unchanged.

## Marking text

**Python**, in a request:

```python
from i18n import gettext as _, ngettext, N_

return jsonify({"error": _("no such test")}), 404
raise ValueError(_("port %(port)s is in use", port=port))
ngettext("%(num)d disk", "%(num)d disks", n)
```

`N_()` marks text without translating it. Use it for constants and for
messages the code also logs or compares, and pass the value through `_()`
where it is shown. `auth.LOGIN_FAILED` is marked this way, and the login page
translates it:

```python
LOGIN_FAILED = N_("The user name or password is wrong, ...")
...
error = _(error)  # where it is shown
```

A function that assigns `_` (`for _, x in ...`, `_, out = ...`) can't call
`_()`, because Python then treats `_` as a local variable.
`tests/test_i18n.py` looks for this.

**Templates**:

```jinja
<span class="card-title">{{ _("Saved tests") }}</span>
{{ _("Run an iperf3 server on port %(port)s", port=5201) }}
{{ ngettext("%(num)d running", "%(num)d running", count) }}
<p>{% trans trimmed user=name %}Signing in as <strong>{{ user }}</strong>.
   Open your authenticator app...{% endtrans %}</p>
```

Values are escaped and the text is not, so a translation may hold markup.
Jinja %-formats every string, even one without values, so in `_()` write a
literal `%` as `%%`; `tool.py extract` refuses a lone one. Inside
`{% trans %}` write a plain `%`: Jinja doubles it there itself (the
catalog shows it as `%%`, and so must the translation).

**JavaScript**, in `static/js` and inside templates' `<script>` blocks:

```js
showToast(_('Copied to clipboard'), 'success');
await confirmDialog({ ask: _('Delete the test to {server}?', { server: j.server }), confirm: _('Delete'), danger: true });
_n('{n} task running', '{n} tasks running', count);   // {n} is the count
```

`_()` returns text, so pass it through `esc()` when building HTML. Use `_()`
in a template's script, not `{{ _() }}`: the extractor reads script blocks
as JavaScript.

### Rules for the text

- Mark whole sentences, with named placeholders. Never join translated
  pieces (`_('Failed') + ' (exit ' + rc + ')'`). Word order differs between
  languages: write `_('Failed (exit {rc})', { rc })`.
- Use `ngettext` / `_n` for counts. Many languages have more than two forms.
- Names that are never translated (Btrfs, Samba, WireGuard, the host name, a
  user's name) go in an element with `translate="no"`. That also keeps
  browsers' built-in translators off them, and the page check skips them.
- Don't translate what people paste into bug reports or search for: logs, task
  output, the error log, Config changes' commit messages, command output, and
  `tn-firstaid`. Task titles set on the server (`start_task("iperf3 server",
  ...)`) stay English for now. The title the page passes to `followTask` is
  translated.

## Languages

```sh
translations/tool.py init de Deutsch    # starts translations/de/LC_MESSAGES/{messages,js}.po
translations/tool.py update             # new text into every .po (run after changes)
translations/tool.py compile            # .mo files, so a checkout running here uses them
translations/tool.py check              # msgfmt's checks, and placeholders that match
```

The name passed to `init` is what the Settings menu shows, in the language
itself (the `X-Language-Name` header of `messages.po`). `.po` files are kept
in git. The `.pot` and `.mo` files are made again whenever needed and are
ignored. `build-deb.sh` compiles every language into the package, so a
machine that builds the package needs `msgfmt` (`apt install gettext`).

A language translated by machine and not yet checked by a person has
`X-Machine-Translation: yes` in its `messages.po` header. The Settings menu
says so next to its name, and it is used only when someone chooses it, never
because the browser asks for it: machine translation of short labels out of
context goes badly wrong ("Pool" as a swimming pool, "Shares" as stock). Once
someone who speaks the language has checked it, delete that header line from
both `.po` files.

After a new machine translation run, `translations/glossary/apply.py` puts
back the most visible short labels (the sidebar, buttons and column headers),
translated with their meaning in ThothNAS in mind, along with the few sentences
that use such a word (a network bond, not a loan), and keeps product names
such as Btrfs and rsync untranslated. The strings are in its `strings.json`,
one `<lang>.txt` per language.

## The pseudo-language

*Translation check* (`en-XA`), the last entry in the Language menu, shows
every marked string as `⟦Ŝàṽéđ⟧`, in both the Python and the JavaScript
catalogs. Any plain text left on a page was missed. Set it in Settings, or
send `Cookie: language=en-XA`.

## Converting a section

1. In the module, use `_()` for the messages it returns, and `N_()` for
   constants that are shown.
2. In the template, use `{{ _() }}` for the HTML text, `_()` for the strings
   in its script, and `translate="no"` for names.
3. Add the page to `CONVERTED` in `tests/test_i18n.py`. That test renders it
   in the pseudo-language and fails on any visible text or `title`,
   `placeholder`, `aria-label` or `alt` that isn't marked. Text the script
   adds later isn't checked, so open the page with *Translation check*.
4. Run `tests/run-unit.sh i18n <section>` and `translations/tool.py check`.

On a running server, the end-to-end test's `i18n` section (read tier, so in
every VM run) opens every page the sidebar links to in German. It fails on
an error, and on a page whose title and content come out the same as in
English. A page with nothing to translate goes in `SAME_IN_GERMAN` in
`tests/test_thothnas.py`. The section also fetches the browser's catalog and
checks that the login page's refusal comes back in German. It is skipped
when the login's own language is set to another in Settings, because that
wins over the cookie the test sends.

A `Feature`'s texts (`description`, `install_note`, `lives_on`, `host_only`,
`section`, and `name` unless it is a product's name) are marked with `N_()`
where it is registered, and shown through `feature.text("description")` and
the like. A placeholder in one of them is written `%(name)s` with its value in
`text_vars`. Reasons returned by `in_use`, `unavailable` and `update_reason`
are still English: some are kept for a while and shared between requests.

Pages must not look for words in an error message: in another language
they aren't there. A feature that isn't installed answers 409 with a
`feature` key, so test `e.data?.feature`. The help panel sends the open
tab's name, which `i18n.english()` turns back into the guide's English
heading.

`modules/iperf3.py` and `templates/iperf3/index.html` show all of it in a
small section.
