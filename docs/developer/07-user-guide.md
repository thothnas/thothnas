# 7. The user guide and help

The user guide (`docs/user-guide/`) is for the NAS owner: one chapter per
area, plain language, screenshots from an example home NAS. The same Markdown
is read on GitHub, in the web interface, and as a PDF.

## In the web interface

`modules/guide.py` serves it, reading the Markdown from disk on each request
(parsed files are cached by modification time):

| Address | What |
|---|---|
| `/guide/` | `README.md`, the introduction, with the chapters on the left |
| `/guide/<chapter>` | A chapter, such as `/guide/02-storage`, with its sections listed and links to the next and previous chapters |
| `/guide/images/<file>` | The screenshots |
| `/guide/api/search?q=` | Sections with every word searched for, best first |
| `/guide/api/help?page=&tab=` | One page's section, for the help panel |

Rendering uses python-markdown (`python3-markdown`, a dependency of the
package) with the same extensions as the PDF. Heading anchors are GitHub's,
so `[Features](01-getting-started.md#features-add-only-what-you-need)` works
everywhere; links to `.md` files and `images/` are rewritten to the guide's
addresses. Two adjustments happen on the way:

- List items are indented the GitHub way (three spaces under `1.`);
  python-markdown wants four, so continuation lines are re-indented before
  rendering. Without it, a picture between two steps ends the list and the
  numbers start again at 1.
- `> **Tip:**` and `> **Careful:**` notes get the classes `guide-tip` and
  `guide-careful`.

The package ships the chapters and `images/` under
`/opt/thothnas/docs/user-guide/`, not `tools/` or the PDF. The guide's PDF
button links to the copy on the website (`PDF_URL` in `modules/guide.py`),
which `publish.sh` puts there; leaving it out keeps a second copy of every
screenshot out of the package.

## Help for each page

The `?` in the top bar opens the page's section in a side panel. `HELP` in
`modules/guide.py` maps each page's blueprint to `"<chapter>#<anchor>"`:

```python
"zfs": "02-storage#zfs",
"scripts": "06-automation",          # the whole chapter
```

The panel shows that heading down to the next one at its level or above. It
also sends the name of the open tab: when a heading inside the section has
the tab's name (`### Datasets` for the ZFS page's Datasets tab), the panel
shows that part instead. So give a page with tabs a `###` per tab, named as
the tab is.

A page missing from `HELP` gets the introduction.

## Writing for the guide

- Write for a home NAS owner: what the page is for, then the steps, then
  what to watch out for. Name buttons and fields as the page does, in bold.
- Menu paths use `›`: *Sharing › Samba*.
- `> **Tip:**` for good habits and shortcuts, `> **Careful:**` for what can
  lose data or lock someone out.
- Inside a numbered step, indent pictures and further paragraphs by three
  spaces and leave a blank line around them, or the list breaks.
- Pictures are `images/<page>.png`, `images/<page>-<tab>.png` or
  `images/dlg-<name>.png`, taken by `docs/user-guide/tools/shots.py`.

## Screenshots and the PDF

`docs/user-guide/tools/README.md` has the steps. In short: a guide VM with
an example setup, `shots.py` shooting every page, tab and dialog listed in
`SHOTS`, and `build-pdf.py` joining the chapters into the PDF. Only images a
chapter refers to are kept, so add the reference, then take the shots.

## Tests

`python3 tests/test_guide.py` (no root) checks:

- every sidebar page has a `HELP` entry, and every entry's heading exists;
- every link between chapters leads to a chapter and heading that exist, and
  every picture is there;
- the pages, the help panel (including a tab), search, and that images and
  chapters can't be read from outside the guide.

Run it after renaming a heading: anchors come from the heading text, so a
renamed heading breaks links and help entries until they're updated.
