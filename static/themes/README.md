# ThothNAS themes

A theme is a single CSS file. Each user picks one in Settings > Appearance,
where it is saved to their account. Light/dark is a separate choice, so each
theme supplies both variants. Fonts are chosen separately in the same place; a font choice overrides
the `--font-sans` / `--font-mono` a theme sets. See `../fonts/README.md`.

## Adding a theme

The easiest way is Settings › Themes, which edits these files for you with a
live preview, and imports and downloads them. By hand:

1. Copy `classic.css` (or start empty) to `/etc/thothnas/themes/<id>.css`.
   `<id>` is lower case letters, digits, `-` or `_`, e.g. `nord.css`.
   Files there survive package upgrades, and one with the same name as a
   built-in theme replaces it.
2. Give it a display name in its opening comment:

   ```css
   /* ThothNAS theme
      name: Nord */
   ```

   Without one, the file name is used (`nord` → "Nord").
3. Reload the page. The theme appears in the selector; no restart needed.

## What to put in it

The file loads after `main.css`, so it only needs what it changes:

```css
:root {                 /* light mode */
  --accent: #5e81ac;
  --accent-ink: #ffffff;
  --bg: #eceff4;
}
[data-theme="dark"] {   /* dark mode */
  --bg: #2e3440;
  --surface: #3b4252;
}
```

Tokens (all defined in `static/css/main.css`):

| Token | Used for |
|---|---|
| `--font-sans`, `--font-mono` | UI text; numbers, paths, output |
| `--accent`, `--accent-dark`, `--accent-light` | primary buttons, active nav/tab, meters |
| `--accent-text` | accent colored text (must be readable on `--surface`) |
| `--accent-ink` | text on an `--accent` fill |
| `--accent-soft` | focus rings, drop highlights |
| `--live`, `--live-glow` | running/mounted indicators |
| `--sidebar-*` | sidebar colors and width |
| `--bg`, `--surface`, `--surface2` | page, cards, table headers/hover |
| `--border`, `--border-strong` | dividers; inputs and buttons |
| `--text`, `--text-muted` | body and secondary text |
| `--danger`, `--success`, `--warning`, `--info` | status colors |
| `--meter-empty` | unfilled part of usage bars |
| `--output-bg`, `--output-text` | command output boxes |
| `--hl-*` | syntax colors in output boxes (JSON, YAML, logs) |
| `--radius`, `--shadow`, `--shadow-lg` | corners, card and dialog shadows |

Component rules can follow the tokens when a theme changes shape as well as
color. `classic.css` does this to bring back pill badges and rounded bars.
