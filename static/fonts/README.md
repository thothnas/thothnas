# ThothNAS fonts

Each user picks fonts in Settings > Appearance, on their own or with any
theme; the choice is saved to their account. There are two choices: **Interface font** for all UI
text, and **Code font** for numbers, paths, command output and the terminal.
"System" uses the operating system's own font and is the default.

Each font is a folder holding the font files, their license and a `font.css`.
All bundled fonts use the SIL Open Font License 1.1 (`OFL.txt` in each folder)
and include the Latin character set only. Other scripts fall back to the
system font.

## Adding a font

1. Create `/etc/thothnas/fonts/<id>/`. `<id>` is lower case letters, digits,
   `-` or `_`. Folders there survive package upgrades, and one with the same
   id as a built-in font replaces it.
2. Put the `.woff2` files in it, plus the font's license.
3. Add a `font.css` that names the font, says which menu it belongs in, and
   sets the matching token:

   ```css
   /* ThothNAS font
      name: Lexend
      kind: sans */
   @font-face { font-family: "Lexend"; font-weight: 400; src: url("lexend-400.woff2") format("woff2"); }
   @font-face { font-family: "Lexend"; font-weight: 600; src: url("lexend-600.woff2") format("woff2"); }
   :root { --font-sans: "Lexend", system-ui, sans-serif; }
   ```

   `kind: sans` lists it under Interface font and sets `--font-sans`.
   `kind: mono` lists it under Code font and sets `--font-mono`. Paths in
   `url()` are relative to the folder. The interface uses weights 400, 500,
   600 and 700; missing weights fall back to the nearest one you provide.
4. Reload the page. No restart needed.
