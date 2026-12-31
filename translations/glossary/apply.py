#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
#
# SPDX-License-Identifier: GPL-3.0-only
"""Put the glossary's short labels into the machine-translated catalogs.

Machine translation gets short labels wrong out of context ("Pool" as a
swimming pool, "Bond" as a loan), so the most visible ones are kept here per
language and put back after a new machine run, with the few sentences that use
such a word so they call it the same:

  translations/glossary/apply.py            every language with a <lang>.txt
  translations/glossary/apply.py fr ja      only those

<lang>.txt has one "N|translation" line per string in strings.json's
"translate" list, in order; "keep" names are never translated. Needs polib
and GNU gettext's msgcat."""

import glob
import json
import os
import subprocess
import sys

import polib

HERE = os.path.dirname(os.path.abspath(__file__))
TRANSLATIONS = os.path.dirname(HERE)


def load(path, want):
    table = {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.strip():
            n, _, text = line.partition("|")
            table[int(n)] = text.strip()
    missing = [i for i in range(len(want)) if not table.get(i)]
    extra = [i for i in table if i >= len(want)]
    if missing or extra:
        sys.exit(f"{os.path.basename(path)}: missing {missing[:10]} extra {extra[:10]}")
    for i, src in enumerate(want):
        for end in (" *", "…", "..."):
            if src.endswith(end) and not table[i].endswith(end):
                sys.exit(f"{os.path.basename(path)} {i} {src!r}: lost {end!r} in {table[i]!r}")
    return table


def main(only):
    strings = json.load(open(os.path.join(HERE, "strings.json"), encoding="utf-8"))
    want = strings["translate"]
    total = 0
    for path in sorted(glob.glob(os.path.join(HERE, "*.txt"))):
        lang = os.path.basename(path)[:-4]
        if only and lang not in only:
            continue
        table = load(path, want)
        mapping = {src: table[i] for i, src in enumerate(want)}
        mapping.update({name: name for name in strings["keep"]})
        changed = 0
        for domain in ("messages", "js"):
            po_path = os.path.join(TRANSLATIONS, lang, "LC_MESSAGES", f"{domain}.po")
            po = polib.pofile(po_path, wrapwidth=0)
            for e in po:
                if e.obsolete or e.msgid_plural or e.msgid not in mapping:
                    continue
                if e.msgstr != mapping[e.msgid] or "fuzzy" in e.flags:
                    e.msgstr = mapping[e.msgid]
                    if "fuzzy" in e.flags:
                        e.flags.remove("fuzzy")
                    e.previous_msgid = None
                    changed += 1
            po.save(po_path)
            # polib wraps references unlike gettext's tools; msgcat puts them back
            subprocess.run(["msgcat", "--no-wrap", "-o", po_path + ".tmp", po_path], check=True)
            os.replace(po_path + ".tmp", po_path)
        total += changed
        print(f"{lang}: {changed} changed")
    print("total", total)


if __name__ == "__main__":
    main(sys.argv[1:])
