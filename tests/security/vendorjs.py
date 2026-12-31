#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Known vulnerabilities in the JavaScript libraries kept in static/vendor.

They are copied files, not npm installs, so no lockfile names them: vendor.json
does, and this asks OSV (api.osv.dev) about each. A folder in static/vendor
missing from vendor.json, or a file whose own version string disagrees with
it, is an error, so the list can't quietly go stale.

Usage: vendorjs.py REPO OUT.json
"""
import json
import os
import re
import sys
import urllib.request

OSV = "https://api.osv.dev/v1"
# Version strings the libraries carry in their own files
EMBEDDED = [
    re.compile(r'\bversion\s*[:=]\s*"(\d+\.\d+\.\d+)"'),
    re.compile(r"Socket\.IO v(\d+\.\d+\.\d+)"),
]


def post(path, body):
    req = urllib.request.Request(f"{OSV}/{path}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def get(path):
    with urllib.request.urlopen(f"{OSV}/{path}", timeout=60) as r:
        return json.load(r)


def severity(vuln):
    sev = (vuln.get("database_specific") or {}).get("severity")
    return (sev or "UNKNOWN").upper()


def main(repo, out):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor.json")) as f:
        libs = json.load(f)["libraries"]
    errors = []
    vendor = os.path.join(repo, "static/vendor")
    listed = {os.path.normpath(lib["path"]) for lib in libs}
    for name in sorted(os.listdir(vendor)):
        if os.path.normpath(f"static/vendor/{name}") not in listed:
            errors.append(f"static/vendor/{name} is not in tests/security/vendor.json")
    for lib in libs:
        path = os.path.join(repo, lib["path"])
        if not os.path.isdir(path):
            errors.append(f"{lib['path']} (vendor.json) doesn't exist")
            continue
        for root, _, files in os.walk(path):
            for fn in files:
                if not fn.endswith(".js") or "/mode" in root:
                    continue
                with open(os.path.join(root, fn), errors="replace") as f:
                    head = f.read(200_000)
                for rx in EMBEDDED:
                    for v in set(rx.findall(head)):
                        if v != lib["version"]:
                            errors.append(f"{os.path.relpath(os.path.join(root, fn), repo)} says version {v},"
                                          f" vendor.json says {lib['version']}")

    # OSV lists a library's advisories under its own name only, so the packages
    # built into its file are asked about too
    libs = [p for lib in libs for p in
            [lib] + [{**b, "path": lib["path"]} for b in lib.get("bundles", [])]]
    queries = [{"package": {"ecosystem": "npm", "name": lib["package"]}, "version": lib["version"]}
               for lib in libs]
    results = post("querybatch", {"queries": queries})["results"]
    findings = []
    for lib, res in zip(libs, results):
        for v in res.get("vulns") or []:
            full = get(f"vulns/{v['id']}")
            findings.append({
                "package": lib["package"], "version": lib["version"], "path": lib["path"],
                "id": v["id"], "aliases": full.get("aliases", []),
                "summary": full.get("summary") or (full.get("details") or "")[:200],
                "severity": severity(full),
            })
    with open(out, "w") as f:
        json.dump({"findings": findings, "errors": errors}, f, indent=1)
    for e in errors:
        print(f"vendorjs: {e}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
