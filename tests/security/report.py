#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Sums up a security scan and compares it with tests/security/baseline.json.

Every scanner's findings are brought to one form with a key that survives
unrelated edits: for code, the tool, rule, file and the text of the flagged
line (not its number, which moves); for packages, the package and the
advisory. Findings whose key is in the baseline were looked at and accepted;
any other is new, and makes the scan fail.

Usage: report.py RESULTS_DIR REPO [--update-baseline] [--only TOOL,TOOL]
"""
import collections
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASELINE = os.path.join(HERE, "baseline.json")
# Each scanner's output file, in the order the report lists them
TOOLS = ["gitleaks", "bandit", "semgrep", "shellcheck", "ansible-lint", "trivy", "vendorjs"]


class Finding:
    def __init__(self, tool, rule, file, line, message, severity, key=None):
        self.tool, self.rule, self.file, self.line = tool, rule, file, line
        self.message = " ".join(str(message).split())[:300]
        self.severity = str(severity or "").lower()
        self.key = key

    @property
    def where(self):
        return f"{self.file}:{self.line}" if self.line else self.file


def relpath(path):
    for prefix in ("/src/", "./"):
        if path.startswith(prefix):
            path = path[len(prefix):]
    return path


def load(results, tool):
    path = os.path.join(results, f"{tool}.json")
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path) as f:
        return json.load(f)


def parse(tool, data, warnings, results):
    out = []
    if tool == "gitleaks":
        for r in data or []:
            # Fingerprint is commit:file:rule:line, fixed for that commit;
            # the secret itself was redacted by --redact
            out.append(Finding(tool, r["RuleID"], r["File"], r.get("StartLine"),
                               f"{r.get('Description', '')} (commit {r.get('Commit', '')[:10]})",
                               "high", key=f"gitleaks|{r['Fingerprint']}"))
    elif tool == "bandit":
        for r in data.get("results", []):
            out.append(Finding(tool, f"{r['test_id']} {r['test_name']}", relpath(r["filename"]),
                               r["line_number"], r["issue_text"],
                               f"{r['issue_severity']}/{r['issue_confidence']} confidence"))
        warnings += [f"bandit: {e.get('filename')}: {e.get('reason')}" for e in data.get("errors", [])]
    elif tool == "semgrep":
        for r in data.get("results", []):
            out.append(Finding(tool, r["check_id"], relpath(r["path"]), r["start"]["line"],
                               r["extra"].get("message", ""), r["extra"].get("severity")))
        # Jinja templates parse only in part as HTML; that is expected
        errs = data.get("errors", [])
        partial = sum(1 for e in errs if "PartialParsing" in str(e.get("type")))
        if partial:
            warnings.append(f"semgrep: {partial} file(s) only partly parsed (Jinja templates read as HTML)")
        warnings += [f"semgrep: {e.get('type')}: {e.get('message', '')[:200]}" for e in errs
                     if "PartialParsing" not in str(e.get("type"))]
    elif tool == "shellcheck":
        for r in data.get("comments", []):
            out.append(Finding(tool, f"SC{r['code']}", relpath(r["file"]), r["line"],
                               r["message"], r["level"]))
    elif tool == "ansible-lint":
        for r in data or []:
            loc = r.get("location", {})
            line = (loc.get("lines") or {}).get("begin") or \
                ((loc.get("positions") or {}).get("begin") or {}).get("line")
            out.append(Finding(tool, r.get("check_name", ""), relpath(loc.get("path", "")), line,
                               r.get("description", ""), r.get("severity")))
    elif tool == "trivy":
        # Debian's base system is the system's concern, not ThothNAS's: only
        # the packages ThothNAS brings in are listed
        base = set()
        try:
            with open(os.path.join(results, "base-packages.txt")) as f:
                base = set(f.read().split())
        except OSError:
            pass
        skipped = 0
        for res in data.get("Results") or []:
            for v in res.get("Vulnerabilities") or []:
                if v["PkgName"] in base:
                    skipped += 1
                    continue
                fixed = v.get("FixedVersion") or "no fix yet"
                out.append(Finding(tool, v["VulnerabilityID"],
                                   f"{v['PkgName']} {v.get('InstalledVersion', '')}", None,
                                   f"{v.get('Title', '')} (fixed in: {fixed}; {v.get('Status', '')})",
                                   v.get("Severity"), key=f"trivy|{v['PkgName']}|{v['VulnerabilityID']}"))
        if skipped:
            warnings.append(f"trivy: {skipped} CVE(s) in Debian's base system packages not counted")
    elif tool == "vendorjs":
        for r in data.get("findings", []):
            ids = ", ".join([r["id"]] + r.get("aliases", []))
            out.append(Finding(tool, ids, f"{r['path']} ({r['package']} {r['version']})", None,
                               r["summary"], r["severity"],
                               key=f"vendorjs|{r['package']}|{r['version']}|{r['id']}"))
        warnings += [f"vendorjs: {e}" for e in data.get("errors", [])]
    return out


def code_keys(findings, repo):
    """Keys for findings that point at a line of code: the line's text stands
    in for its number, and a count tells repeats of the same line apart."""
    cache, seen = {}, collections.Counter()
    for f in findings:
        if f.key:
            continue
        text = ""
        if f.line:
            if f.file not in cache:
                try:
                    with open(os.path.join(repo, f.file), errors="replace") as fh:
                        cache[f.file] = fh.read().splitlines()
                except OSError:
                    cache[f.file] = []
            lines = cache[f.file]
            if 0 < f.line <= len(lines):
                text = " ".join(lines[f.line - 1].split())
        base = f"{f.tool}|{f.rule}|{f.file}|{hashlib.sha256(text.encode()).hexdigest()[:12]}"
        seen[base] += 1
        f.key = f"{base}|{seen[base]}"


def main(results, repo, update, only=None):
    warnings, missing, findings = [], [], []
    tools = [t for t in TOOLS if not only or t in only]
    for tool in tools:
        data = load(results, tool)
        if data is None:
            missing.append(tool)
            continue
        findings += parse(tool, data, warnings, results)
    code_keys(findings, repo)

    baseline = {}
    if os.path.exists(BASELINE):
        with open(BASELINE) as f:
            baseline = json.load(f).get("findings", {})
    new = [f for f in findings if f.key not in baseline]
    found = {f.key for f in findings}
    gone = [k for k in baseline if k not in found and k.split("|")[0] in tools
            and k.split("|")[0] not in missing]

    lines = []
    lines.append(f"{'tool':<14}{'findings':>9}{'accepted':>10}{'new':>6}")
    for tool in tools:
        if tool in missing:
            lines.append(f"{tool:<14}  did not run (see its log)")
            continue
        mine = [f for f in findings if f.tool == tool]
        n_new = sum(1 for f in mine if f.key not in baseline)
        lines.append(f"{tool:<14}{len(mine):>9}{len(mine) - n_new:>10}{n_new:>6}")
    if new:
        lines.append("")
        lines.append("New findings (not in tests/security/baseline.json):")
        for tool in tools:
            for f in (x for x in new if x.tool == tool):
                lines.append(f"  [{f.tool}] {f.where}  {f.rule}  ({f.severity})")
                lines.append(f"      {f.message}")
    if gone:
        lines.append("")
        lines.append(f"{len(gone)} accepted finding(s) no longer found; --update-baseline drops them.")
    if warnings:
        lines.append("")
        lines.append("Warnings from the scanners:")
        lines += [f"  {w}" for w in warnings[:40]]
        if len(warnings) > 40:
            lines.append(f"  ... and {len(warnings) - 40} more")
    report = "\n".join(lines)
    print(report)
    with open(os.path.join(results, "report.txt"), "w") as f:
        f.write(report + "\n")
    with open(os.path.join(results, "findings.json"), "w") as f:
        json.dump([dict(vars(x), new=x.key not in baseline) for x in findings], f, indent=1)

    if update:
        if missing or only:
            print("\nnot updating the baseline: every scanner has to run for that", file=sys.stderr)
            return 2
        # Notes written by hand on accepted findings are kept
        out = {}
        for f in sorted(findings, key=lambda x: x.key):
            out[f.key] = {"where": f.where, "what": f"{f.rule}: {f.message[:160]}",
                          "note": (baseline.get(f.key) or {}).get("note", "")}
        with open(BASELINE, "w") as fh:
            json.dump({"_comment": "Findings looked at and accepted. Regenerate with "
                       "tests/security/run.sh --update-baseline; add a reason in \"note\".",
                       "findings": out}, fh, indent=1)
            fh.write("\n")
        print(f"\nbaseline updated: {len(out)} accepted finding(s)")
        return 0
    if missing:
        return 2
    return 1 if new else 0


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(usage=__doc__)
    ap.add_argument("results")
    ap.add_argument("repo")
    ap.add_argument("--update-baseline", action="store_true")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    only = {t for t in a.only.split(",") if t}
    sys.exit(main(a.results, a.repo, a.update_baseline, only))
