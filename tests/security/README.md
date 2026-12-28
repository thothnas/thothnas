# Security scans

`tests/security/run.sh` runs these scanners over this checkout, each in a throwaway
Docker container with the checkout mounted read-only. `tests/run-all.sh` runs it as
its `security` stage (`tests/run-all.sh security` runs only that stage).

| Scanner | What it checks |
|---|---|
| gitleaks | secrets in every commit on every branch (shown redacted) |
| bandit | Python: `shell=True`, weak hashes, XML parsing, SQL built from strings, ... |
| semgrep | the `p/python`, `p/flask`, `p/owasp-top-ten`, `p/javascript` and `p/secrets` rule packs |
| ShellCheck | `bin/tn-*` and the other shell scripts, warnings and errors |
| ansible-lint | the playbooks, `safety` profile plus `no-log-password` |
| trivy | HIGH and CRITICAL CVEs in the Debian packages ThothNAS brings in (its `Depends` and theirs) |
| vendorjs | the libraries in `static/vendor`, looked up in OSV |

It needs Docker (the docker group will do) and the network, but not root. The
first run builds the scanner image (a few minutes). After that a scan takes
about two minutes, most of it Semgrep.

## The baseline

`baseline.json` lists the findings that have been reviewed and accepted. A scan
fails only on findings that aren't in it. A finding's key is the tool, the rule,
the file and the text of the flagged line, not the line number, so edits
elsewhere in the file don't bring it back. Changing the flagged line does
bring it back, and the finding has to be accepted again.
Package findings are keyed by package and advisory.

When a scan reports new findings:

1. Read them in `.artifacts/<time>/report.txt`. Each scanner's raw output and
   log are in the same folder, and `findings.json` holds every finding.
2. Fix the real ones.
3. Accept the rest with `tests/security/run.sh --update-baseline`. Give a reason
   in the finding's `"note"` field; later updates keep notes.

`--update-baseline` also drops accepted findings that are gone. It refuses
when a scanner didn't run, or with `--only`.

## Options

    tests/security/run.sh                     scan, compare with the baseline
    tests/security/run.sh --only semgrep,bandit
    tests/security/run.sh --update-baseline   accept everything found now
    tests/security/run.sh --reprepare         rebuild the scanner image

Exit codes: 0 means nothing new, 1 means new findings, 2 means a scanner
didn't run, and 3 means Docker isn't there (`run-all.sh` counts that as skipped).

## What is left out, and why

- **Bandit B404, B603 and B607** (subprocess imported, or run without a shell).
  Every call here passes an argument list, so these would flag nearly every
  module. `shell=True` (B602) is still checked. B101 (`assert`) and B110/B112
  (`except: pass`) are style, not security.
- **ShellCheck SC2034, SC2155, SC1090 and SC3043**, and **ansible-lint's
  `name` and `yaml` rules**: these are style or noise.
- **Tests and `static/vendor` in Semgrep and Bandit**. Vendored JavaScript is
  checked by version instead.
- **CVEs in Debian's own base image** (util-linux, login, ...). These are
  counted in the warnings but not listed, because ThothNAS doesn't choose those
  packages. The package image is rebuilt each day, so every CVE trivy lists is
  one Debian hasn't fixed yet.
- **Packages that features install on demand** (Samba, Docker, ...). These
  aren't in the package image.

## Updating

- **Scanner versions** are pinned in `Dockerfile`. gitleaks and trivy are
  checked against hashes taken when they were pinned, so a release replaced
  upstream fails the build. To update one, change its version and hashes
  together (they're in the release's checksums file), then bump
  `PREP_VERSION` in `run.sh`.
- **A library in `static/vendor`** needs its version updated in `vendor.json`,
  and those of the packages in its `bundles` (built into its file).
  `vendorjs` fails when a folder isn't listed there, or when a file's own
  version string disagrees with the listed one.

Business logic is beyond these tools: who may reach what (`check_access`,
roles, `as_user`), and the signed requests between systems. Review those by
hand, or with Claude Code's `/security-review` on a branch.
