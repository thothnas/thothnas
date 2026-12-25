#!/usr/bin/env python3
# Copyright (c) 2026 Aaron Murray
# SPDX-License-Identifier: GPL-3.0-only
"""Take the user guide's screenshots in the light theme with headless Chromium
(Playwright), logged in as the demo owner from demo-data.py.

Runs on the guide VM after demo-data.py; copy the images to docs/user-guide/images/.
Each page is shot at the height of its content (up to MAX_HEIGHT), and each of
its tabs as <name>-<tab>.png.

    python3 shots.py [--out DIR] [name ...]    # no names: every shot
"""

import argparse
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

USER, PASSWORD = "alex", "Garden-Lamp-42"
MAX_HEIGHT = 1600     # a full-width shot this tall still fits on a PDF page

# (image name, page, steps). Steps run in order after the page loads:
#   ("click", selector)   ("fill", selector, text)   ("wait", seconds)
#   ("js", code)          run the page's own JavaScript, such as opening a dialog
#   ("shot", selector)    capture only that element instead of the page
#   ("scroll", selector)  scroll the element into view first
#   ("around", up, down)  commands run before the page opens and after its shot
#                         (split like a shell, run without one), such as
#                         demo-data.py steps that only that shot wants
# Shots with steps don't get a shot of each tab.
DIALOG = ".modal-backdrop.open .modal"
# The VM's virtual disks have no health, temperature or model to show
EXAMPLE_DISKS = """
api = async () => ({have_smartctl: true, disks: [
  {name: 'nvme0n1', model: 'Samsung SSD 980 500GB', serial: 'EXAMPLE0001', size: 500107862016, rotational: false,
   health: {state: 'ok', wear: 4}, temp: 41, bus: 'nvme', port: '', link: '', link_max: '',
   controller: 'Samsung NVMe SSD Controller 980', controller_addr: '0000:01:00.0'},
  ...[['sda', 'WDC WD40EFRX-68N32N0', 'ok', 0, 34, '6.0 Gb/s'], ['sdb', 'WDC WD40EFRX-68N32N0', 'ok', 0, 35, '3.0 Gb/s'],
      ['sdc', 'ST4000VN008-2DR166', 'warn', 8, 38, '6.0 Gb/s'], ['sdd', 'ST4000VN008-2DR166', 'ok', 0, null, '6.0 Gb/s']]
    .map(([name, model, state, bad_sectors, temp, link], i) => ({
      name, model, serial: `EXAMPLE000${i + 2}`, size: 4000787030016, rotational: true, health: {state, bad_sectors},
      temp, asleep: temp === null, bus: 'sata', port: `ata${i + 1}`, link, link_max: '6.0 Gb/s',
      controller: 'Intel Corporation SATA Controller [AHCI mode]', controller_addr: '0000:00:17.0'})),
]});
loadDisks()"""
SHOTS = [
    ("login", "/login", []),
    ("dashboard", "/", [("wait", 4)]),
    ("features", "/features/", []),
    ("settings", "/settings/", []),
    ("disks", "/disks/", [("js", EXAMPLE_DISKS), ("wait", 1)]),
    ("filesystems", "/filesystems/", []),
    ("btrfs", "/btrfs/", []),
    ("zfs", "/zfs/", []),
    ("raid", "/mdadm/", []),
    ("lvm", "/lvm/", []),
    ("bcachefs", "/bcachefs/", []),
    ("mergerfs", "/mergerfs/", []),
    ("luks", "/luks/", []),
    ("snapraid", "/snapraid/", []),
    ("diskbench", "/disks/#tab-speed", [("wait", 2)]),
    ("remotemount", "/remotemount/", []),
    ("iscsi-disks", "/iscsi/", []),
    ("samba", "/samba/", []),
    ("nfs", "/nfs/", []),
    ("sftp", "/sftp/", []),
    ("minidlna", "/minidlna/", []),
    ("tftp", "/tftp/", []),
    ("aptmirror", "/aptmirror/", []),
    ("iscsi", "/tgt/", []),
    ("nvmet", "/nvmet/", []),
    ("connections", "/connections/", [("around", "sudo python3 demo-data.py connections",
                                       "sudo python3 demo-data.py connections_off")]),
    ("borgbackup", "/borgbackup/", []),
    ("restic", "/restic/", []),
    ("rsnapshot", "/rsnapshot/", []),
    ("rsync", "/rsync/", []),
    ("cloudsync", "/cloudsync/", []),
    ("usbbackup", "/usbbackup/", []),
    ("sysbackup", "/sysbackup/", []),
    ("kvm", "/kvm/", []),
    ("microvm", "/microvm/", []),
    ("compose", "/compose/", []),
    ("clamav", "/clamav/", []),
    ("scripts", "/scripts/", []),
    ("network", "/network/", []),
    ("ssh", "/ssh/", []),
    ("wireguard", "/wireguard/", []),
    ("firewall", "/firewall/", []),
    ("proxy", "/proxy/", []),
    # The public address is looked up live: the guide shows a documentation one
    ("ddns", "/ddns/", [("wait", 4), ("js", "document.getElementById('address').innerHTML = "
                                            "'IPv4: <span class=\"font-mono\">203.0.113.24</span><br>"
                                            "IPv6 (this NAS): <span class=\"font-mono\">2001:db8:4f2a::50</span>'")]),
    ("s3", "/s3/", []),
    ("avahi", "/avahi/", []),
    ("fail2ban", "/fail2ban/", []),
    ("iperf3", "/iperf3/", []),
    ("files", "/filebrowser/", []),
    ("hardware", "/hardware/", []),
    ("tempmon", "/tempmon/", []),
    ("cpupower", "/cpupower/", []),
    ("nut", "/nut/", []),
    # "Busy right now" shows whatever runs at that moment (an automatic update in the VM)
    ("powersched", "/powersched/", [("wait", 2), ("js", "document.getElementById('busy').textContent = ''")]),
    ("nvidia", "/nvidia/", []),
    ("writecache", "/writecache/", []),
    ("services", "/services/", []),
    ("processes", "/processes/", []),
    ("errors", "/errors/", []),
    ("confighistory", "/confighistory/", []),
    ("notifications", "/notifications/", []),
    ("acme", "/acme/", []),
    ("updates", "/updates/", []),
    ("aptrepos", "/aptrepos/", []),
    ("kernel", "/kernel/", []),
    ("systems", "/systems/", []),
    ("users", "/users/", []),
    ("terminal", "/terminal/", [("wait", 3)]),
    ("db", "/db/", []),
    ("guide", "/guide/02-storage", []),
    # Tabs that need a click to fill in; these replace the plain tab shots
    ("compose", "/compose/", [("wait", 3)]),
    ("files", "/filebrowser/?path=/srv/data/Documents", [("wait", 1)]),
    ("updates", "/updates/", [("click", "button:has-text('Check for Updates')"), ("wait", 25),
                              ("click", ".tab:has-text('Available Updates')"), ("wait", 2)]),
    ("updates-history", "/updates/", [("click", ".tab:has-text('History')"), ("wait", 2)]),
    # Dialogs and close-ups for the how-to steps
    ("dlg-kvm-new", "/kvm/", [("js", "openCreateVM()"), ("wait", 1), ("shot", DIALOG)]),
    ("dlg-kvm-appliance", "/kvm/", [("js", "openAppliance()"), ("wait", 1), ("shot", DIALOG)]),
    ("dlg-format", "/filesystems/", [("js", "document.getElementById('format-device-label').textContent = 'sdb'; document.getElementById('format-confirm-name').textContent = '/dev/sdb'; document.getElementById('format-about').textContent = '/dev/sdb · 4T · WDC WD40EFRX\\nNo filesystem was found on it.'; openModal('format-modal')"), ("shot", DIALOG)]),
    ("dlg-power", "/", [("js", "openPower()"), ("shot", DIALOG)]),
    ("dlg-user-menu", "/", [("js", "openUserMenu()"), ("shot", "#user-menu")]),
    ("dlg-dashboard-customize", "/", [("js", "openLayout()"), ("shot", DIALOG)]),
    ("dlg-sidebar-edit", "/", [("js", "startSidebarEdit()"), ("wait", 1), ("shot", ".sidebar")]),
    ("dlg-user-add", "/users/", [("js", "openAddUser()"), ("shot", DIALOG)]),
    ("dlg-samba-share", "/samba/", [("js", "editShare(null)"), ("shot", DIALOG)]),
    ("dlg-nfs-export", "/nfs/", [("js", "openModal('export-modal')"), ("shot", DIALOG)]),
    ("dlg-mount", "/filesystems/", [("js", "openModal('mount-modal')"), ("shot", DIALOG)]),
    ("dlg-fstab-move", "/filesystems/", [("click", ".tab:has-text('fstab')"), ("wait", 2),
                                         ("js", "openMove(fstabRows.find(r => r.mountpoint === '/srv/backup').id);"
                                                "document.getElementById('move-new').value = '/srv/backups';"
                                                "previewMove()"),
                                         ("wait", 2), ("shot", DIALOG)]),
    ("dlg-zfs-pool", "/zfs/", [("js", "openCreatePool()"), ("wait", 1), ("shot", DIALOG)]),
    ("dlg-zfs-encryption", "/zfs/", [("click", ".tab:has-text('Datasets')"), ("wait", 2),
                                     ("js", "openEnc(datasets.find(d => d.name === 'tank/private'));"
                                            "document.getElementById('e-cmethod').closest('details').open = true;"
                                            "document.getElementById('e-tangurl').value = 'http://192.168.1.20:7500'"),
                                     ("wait", 1), ("shot", DIALOG)]),
    ("dlg-btrfs-job", "/btrfs/", [("js", "loadFs().then(() => editJob('btrfs-snapshot', null))"), ("wait", 2), ("shot", DIALOG)]),
    # The VM's disks are all in use by then
    ("dlg-raid-create", "/mdadm/", [("wait", 1), ("js", "st.candidates = ['sdx', 'sdy', 'sdz'].map(n => "
                                     "({ device: `/dev/${n}`, description: `/dev/${n} · 4000.8 GB · WDC WD40EFRX` })); openCreate()"),
                                    ("shot", DIALOG)]),
    # Every spare disk is in use by then, so the dialog gets two example ones
    ("dlg-bcachefs-create", "/bcachefs/", [
        ("js", "cands = ['sdx', 'sdy'].map(n => ({device: `/dev/${n}`, path: `/dev/${n}`, size: 4e12, "
               "description: 'WDC WD40EFRX'})); document.getElementById('c-devices').innerHTML = devChecks('c-dev'); "
               "groupsMode(); encFields(); openModal('create-modal')"),
        ("wait", 1), ("shot", DIALOG)]),
    ("dlg-borg-job", "/borgbackup/", [("js", "editJob(null)"), ("shot", DIALOG)]),
    ("dlg-wireguard-qr", "/wireguard/", [("click", ".tab:has-text('Clients')"),
                                         ("click", "button:has-text('QR Code')"), ("wait", 1), ("shot", DIALOG)]),
    ("dlg-notify-channel", "/notifications/", [("js", "editChannel(null)"), ("shot", DIALOG)]),
    ("help-panel", "/btrfs/", [("js", "openHelp()"), ("wait", 2), ("shot", ".help-panel")]),
    ("dlg-pick-groups", "/users/", [("js", "openAddUser()"), ("click", "#user-modal button[title='Choose groups']"),
                                    ("wait", 1), ("shot", ".account-picker .modal")]),
]


def run_steps(page, steps):
    target = None
    for s in steps:
        kind = s[0]
        if kind == "click":
            page.locator(s[1]).first.click()
            page.wait_for_timeout(800)
        elif kind == "fill":
            page.locator(s[1]).first.fill(s[2])
        elif kind == "js":
            page.evaluate(s[1])
            page.wait_for_timeout(800)
        elif kind == "wait":
            page.wait_for_timeout(int(s[1] * 1000))
        elif kind == "scroll":
            page.locator(s[1]).first.scroll_into_view_if_needed()
        elif kind == "shot":
            target = s[1]
        elif kind == "around":
            pass
    return target


def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def settle(page):
    try:
        page.wait_for_load_state("networkidle", timeout=15000)
    except Exception:
        pass
    page.wait_for_timeout(1200)


def shoot(page, path, width, height):
    """The page at the height of its content: .main-content scrolls inside the
    window, so a full-page screenshot alone would stop at the window's edge."""
    h = page.evaluate("""() => {
        const m = document.querySelector('.main-content');
        if (!m) return document.documentElement.scrollHeight;
        return m.getBoundingClientRect().top + m.scrollHeight;
    }""")
    page.set_viewport_size({"width": width, "height": max(height, min(int(h) + 4, MAX_HEIGHT))})
    page.wait_for_timeout(400)
    page.screenshot(path=path)
    page.set_viewport_size({"width": width, "height": height})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("names", nargs="*")
    ap.add_argument("--url", default="http://192.168.1.50:5000")
    ap.add_argument("--out", default="shots")
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--no-tabs", action="store_true", help="skip the shots of each tab")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    wanted = [s for s in SHOTS if not a.names or s[0] in a.names]
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": a.width, "height": a.height}, device_scale_factor=1,
                                  color_scheme="light")
        page = ctx.new_page()
        page.goto(a.url + "/login")
        settle(page)
        if any(name == "login" for name, *_ in wanted):
            page.screenshot(path=str(out / "login.png"))
        page.fill("input[name=username]", USER)
        page.fill("input[name=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        for name, path, steps in wanted:
            if name == "login":
                continue
            around = [s for s in steps if s[0] == "around"]
            try:
                for s in around:
                    subprocess.run(shlex.split(s[1]), check=True)
            except subprocess.CalledProcessError as e:
                print(f"FAIL {name}: {e}", flush=True)
                for s in around:
                    subprocess.run(shlex.split(s[2]))
                continue
            try:
                take(page, a, out, name, path, steps)
            finally:
                for s in around:
                    subprocess.run(shlex.split(s[2]))
        browser.close()


def take(page, a, out, name, path, steps):
    """One page's shot, and its tabs' when it has no steps."""
    page.goto(a.url + path)
    settle(page)
    first_tab = page.locator(".main-content .tabs .tab").first
    if not steps and first_tab.count() and first_tab.is_visible():
        # Pages reopen the tab used last; the page's own shot is of the first
        first_tab.click()
        settle(page)
    try:
        if any(s[0] == "shot" for s in steps):
            # Room for a long dialog, which otherwise scrolls inside the window
            page.set_viewport_size({"width": a.width, "height": MAX_HEIGHT})
        target = run_steps(page, steps)
        if target:
            page.locator(target).first.screenshot(path=str(out / f"{name}.png"))
            page.set_viewport_size({"width": a.width, "height": a.height})
        else:
            shoot(page, str(out / f"{name}.png"), a.width, a.height)
        print(f"ok   {name}", flush=True)
    except Exception as e:
        print(f"FAIL {name}: {str(e).splitlines()[0]}", flush=True)
        return
    if a.no_tabs or steps:
        return
    tabs = page.locator(".main-content .tabs").first.locator(".tab")
    for i in range(1, tabs.count() if page.locator(".main-content .tabs").count() else 0):
        tab = tabs.nth(i)
        if not tab.is_visible():
            continue
        tname = f"{name}-{slug(tab.inner_text())}"
        try:
            tab.click()
            settle(page)
            shoot(page, str(out / f"{tname}.png"), a.width, a.height)
            print(f"ok   {tname}", flush=True)
        except Exception as e:
            print(f"FAIL {tname}: {str(e).splitlines()[0]}", flush=True)


if __name__ == "__main__":
    main()
