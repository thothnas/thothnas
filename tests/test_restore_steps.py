#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Every section that writes system files must be restorable: it registers an
apply step (restore.py), or the configuration restore handles it itself, or
it's listed here with the reason it's left out. Runs without root:

    python3 tests/test_restore_steps.py
"""

import os
import re
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Sections that write under /etc without an apply step of their own
NOT_REGISTERED = {
    "bcachefs": "its /etc/fstab lines and keys are restored by modules/configbackup.py",
    "luks": "its /etc/crypttab lines and key files are restored by modules/configbackup.py",
    "kvm": "libvirt keeps the definitions; modules/configbackup.py defines them again",
    "kernel": "boot kernels and GRUB belong to the install, not the configuration",
    "configbackup": "the restore itself",
    "svc": "shared helpers; the drop-ins it writes are rewritten by each service's own restore step",
    "listen": "the console login message is rewritten at every start, and a restore restarts ThothNAS",
    "lio": "the LIO backend of iSCSI Targets, written by its restore step (modules/tgt.py)",
}


def writes_system_files(source: str) -> bool:
    return bool(re.search(r'"/etc/', source)) and bool(
        re.search(r'open\([^)]*"w"|_write\(|run_playbook\(', source))


class RestoreSteps(unittest.TestCase):
    def test_every_section_is_restorable(self):
        missing = []
        for name in sorted(os.listdir(os.path.join(REPO, "modules"))):
            if not name.endswith(".py"):
                continue
            mod = name[:-3]
            with open(os.path.join(REPO, "modules", name)) as f:
                source = f.read()
            if writes_system_files(source) and "register_apply(" not in source and mod not in NOT_REGISTERED:
                missing.append(mod)
        self.assertEqual(missing, [], "these sections write system files but a configuration restore wouldn't "
                                      "rewrite them; call restore.register_apply() or list them in NOT_REGISTERED")

    def test_exemptions_are_current(self):
        stale = [m for m in NOT_REGISTERED if not os.path.exists(os.path.join(REPO, "modules", m + ".py"))]
        self.assertEqual(stale, [], "NOT_REGISTERED lists sections that no longer exist")

    def test_stages_are_known(self):
        sys.path.insert(0, REPO)
        import restore
        for name in sorted(os.listdir(os.path.join(REPO, "modules"))):
            if name.endswith(".py"):
                with open(os.path.join(REPO, "modules", name)) as f:
                    for stage in re.findall(r'register_apply\("[^"]+", \w+, "([^"]+)"', f.read()):
                        self.assertIn(stage, restore.STAGES, name)


if __name__ == "__main__":
    unittest.main()
