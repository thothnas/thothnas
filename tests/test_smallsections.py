#!/usr/bin/env python3
# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for small sections that write one config file each: the UPS
(modules/nut.py), TFTP (modules/tftp.py), anacron (modules/anacron.py),
the DLNA server (modules/minidlna.py) and CPU power (modules/cpupower.py).
What each form takes, and that nothing typed into it can add a line or a
command of its own to the file. Files are scratch ones; services are
faked. Runs without root:

    python3 tests/test_smallsections.py
"""

import os
import subprocess
import unittest
from unittest import mock

import support

from modules import anacron, cpupower, minidlna, nut, tftp


class Base(unittest.TestCase):
    blueprints = ()

    def setUp(self):
        support.clear("settings")
        support.installed(self)
        self.c = support.client(support.make_app(*self.blueprints))
        self.tasks = support.InlineTasks(nut, tftp, minidlna, cpupower)
        self.tasks.__enter__()
        self.addCleanup(self.tasks.__exit__)

    def refused(self, url, cases, method="PUT", base=None):
        for d, why in cases:
            with self.subTest(d):
                r = self.c.open(url, method=method, json={**(base or {}), **d})
                self.assertEqual(r.status_code, 400, r.get_json())
                self.assertIn(why, r.get_json()["error"])


class Nut(Base):
    blueprints = ((nut.nut_bp, "/nut"),)
    S = {**nut.DEFAULTS, "mode": "netserver", "upsname": "ups", "desc": "Office UPS",
         "driver": "driver = usbhid-ups\nport = auto", "admin_password": "AP", "monitor_password": "MP",
         "remote_user": "nas2", "remote_password": "RP", "shutdown_mode": "onbatt", "shutdown_timer": "120"}

    def test_files(self):
        with mock.patch.object(nut.os.path, "exists", return_value=True):
            f = nut._files(self.S)
        self.assertEqual(f["ups.conf"].split("\n", 1)[1], '[ups]\n\tdriver = usbhid-ups\n\tport = auto\n'
                                                          '\tdesc = "Office UPS"\n')
        self.assertIn("LISTEN 0.0.0.0 3493\nLISTEN :: 3493\n", f["upsd.conf"])
        self.assertIn("[nas2]\n\tpassword = RP\n\tupsmon secondary\n", f["upsd.users"])
        self.assertIn("MONITOR ups@localhost 1 monmaster MP primary", f["upsmon.conf"])
        client = nut._files({**self.S, "mode": "netclient", "host": "nas1", "user": "u", "password": "p",
                             "powervalue": "1"})
        self.assertIn("MONITOR ups@nas1 1 u p secondary", client["upsmon.conf"])
        self.assertEqual(client["ups.conf"], nut.HEADER, "no UPS of its own")

    def test_battery_date(self):
        for date, made, want in (("2001/09/25", "2024/12/26", "2024/12/26"), ("2001/09/25", None, None),
                                 ("2020/01/01", "2024/12/26", "2024/12/26"), ("2025/03/01", "2020/12/26", "2025/03/01"),
                                 (None, "2024/12/26", "2024/12/26"), ("09/25/19", "2024/12/26", "09/25/19"),
                                 ("2001/09/25", "2001/09/25", None), (None, None, None)):
            status = {k: v for k, v in (("battery.date", date), ("battery.mfr.date", made)) if v}
            before = dict(status)
            self.assertEqual(dict(nut._summary(status)).get("battery.date"), want, (date, made))
            self.assertEqual(status, before, "All values shows what the UPS said")

    def test_refused(self):
        base = {"mode": "standalone", "upsname": "ups", "driver": "driver = usbhid-ups", "shutdown_mode": "onbatt",
                "shutdown_timer": 60, "powervalue": 1}
        self.refused("/nut/api/settings", [
            ({"mode": "cloud"}, "where the UPS is"), ({"upsname": "my ups"}, "UPS name"),
            ({"desc": 'a"b'}, "quotes"), ({"desc": "a\nb"}, "quotes"), ({"shutdown_mode": "never"}, "when to shut"),
            ({"shutdown_timer": 90000}, "shutdown delay"), ({"driver": "port = auto"}, "driver = ..."),
            ({"driver": "driver = x\n[other]"}, "driver = ..."),
            ({"mode": "netclient", "host": "nas 1", "user": "u", "password": "p"}, "NUT server"),
            ({"mode": "netclient", "host": "nas1", "user": "u", "password": "p w"}, "NUT server"),
            ({"mode": "netserver", "remote_user": "admin", "remote_password": "pw"}, "other machines"),
            ({"mode": "netserver", "remote_user": "x", "remote_password": "a\nb"}, "other machines")], base=base)


class Tftp(Base):
    blueprints = ((tftp.tftp_bp, "/tftp"),)

    def test_conf(self):
        s = {**tftp.DEFAULTS, "folder": "/srv/tftp", "create": "1", "extra": "--verbose"}
        text = tftp._conf(s, ("fd00::5",))
        self.assertIn('TFTP_DIRECTORY="/srv/tftp"\n', text)
        self.assertIn('TFTP_ADDRESS="[fd00::5]:69"\n', text)
        self.assertIn('TFTP_OPTIONS="--secure --blocksize 512 --retransmit 1000000 --create --verbose"\n', text)
        self.assertIn('TFTP_ADDRESS=":69"', tftp._conf(tftp.DEFAULTS))

    def test_shell_reads_it(self):
        """/etc/default/tftpd-hpa is sourced by a shell: the values stay values."""
        d = support.scratch("tftp-")
        path = os.path.join(d, "conf")
        with open(path, "w") as f:
            f.write(tftp._conf({**tftp.DEFAULTS, "folder": d, "extra": "--verbose --map-file=/srv/map"}))
        r = subprocess.run(["sh", "-c", '. "$1"; printf "%s|%s" "$TFTP_DIRECTORY" "$TFTP_OPTIONS"', "sh", path],
                           capture_output=True, text=True)
        self.assertEqual(r.stdout, f"{d}|--secure --blocksize 512 --retransmit 1000000 --verbose --map-file=/srv/map")

    def test_refused(self):
        folder = support.scratch("tftp-root-")
        self.refused("/tftp/api/settings", [
            ({"port": 70000}, "1 to 65535"), ({"blocksize": 100}, "512 to 65464"), ({"retransmit": 5}, "retransmit"),
            ({"port": "x"}, "are numbers"), ({"folder": "/srv/a$(id)"}, "existing folder"),
            ({"folder": '/srv/"x'}, "existing folder"), ({"folder": "/no/such"}, "existing folder"),
            ({"extra": '--verbose"; rm -rf /'}, "may only use"), ({"extra": "-a 0.0.0.0"}, "Network page"),
            ({"extra": "--address 1.2.3.4"}, "Network page")], base={"folder": folder})


class Anacron(Base):
    blueprints = ((anacron.anacron_bp, "/anacron"),)

    def setUp(self):
        super().setUp()
        support.clear("anacron_tasks")
        self.tab = os.path.join(support.scratch("anacron-"), "anacrontab")
        with open(self.tab, "w") as f:
            f.write("SHELL=/bin/sh\n1\t5\tcron.daily\trun-parts --report /etc/cron.daily\n")
        p = mock.patch.object(anacron, "ANACRONTAB", self.tab)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch("features.is_installed", return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def read(self):
        with open(self.tab) as f:
            return f.read()

    def test_block(self):
        r = self.c.post("/anacron/api/tasks", json={"name": "clean", "period": "7", "delay": 10, "command": "echo hi",
                                                    "email": True, "comment": "it's weekly"})
        self.assertEqual(r.status_code, 200, r.get_json())
        text = self.read()
        self.assertTrue(text.startswith("SHELL=/bin/sh\n1\t5\tcron.daily\t"), "the system's own lines stay")
        line = text.split(anacron.BEGIN + "\n")[1].split("\n")[0]
        self.assertEqual(line, f"7\t10\tthothnas.clean\t( echo hi ) 2>&1 | {anacron.BIN_DIR}/tn-notify --event job -E "
                               f"-s 'anacron - clean :: its weekly'", "a quote in the comment can't end the subject")
        tid = self.c.get("/anacron/api/tasks").get_json()[0]["id"]
        self.c.delete(f"/anacron/api/tasks/{tid}")
        self.assertNotIn(anacron.BEGIN, self.read())

    def test_refused(self):
        self.refused("/anacron/api/tasks", [
            ({"name": "a b"}, "name:"), ({"period": "0"}, "period"), ({"period": "@weekly"}, "period"),
            ({"command": "echo a\nrm -rf /"}, "one line"), ({"comment": "x\ry"}, "one line"),
            ({"delay": 2000}, "0 to 1440"), ({"delay": "soon"}, "number of minutes")], method="POST",
            base={"name": "t", "period": "1", "command": "true"})


class Minidlna(Base):
    blueprints = ((minidlna.minidlna_bp, "/minidlna"),)

    def test_conf(self):
        s = {**minidlna.DEFAULTS, "name": "NAS", "listen": "eth0 br0", "rootcontainer": "B", "loglevel": "warn",
             "extra": "max_connections=10"}
        text = minidlna._conf(s, [{"path": "/srv/music", "mtype": "A"}, {"path": "/srv/all", "mtype": ""}])
        for line in ("port=8200", "network_interface=eth0,br0", "friendly_name=NAS", "root_container=B",
                     "max_connections=10", "media_dir=A,/srv/music", "media_dir=/srv/all"):
            self.assertIn(line + "\n", text)
        self.assertTrue(text.index("max_connections") < text.index("media_dir"))

    def test_refused(self):
        self.refused("/minidlna/api/settings", [
            ({"port": 0.1}, "1 to 65535"), ({"name": "a\nmedia_dir=/etc"}, "invalid name"),
            ({"extra": "media_dir=/etc"}, "on the pages"), ({"extra": "port = 80"}, "on the pages"),
            ({"rootcontainer": "X"}, "invalid option"), ({"loglevel": "loud"}, "invalid option")])
        self.refused("/minidlna/api/shares", [({"path": "/no/such"}, "existing folder"),
                                              ({"path": "/tmp", "mtype": "Z"}, "media type")], method="POST")


class CpuPower(Base):
    blueprints = ((cpupower.cpupower_bp, "/cpupower"),)
    HW = {"governors": ["performance", "powersave"], "epps": ["balance_power"], "amd_mode": None,
          "hw_min": 800000, "hw_max": 3600000, "boost": 1}

    def values(self, **d):
        return cpupower._values(d, self.HW)

    def test_commands_and_unit(self):
        s = {**self.values(governor="powersave", min_mhz="800", max_mhz="2400", epp="balance_power", boost="0",
                           perf_bias="6"), "enabled": "1"}
        cmds = cpupower._commands(s)
        self.assertEqual(cmds, [["frequency-set", "-g", "powersave", "-d", "800MHz", "-u", "2400MHz"],
                                ["set", "-e", "balance_power"], ["set", "-t", "0"], ["set", "-b", "6"]])
        unit = cpupower._unit(cmds)
        self.assertIn("ExecStart=/usr/bin/cpupower frequency-set -g powersave -d 800MHz -u 2400MHz\n", unit)
        self.assertEqual(cpupower._commands({**s, "amd_mode": "active"})[0], ["set", "-m", "active"],
                         "the driver change first: it resets the rest")

    def test_only_what_the_processor_offers(self):
        cases = {
            "governor": ({"governor": "ondemand"}, "no ondemand profile"),
            "word": ({"governor": "power save"}, "unknown governor"),
            "epp": ({"epp": "performance"}, "energy preference"),
            "amd": ({"amd_mode": "active"}, "amd-pstate"),
            "too fast": ({"max_mhz": "5000"}, "between 800 and 3600"),
            "not a number": ({"min_mhz": "fast"}, "between 800 and 3600"),
            "upside down": ({"min_mhz": "3000", "max_mhz": "1000"}, "above the highest"),
            "boost": ({"boost": "2"}, "no boost"),
            "bias": ({"perf_bias": "16"}, "0 to 15"),
        }
        for what, (d, why) in cases.items():
            with self.subTest(what), self.assertRaises(ValueError) as e:
                self.values(**d)
            self.assertIn(why, str(e.exception))
        with self.assertRaises(ValueError):
            cpupower._values({"boost": "1"}, {**self.HW, "boost": None})


if __name__ == "__main__":
    unittest.main()
