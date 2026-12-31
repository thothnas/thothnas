# Copyright (c) 2026-2027 Aaron Murray <aaron@thothnas.org>
#
# SPDX-License-Identifier: GPL-3.0-only
"""Features: the slow checks a feature can have (update_reason, unavailable)
are kept a minute, since the sidebar asks on every page, and asked again
when the package list is refreshed (the Features page, installs)."""

import unittest
from unittest import mock

import support  # noqa: F401 (first)

import features
from features import Feature


class SlowChecksCached(unittest.TestCase):
    def setUp(self):
        self.update = mock.Mock(return_value="kernel 6.18 includes ZFS")
        self.unavail = mock.Mock(return_value="NTPsec keeps the time here")
        self.inst = Feature(id="t-inst", name="T", section="System", icon="", description="",
                            packages=["t-pkg"], update_reason=self.update)
        self.miss = Feature(id="t-miss", name="M", section="System", icon="", description="",
                            packages=["m-pkg"], unavailable=self.unavail)
        pkgs = {"t-pkg": "1", self.inst.metapackage: f"1+{self.inst.digest}"}
        features._reason_cache.clear()
        for p in (mock.patch.object(features, "_query_packages", return_value=pkgs),
                  mock.patch.object(features, "container", return_value="")):
            p.start()
            self.addCleanup(p.stop)
        self.clock = 1000.0
        p = mock.patch.object(features.time, "time", side_effect=lambda: self.clock)
        p.start()
        self.addCleanup(p.stop)

    def test_kept_a_minute(self):
        for _ in range(5):
            st = features.feature_status(self.inst)
            self.assertEqual((st["state"], st["reason"]), ("outdated", "kernel 6.18 includes ZFS"))
            self.assertEqual(features.unavailable_reason(self.miss), "NTPsec keeps the time here")
        self.assertEqual((self.update.call_count, self.unavail.call_count), (1, 1), "asked once")

        self.clock += features._REASON_TTL + 1
        self.update.return_value = ""
        self.assertEqual(features.feature_status(self.inst)["state"], "installed", "asked again after a minute")
        features.unavailable_reason(self.miss)
        self.assertEqual((self.update.call_count, self.unavail.call_count), (2, 2))

    def test_refresh_asks_again(self):
        features.feature_status(self.inst)
        features.unavailable_reason(self.miss)
        self.update.return_value, self.unavail.return_value = "", ""
        self.assertEqual(features.feature_status(self.inst, refresh=True)["state"], "installed")
        self.assertEqual(features.unavailable_reason(self.miss), "", "a refreshed package list clears both")


if __name__ == "__main__":
    unittest.main()
