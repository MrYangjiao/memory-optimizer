# -*- coding: utf-8 -*-
"""mem_core 的单元测试。运行：python -m unittest discover -s tests -v"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import mem_core as mc  # noqa: E402


class WhitelistTests(unittest.TestCase):
    def test_normalize_basic(self):
        self.assertEqual(mc.normalize_whitelist_entry("  Doubao.exe  "), "Doubao.exe")
        self.assertEqual(mc.normalize_whitelist_entry("doubao"), "doubao.exe")
        self.assertEqual(mc.normalize_whitelist_entry('"C:\\Program Files\\App\\tool.exe"'), "tool.exe")
        self.assertEqual(mc.normalize_whitelist_entry("D:/Doubao/app/Doubao.exe"), "Doubao.exe")
        self.assertEqual(mc.normalize_whitelist_entry("chrome*"), "chrome*.exe")
        self.assertEqual(mc.normalize_whitelist_entry("a?c.exe"), "a?c.exe")
        self.assertEqual(mc.normalize_whitelist_entry("   "), "")

    def test_match_case_insensitive_and_wildcard(self):
        wl = [str(x) for x in ["Doubao.exe", "chrome*.exe"]]
        self.assertTrue(mc.is_whitelisted("doubao.exe", wl))
        self.assertTrue(mc.is_whitelisted("DOUBAO.EXE", wl))
        self.assertTrue(mc.is_whitelisted("chrome_child.exe", wl))
        self.assertFalse(mc.is_whitelisted("msedge.exe", wl))
        self.assertFalse(mc.is_whitelisted("", wl))

    def test_default_whitelist_contains_doubao(self):
        self.assertTrue(mc.is_whitelisted("Doubao.exe", mc.DEFAULT_WHITELIST))

    def test_add_dedup_and_remove(self):
        wl = ["Doubao.exe"]
        new_wl, added = mc.add_to_whitelist(wl, "doubao")  # 规范化后重复
        self.assertEqual(added, "")
        self.assertEqual(new_wl, ["Doubao.exe"])
        new_wl, added = mc.add_to_whitelist(wl, "Steam.exe")
        self.assertEqual(added, "Steam.exe")
        self.assertEqual(new_wl, ["Doubao.exe", "Steam.exe"])
        self.assertEqual(mc.remove_from_whitelist(new_wl, "steam.exe"), ["Doubao.exe"])


class ClassifyTests(unittest.TestCase):
    def test_protected_beats_everything(self):
        self.assertEqual(mc.classify_process("svchost.exe", 100, True, ["svchost.exe"], self_pid=1),
                         mc.STATUS_PROTECTED)
        self.assertTrue(mc.is_system_protected(""))
        self.assertTrue(mc.is_system_protected("Memory Compression"))

    def test_self_and_whitelist_and_denied(self):
        self.assertEqual(mc.classify_process("python.exe", 42, True, [], self_pid=42), mc.STATUS_SELF)
        self.assertEqual(mc.classify_process("Doubao.exe", 7, False, ["doubao.exe"], self_pid=42),
                         mc.STATUS_WHITELIST)
        self.assertEqual(mc.classify_process("other.exe", 8, False, [], self_pid=42), mc.STATUS_DENIED)
        self.assertEqual(mc.classify_process("other.exe", 9, True, [], self_pid=42), mc.STATUS_OK)


class ConfigTests(unittest.TestCase):
    def test_missing_and_roundtrip_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.json")
            cfg = mc.load_config(path)
            self.assertEqual(cfg["whitelist"], mc.DEFAULT_WHITELIST)

            cfg["whitelist"] = ["Doubao.exe", "custom*.exe"]
            cfg["last_result"] = {"time": "2026-12-28 12:00", "trimmed_bytes": 123}
            mc.save_config(path, cfg)
            loaded = mc.load_config(path)
            self.assertEqual(loaded["whitelist"], ["Doubao.exe", "custom*.exe"])
            self.assertEqual(loaded["last_result"]["trimmed_bytes"], 123)

            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(mc.load_config(path)["whitelist"], mc.DEFAULT_WHITELIST)


class SystemTests(unittest.TestCase):
    def test_snapshot_sane(self):
        s = mc.get_memory_snapshot()
        self.assertGreater(s.total, 0)
        self.assertGreaterEqual(s.avail, 0)
        self.assertLessEqual(s.avail, s.total)
        self.assertEqual(s.used, s.total - s.avail)
        self.assertTrue(0.0 <= s.percent <= 100.0)
        self.assertGreater(s.cached, 0)

    def test_enumerate_finds_self(self):
        procs = mc.enumerate_processes(mc.DEFAULT_WHITELIST)
        mine = [p for p in procs if p.pid == os.getpid()]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0].status, mc.STATUS_SELF)
        self.assertGreater(mine[0].working_set, 0)
        # 默认按内存占用从大到小
        ws = [p.working_set for p in procs]
        self.assertEqual(ws, sorted(ws, reverse=True))

    def test_trim_child_process_really_frees_working_set(self):
        """启动一个占着约 120MB 的子进程，整理后它的工作集应明显下降且进程仍存活。"""
        code = (
            "b = bytearray(120 * 1024 * 1024)\n"
            "b[::4096] = b'x' * (len(b) // 4096)\n"
            "import sys, time\n"
            "print('ready', flush=True)\n"
            "time.sleep(120)\n"
        )
        child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            time.sleep(0.2)
            info = [p for p in mc.enumerate_processes(self_pid=-1) if p.pid == child.pid][0]
            self.assertGreater(info.working_set, 80 * 1024 * 1024)

            res = mc.trim_process(child.pid, "python.exe", info.working_set)
            self.assertTrue(res.ok, res.error)
            self.assertGreater(res.freed, 50 * 1024 * 1024)
            self.assertLess(res.after, res.before)
            self.assertIsNone(child.poll())  # 只是收回闲置内存，进程没有被结束
        finally:
            child.kill()
            child.wait(timeout=10)
            if child.stdout:
                child.stdout.close()

    def test_deep_clean_without_admin_reports_privilege_error(self):
        if mc.is_admin():
            self.skipTest("当前已是管理员，跳过非管理员分支")
        status = mc.set_memory_list_command(mc.MEMORY_PURGE_STANDBY_LIST)
        self.assertNotEqual(status & 0xFFFFFFFF, 0)
        self.assertIn("管理员", mc.ntstatus_message(status))


class FormatTests(unittest.TestCase):
    def test_format(self):
        self.assertEqual(mc.format_bytes(2 * 1024 ** 3), "2.00 GB")
        self.assertEqual(mc.format_bytes(236 * 1024 ** 2), "236 MB")
        self.assertEqual(mc.format_delta(1024 ** 3), "+1.00 GB")
        self.assertEqual(mc.format_delta(-120 * 1024 ** 2), "-120 MB")
        self.assertEqual(mc.format_delta(0), "0 B")
        self.assertEqual(mc.ntstatus_message(0), "成功")


if __name__ == "__main__":
    unittest.main()
