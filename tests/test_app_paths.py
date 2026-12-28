# -*- coding: utf-8 -*-
"""memory_optimizer 路径处理（脚本方式 / 打包 exe 方式）的单元测试。"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import memory_optimizer as mo  # noqa: E402


class PathTests(unittest.TestCase):
    def test_script_mode_paths(self):
        self.assertFalse(mo._is_frozen())
        here = os.path.dirname(os.path.abspath(mo.__file__))
        self.assertEqual(mo._app_dir(), here)
        self.assertEqual(mo._resource_dir(), here)
        self.assertEqual(mo._config_path(), os.path.join(here, "config.json"))
        self.assertTrue(os.path.isfile(os.path.join(mo._resource_dir(), "assets", "app_icon.ico")))

    def test_frozen_mode_paths(self):
        saved = {k: getattr(sys, k) for k in ("frozen", "_MEIPASS", "executable") if hasattr(sys, k)}
        try:
            sys.frozen = True
            sys._MEIPASS = r"C:\Temp\_MEI12345"
            sys.executable = r"D:\Apps\内存优化.exe"
            self.assertTrue(mo._is_frozen())
            self.assertEqual(mo._app_dir(), r"D:\Apps")
            self.assertEqual(mo._resource_dir(), r"C:\Temp\_MEI12345")
            self.assertEqual(mo._config_path(), os.path.join(r"D:\Apps", "config.json"))
        finally:
            for key in ("frozen", "_MEIPASS", "executable"):
                if key in saved:
                    setattr(sys, key, saved[key])
                elif hasattr(sys, key):
                    delattr(sys, key)


if __name__ == "__main__":
    unittest.main()