# -*- coding: utf-8 -*-
"""把工具打包成单文件 exe（PyInstaller）。

准备（只需一次）：
    uv venv .venv --python python --seed
    .venv\\Scripts\\python.exe -m pip install pyinstaller

打包：
    .venv\\Scripts\\python.exe build_exe.py

产物：dist\\内存优化.exe —— 单文件、双击即用、不需要安装 Python。
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
APP_NAME = "内存优化"


def main() -> int:
    env = os.environ.copy()
    env.setdefault("TCL_LIBRARY", os.path.join(ROOT, "runtime", "tcl8.6"))
    env.setdefault("TK_LIBRARY", os.path.join(ROOT, "runtime", "tk8.6"))
    env["PYTHONUTF8"] = "1"

    icon_path = os.path.join(ROOT, "assets", "app_icon.ico")
    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onefile", "--windowed",
        "--name", APP_NAME,
        "--icon", icon_path,
        "--add-data", f"{icon_path};assets",
        "--distpath", "dist",
        "--workpath", "build",
        "--specpath", "build",
        "memory_optimizer.py",
    ]
    print("运行 PyInstaller：", " ".join(args))
    result = subprocess.run(args, cwd=ROOT, env=env)
    exe = os.path.join(ROOT, "dist", APP_NAME + ".exe")
    if result.returncode == 0 and os.path.isfile(exe):
        size_mb = os.path.getsize(exe) / (1024 * 1024)
        print(f"打包完成：{exe}（{size_mb:.1f} MB）")
        return 0
    print("打包失败，退出码：", result.returncode)
    return result.returncode or 1


if __name__ == "__main__":
    sys.exit(main())