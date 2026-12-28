# -*- coding: utf-8 -*-
"""内存优化 · 游戏前清理（Windows 桌面版）

打开大型单机游戏前点一下「一键优化」：
- 把后台程序闲置的工作集内存交还给系统（进程本身不受影响，不会关闭任何程序）
- 管理员模式下再清空待命缓存（深度清理）
- 白名单里的程序（默认含 Doubao.exe、explorer.exe、输入法等）在优化时保持原样

纯本地运行，不联网、不上传任何数据。

命令行调试：
    python memory_optimizer.py --debug      查看内存状态和进程归类
    python memory_optimizer.py --optimize   不开界面直接执行一次优化
"""

from __future__ import annotations

import ctypes
import os
import queue
import sys
import threading
import time
import traceback
import tkinter as tk
from tkinter import messagebox, ttk

import mem_core as core

APP_TITLE = "内存优化 · 游戏前清理"
FONT = "Microsoft YaHei UI"

BG = "#F5F7FA"
CARD_BG = "#FFFFFF"
TEXT = "#1F2933"
MUTED = "#6B7280"
BORDER = "#DCE1E8"
ACCENT = "#1565C0"
ACCENT_HOVER = "#0F4F9A"
GREEN = "#15803D"
WARN = "#B45309"
DANGER = "#DC2626"
DISABLED_BG = "#A8C4E4"
SELECT_BG = "#DCEAFB"

STATUS_COLORS = {
    core.STATUS_OK: TEXT,
    core.STATUS_WHITELIST: ACCENT,
    core.STATUS_PROTECTED: "#9CA3AF",
    core.STATUS_SELF: "#9CA3AF",
    core.STATUS_DENIED: WARN,
}

PROC_HEADINGS = {
    "name": "进程名",
    "ws": "内存占用",
    "status": "状态",
    "pid": "PID",
    "path": "程序路径",
}


def _is_frozen() -> bool:
    """是否以打包后的 exe（PyInstaller）方式运行。"""
    return bool(getattr(sys, "frozen", False))


def _app_dir() -> str:
    """程序所在目录：打包后是 exe 所在目录（用来放 config.json / error.log）；
    脚本运行时是脚本目录。"""
    if _is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _resource_dir() -> str:
    """随程序附带的资源目录（runtime/、assets/）。onefile 打包后位于临时解压目录 sys._MEIPASS。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return str(meipass)
    return os.path.dirname(os.path.abspath(__file__))


def _config_path() -> str:
    return os.path.join(_app_dir(), "config.json")


def _write_error_log(text: str) -> None:
    try:
        path = os.path.join(_app_dir(), "error.log")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}]\n{text}\n")
    except OSError:
        pass


def _report_lines(report: core.OptimizeReport) -> list[str]:
    """把优化报告整理成几句中文摘要（界面记录和命令行共用）。"""
    b, a = report.before, report.after
    lines: list[str] = []
    detail = f"整理进程 {report.trimmed_count} 个，工作集减少 {core.format_bytes(report.trimmed_bytes)}"
    if report.failed_count:
        detail += f"（另有 {report.failed_count} 个无权限或已退出，未整理）"
    lines.append(detail)
    lines.append(
        f"跳过：白名单 {report.skipped_whitelist_count} 个（{core.format_bytes(report.skipped_whitelist_bytes)}），"
        f"系统保护 {report.skipped_protected_count} 个"
    )
    if report.savings_by_name:
        top = "、".join(f"{name} {core.format_bytes(v)}" for name, v in report.savings_by_name[:3])
        lines.append(f"释放最多：{top}")
    if report.deep_clean_used:
        if report.deep_clean_ok:
            lines.append(
                f"深度清理：系统缓存 {core.format_bytes(b.cached)} → {core.format_bytes(a.cached)}"
                f"（释放 {core.format_bytes(report.cached_released)}）"
            )
        else:
            lines.append(f"深度清理未完全成功：{core.ntstatus_message(report.purge_status)}")
    lines.append(
        f"可用内存 {core.format_bytes(b.avail)} → {core.format_bytes(a.avail)}"
        f"（{core.format_delta(report.avail_delta)}），用时 {report.elapsed_ms / 1000:.1f} 秒"
    )
    return lines


class MemoryOptimizerApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.configure(bg=BG)
        self._apply_icon()
        try:
            self._scale = max(1.0, self.winfo_fpixels("1i") / 96.0)
        except Exception:
            self._scale = 1.0

        self.base_dir = _app_dir()
        self.config_path = _config_path()
        self.cfg = core.load_config(self.config_path)
        self.admin = core.is_admin()
        if self.admin:
            core.enable_admin_privileges()

        self.procs: list[core.ProcessInfo] = []
        self.busy = False
        self._ui_queue: queue.Queue = queue.Queue()
        self._sort_key = "ws"
        self._sort_reverse = True
        self._mem_percent = 0.0
        self._summary: dict[str, tuple[int, int]] = {}
        self._overview_job = None
        self._queue_job = None
        self._flash_job = None

        self.filter_var = tk.StringVar()
        self.wl_input_var = tk.StringVar()

        self._setup_style()
        self._build_ui()
        self._apply_geometry()

        self.bind("<F5>", lambda _e: self.refresh_all())
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.refresh_all()
        self.refresh_overview()
        self._restore_last_result_text()
        self._append_log(f"{'管理员' if self.admin else '普通'}权限启动，白名单 {len(self.cfg['whitelist'])} 条。")
        self.after(150, self._drain_queue)
        self._overview_job = self.after(2000, self._tick_overview)

    # ------------------------------------------------------------------ 尺寸与样式

    def _apply_icon(self) -> None:
        """设置窗口/任务栏图标（assets/app_icon.ico 存在时）。"""
        icon_path = os.path.join(_resource_dir(), "assets", "app_icon.ico")
        if os.path.isfile(icon_path):
            try:
                self.iconbitmap(icon_path)
            except tk.TclError:
                pass

    def px(self, value: float) -> int:
        """把 96 DPI 下的逻辑像素换算成当前缩放下的实际像素。"""
        return int(round(value * self._scale))

    def _apply_geometry(self) -> None:
        w, h = self.px(920), self.px(860)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        h = min(h, sh - self.px(40))
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - self.px(8))
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.minsize(self.px(820), self.px(700))

    def _setup_style(self) -> None:
        px = self.px
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("Panel.TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD_BG)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=(FONT, 17, "bold"))
        style.configure("Subtitle.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
        style.configure("Section.TLabel", background=CARD_BG, foreground=TEXT, font=(FONT, 10, "bold"))
        style.configure("Status.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
        style.configure("Footer.TLabel", background=BG, foreground="#8A94A3", font=(FONT, 8))

        style.configure("Accent.TButton", background=ACCENT, foreground="#FFFFFF",
                        font=(FONT, 12, "bold"), borderwidth=0, focusthickness=0,
                        padding=(px(26), px(10)))
        style.map("Accent.TButton",
                  background=[("active", ACCENT_HOVER), ("disabled", DISABLED_BG)],
                  foreground=[("disabled", "#F2F6FB")])

        style.configure("Ghost.TButton", background="#FFFFFF", foreground=TEXT,
                        font=(FONT, 9), bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                        borderwidth=1, focusthickness=0, padding=(px(12), px(6)))
        style.map("Ghost.TButton",
                  background=[("active", "#EEF2F7"), ("disabled", "#F3F5F8")],
                  foreground=[("disabled", "#A0A8B4")])

        style.configure("Panel.TEntry", fieldbackground="#FFFFFF", foreground=TEXT,
                        bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=px(6))

        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(px(10), px(4), 0, 0))
        style.configure("TNotebook.Tab", background="#E8EDF3", foreground=MUTED,
                        padding=(px(16), px(6)), font=(FONT, 9), borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", CARD_BG)], foreground=[("selected", ACCENT)])

        style.configure("Mem.Treeview", background=CARD_BG, fieldbackground=CARD_BG, foreground=TEXT,
                        font=(FONT, 9), rowheight=px(28), borderwidth=0, relief="flat")
        style.map("Mem.Treeview",
                  background=[("selected", SELECT_BG)], foreground=[("selected", TEXT)])
        style.configure("Mem.Treeview.Heading", background="#F1F4F8", foreground=MUTED,
                        font=(FONT, 9, "bold"), borderwidth=0, relief="flat",
                        padding=(px(6), px(5)))
        style.map("Mem.Treeview.Heading", background=[("active", "#E6EBF1")])

    # ------------------------------------------------------------------ 布局

    def _build_ui(self) -> None:
        px = self.px
        root = ttk.Frame(self, style="Panel.TFrame", padding=(px(22), px(14), px(22), px(10)))
        root.pack(fill="both", expand=True)
        self._build_header(root)
        self._build_memory_card(root)
        self._build_action_row(root)
        self._build_notebook(root)
        self._build_log_card(root)

    def _build_header(self, parent) -> None:
        px = self.px
        header = ttk.Frame(parent, style="Panel.TFrame")
        header.pack(fill="x", pady=(0, px(10)))
        left = ttk.Frame(header, style="Panel.TFrame")
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text="内存优化", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="开大型单机前点一下，把后台程序的闲置内存收回来；白名单里的程序不会被动到。",
                  style="Subtitle.TLabel").pack(anchor="w", pady=(px(3), 0))

        right = ttk.Frame(header, style="Panel.TFrame")
        right.pack(side="right", anchor="n")
        if self.admin:
            badge_text, badge_bg = "管理员 · 深度清理已解锁", GREEN
        else:
            badge_text, badge_bg = "普通权限", "#94A3B8"
        self.badge = tk.Label(right, text=badge_text, bg=badge_bg, fg="#FFFFFF",
                              font=(FONT, 8, "bold"), padx=px(9), pady=px(3))
        self.badge.pack(side="right", anchor="n")
        if not self.admin:
            self.btn_admin = ttk.Button(right, text="以管理员身份重启", style="Ghost.TButton",
                                        command=self.restart_as_admin)
            self.btn_admin.pack(side="right", padx=(0, px(8)), anchor="n")

    def _build_memory_card(self, parent) -> None:
        px = self.px
        card = tk.Frame(parent, bg=CARD_BG, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x")
        inner = tk.Frame(card, bg=CARD_BG)
        inner.pack(fill="x", padx=px(18), pady=px(14))

        top = tk.Frame(inner, bg=CARD_BG)
        top.pack(fill="x")
        self.lbl_percent = tk.Label(top, text="--%", bg=CARD_BG, fg=ACCENT,
                                    font=(FONT, 26, "bold"))
        self.lbl_percent.pack(side="left")
        tk.Label(top, text="内存占用", bg=CARD_BG, fg=MUTED, font=(FONT, 9)).pack(
            side="left", anchor="s", padx=(px(8), 0), pady=(0, px(10)))

        right = tk.Frame(top, bg=CARD_BG)
        right.pack(side="right")
        self.lbl_used = tk.Label(right, text="-- / --", bg=CARD_BG, fg=TEXT,
                                 font=(FONT, 14, "bold"))
        self.lbl_used.pack(anchor="e")
        tk.Label(right, text="已用 / 总内存", bg=CARD_BG, fg=MUTED, font=(FONT, 9)).pack(anchor="e")

        self._bar = tk.Canvas(inner, height=px(12), bg=CARD_BG, highlightthickness=0)
        self._bar.pack(fill="x", pady=(px(10), px(12)))
        self._bar.bind("<Configure>", lambda _e: self._draw_bar())

        stats = tk.Frame(inner, bg=CARD_BG)
        stats.pack(fill="x")
        captions = ("可用内存", "系统缓存（含待命页）", "已提交", "当前可整理进程")
        self._stat_labels: list[tk.Label] = []
        self._stat_captions: list[tk.Label] = []
        for i, caption in enumerate(captions):
            stats.grid_columnconfigure(i, weight=1, uniform="stat")
            cell = tk.Frame(stats, bg=CARD_BG)
            cell.grid(row=0, column=i, sticky="w", padx=(0 if i == 0 else px(8), 0))
            cap = tk.Label(cell, text=caption, bg=CARD_BG, fg=MUTED, font=(FONT, 9))
            cap.pack(anchor="w")
            val = tk.Label(cell, text="—", bg=CARD_BG, fg=TEXT, font=(FONT, 12, "bold"))
            val.pack(anchor="w", pady=(px(2), 0))
            self._stat_labels.append(val)
            self._stat_captions.append(cap)

    def _build_action_row(self, parent) -> None:
        px = self.px
        row = ttk.Frame(parent, style="Panel.TFrame")
        row.pack(fill="x", pady=(px(12), px(10)))
        self.btn_optimize = ttk.Button(row, text="一键优化", style="Accent.TButton",
                                       command=self.start_optimize)
        self.btn_optimize.pack(side="left")
        self.lbl_action = ttk.Label(row, text="", style="Status.TLabel",
                                    wraplength=px(470), justify="left")
        self.lbl_action.pack(side="left", padx=(px(14), px(8)))
        self.btn_refresh = ttk.Button(row, text="刷新 (F5)", style="Ghost.TButton",
                                      command=self.refresh_all)
        self.btn_refresh.pack(side="right")

    def _build_notebook(self, parent) -> None:
        px = self.px
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill="both", expand=True)
        self._build_process_tab()
        self._build_whitelist_tab()

    def _build_process_tab(self) -> None:
        px = self.px
        tab = tk.Frame(self.notebook, bg=CARD_BG)
        self.notebook.add(tab, text=" 进程列表 ")
        wrap = tk.Frame(tab, bg=CARD_BG)
        wrap.pack(fill="both", expand=True, padx=px(12), pady=px(10))

        toolbar = tk.Frame(wrap, bg=CARD_BG)
        toolbar.pack(fill="x")
        tk.Label(toolbar, text="筛选：", bg=CARD_BG, fg=MUTED, font=(FONT, 9)).pack(side="left")
        self.entry_filter = ttk.Entry(toolbar, textvariable=self.filter_var,
                                      style="Panel.TEntry", width=16)
        self.entry_filter.pack(side="left")
        self.filter_var.trace_add("write", lambda *_: self._render_process_tree())
        tk.Label(toolbar, text="选中后点右侧按钮，或直接双击进程切换白名单", bg=CARD_BG,
                 fg=MUTED, font=(FONT, 8)).pack(side="left", padx=(px(10), 0))

        self.btn_remove_wl = ttk.Button(toolbar, text="移出白名单", style="Ghost.TButton",
                                        command=self.remove_selected_from_whitelist)
        self.btn_remove_wl.pack(side="right")
        self.btn_add_wl = ttk.Button(toolbar, text="加入白名单", style="Ghost.TButton",
                                     command=self.add_selected_to_whitelist)
        self.btn_add_wl.pack(side="right", padx=(0, px(8)))

        tree_box = tk.Frame(wrap, bg=CARD_BG, highlightbackground=BORDER, highlightthickness=1)
        tree_box.pack(fill="both", expand=True, pady=(px(8), px(6)))
        columns = ("name", "ws", "status", "pid", "path")
        self.tree = ttk.Treeview(tree_box, columns=columns, show="headings",
                                 style="Mem.Treeview", selectmode="extended", height=10)
        heading_anchor = {"name": "w", "ws": "e", "status": "center", "pid": "e", "path": "w"}
        for col, title in PROC_HEADINGS.items():
            self.tree.heading(col, text=title, anchor=heading_anchor[col],
                              command=lambda c=col: self._sort_by(c))
        self.tree.column("name", width=px(185), minwidth=px(120), anchor="w", stretch=False)
        self.tree.column("ws", width=px(96), minwidth=px(80), anchor="e", stretch=False)
        self.tree.column("status", width=px(86), minwidth=px(70), anchor="center", stretch=False)
        self.tree.column("pid", width=px(64), minwidth=px(50), anchor="e", stretch=False)
        self.tree.column("path", width=px(330), minwidth=px(150), anchor="w", stretch=True)
        for status, color in STATUS_COLORS.items():
            self.tree.tag_configure(status, foreground=color)
        scroll = ttk.Scrollbar(tree_box, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Button-3>", self._on_tree_right_click)

        self.tree_menu = tk.Menu(self, tearoff=0, font=(FONT, 9))
        self.tree_menu.add_command(label="加入白名单", command=self.add_selected_to_whitelist)
        self.tree_menu.add_command(label="移出白名单", command=self.remove_selected_from_whitelist)
        self.tree_menu.add_separator()
        self.tree_menu.add_command(label="复制进程名", command=self.copy_selected_names)

        self.lbl_proc_summary = tk.Label(wrap, text="", bg=CARD_BG, fg=MUTED,
                                         font=(FONT, 9), anchor="w")
        self.lbl_proc_summary.pack(fill="x")

    def _build_whitelist_tab(self) -> None:
        px = self.px
        tab = tk.Frame(self.notebook, bg=CARD_BG)
        self.notebook.add(tab, text=" 白名单设置 ")
        wrap = tk.Frame(tab, bg=CARD_BG)
        wrap.pack(fill="both", expand=True, padx=px(14), pady=px(10))

        tk.Label(wrap, text="白名单里的程序在优化时不会被整理，内存保持原样。", bg=CARD_BG,
                 fg=TEXT, font=(FONT, 10)).pack(anchor="w")
        tk.Label(wrap, text="填程序名即可（如 Doubao.exe），支持通配符（如 chrome*.exe）；粘贴完整路径会自动取文件名。",
                 bg=CARD_BG, fg=MUTED, font=(FONT, 9)).pack(anchor="w", pady=(px(3), px(8)))

        tree_box = tk.Frame(wrap, bg=CARD_BG, highlightbackground=BORDER, highlightthickness=1)
        tree_box.pack(fill="both", expand=True)
        self.wl_tree = ttk.Treeview(tree_box, columns=("pattern", "matched", "ws"),
                                    show="headings", style="Mem.Treeview",
                                    selectmode="extended", height=7)
        self.wl_tree.heading("pattern", text="白名单条目（程序名）", anchor="w")
        self.wl_tree.heading("matched", text="当前匹配进程", anchor="center")
        self.wl_tree.heading("ws", text="这些进程占用内存", anchor="e")
        self.wl_tree.column("pattern", width=px(240), minwidth=px(140), anchor="w", stretch=True)
        self.wl_tree.column("matched", width=px(120), minwidth=px(90), anchor="center", stretch=False)
        self.wl_tree.column("ws", width=px(150), minwidth=px(100), anchor="e", stretch=False)
        scroll = ttk.Scrollbar(tree_box, orient="vertical", command=self.wl_tree.yview)
        self.wl_tree.configure(yscrollcommand=scroll.set)
        self.wl_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        add_row = tk.Frame(wrap, bg=CARD_BG)
        add_row.pack(fill="x", pady=(px(10), 0))
        tk.Label(add_row, text="添加程序名：", bg=CARD_BG, fg=TEXT, font=(FONT, 9)).pack(side="left")
        self.wl_entry = ttk.Entry(add_row, textvariable=self.wl_input_var,
                                  style="Panel.TEntry", width=26)
        self.wl_entry.pack(side="left", padx=(px(4), px(8)))
        self.wl_entry.bind("<Return>", lambda _e: self.add_whitelist_from_entry())
        self.btn_wl_add = ttk.Button(add_row, text="添加", style="Ghost.TButton",
                                     command=self.add_whitelist_from_entry)
        self.btn_wl_add.pack(side="left")
        self.btn_wl_remove = ttk.Button(add_row, text="移除选中", style="Ghost.TButton",
                                        command=self.remove_selected_whitelist_entries)
        self.btn_wl_remove.pack(side="right")
        self.btn_wl_default = ttk.Button(add_row, text="恢复默认", style="Ghost.TButton",
                                         command=self.restore_default_whitelist)
        self.btn_wl_default.pack(side="right", padx=(0, px(8)))

        self.lbl_wl_feedback = tk.Label(wrap, text="", bg=CARD_BG, fg=GREEN,
                                        font=(FONT, 9), anchor="w")
        self.lbl_wl_feedback.pack(fill="x", pady=(px(6), 0))

    def _build_log_card(self, parent) -> None:
        px = self.px
        card = tk.Frame(parent, bg=CARD_BG, highlightbackground=BORDER, highlightthickness=1)
        card.pack(fill="x", pady=(px(10), 0))
        inner = tk.Frame(card, bg=CARD_BG)
        inner.pack(fill="x", padx=px(14), pady=px(8))
        tk.Label(inner, text="优化记录", bg=CARD_BG, fg=TEXT, font=(FONT, 9, "bold")).pack(anchor="w")
        log_box = tk.Frame(inner, bg=CARD_BG)
        log_box.pack(fill="x", pady=(px(2), 0))
        self.log_text = tk.Text(log_box, height=5, bg=CARD_BG, fg=TEXT, font=(FONT, 9),
                                bd=0, highlightthickness=0, wrap="word", state="disabled",
                                cursor="arrow", spacing1=px(1), spacing3=px(1))
        log_scroll = ttk.Scrollbar(log_box, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="x", expand=True)
        log_scroll.pack(side="right", fill="y")

    # ------------------------------------------------------------------ 日志 / 状态提示

    def _append_log(self, text: str, timestamp: bool = True) -> None:
        line = f"{time.strftime('%H:%M:%S')}  {text}" if timestamp else f"          {text}"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        total_lines = int(self.log_text.index("end-1c").split(".")[0])
        if total_lines > 200:
            self.log_text.delete("1.0", f"{total_lines - 200}.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _restore_last_result_text(self) -> None:
        res = self.cfg.get("last_result") or {}
        if res.get("time"):
            parts = [f"上次优化：{res['time']}", f"整理 {core.format_bytes(res.get('trimmed_bytes', 0))}"]
            delta = res.get("avail_delta")
            if isinstance(delta, (int, float)):
                parts.append(f"可用内存 {core.format_delta(delta)}")
            self._flash_action("  ·  ".join(parts), MUTED, revert_ms=0)
        else:
            self._flash_action("准备就绪：点「一键优化」开始整理后台内存", MUTED, revert_ms=0)

    def _flash_action(self, text: str, color: str = MUTED, revert_ms: int | None = 6000) -> None:
        if self._flash_job:
            try:
                self.after_cancel(self._flash_job)
            except Exception:
                pass
            self._flash_job = None
        self.lbl_action.configure(text=text, foreground=color)
        if revert_ms:
            self._flash_job = self.after(revert_ms, self._restore_last_result_text)

    def _set_wl_feedback(self, text: str, color: str = GREEN) -> None:
        self.lbl_wl_feedback.configure(text=text, fg=color)

    # ------------------------------------------------------------------ 内存总览

    def refresh_overview(self) -> None:
        try:
            snap = core.get_memory_snapshot()
        except OSError:
            return
        self._mem_percent = snap.percent
        color = self._percent_color(snap.percent)
        self.lbl_percent.configure(text=f"{snap.percent:.0f}%", fg=color)
        self.lbl_used.configure(text=f"{core.format_bytes(snap.used)} / {core.format_bytes(snap.total)}")
        self._stat_labels[0].configure(text=core.format_bytes(snap.avail))
        self._stat_labels[1].configure(text=core.format_bytes(snap.cached))
        self._stat_labels[2].configure(
            text=f"{core.format_bytes(snap.commit_used)} / {core.format_bytes(snap.commit_limit)}"
        )
        self._draw_bar()

    def _tick_overview(self) -> None:
        self.refresh_overview()
        self._overview_job = self.after(2000, self._tick_overview)

    @staticmethod
    def _percent_color(pct: float) -> str:
        if pct >= 90:
            return DANGER
        if pct >= 75:
            return WARN
        return ACCENT

    def _draw_bar(self) -> None:
        canvas = self._bar
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w <= 2 or h <= 2:
            return
        canvas.create_rectangle(0, 0, w, h, fill="#E6ECF3", outline="")
        pct = max(0.0, min(100.0, self._mem_percent))
        fill = int(w * pct / 100.0)
        if fill > 0:
            canvas.create_rectangle(0, 0, max(fill, h), h,
                                    fill=self._percent_color(pct), outline="")

    # ------------------------------------------------------------------ 进程与白名单数据

    def refresh_all(self) -> None:
        if self.busy:
            return
        self.refresh_overview()
        self.refresh_processes()

    def refresh_processes(self) -> None:
        try:
            self.procs = core.enumerate_processes(self.cfg["whitelist"], self_pid=os.getpid())
        except OSError as exc:
            self._append_log(f"读取进程列表失败：{exc}")
            return
        self._compute_summary()
        self._render_process_tree()
        self._render_whitelist_tree()
        self._update_stats()

    def _compute_summary(self) -> None:
        summary: dict[str, tuple[int, int]] = {}
        for proc in self.procs:
            count, total = summary.get(proc.status, (0, 0))
            summary[proc.status] = (count + 1, total + proc.working_set)
        self._summary = summary

    def _update_stats(self) -> None:
        ok_count, ok_bytes = self._summary.get(core.STATUS_OK, (0, 0))
        self._stat_labels[3].configure(text=core.format_bytes(ok_bytes))
        self._stat_captions[3].configure(text=f"当前可整理进程（{ok_count} 个）")
        wl_count, wl_bytes = self._summary.get(core.STATUS_WHITELIST, (0, 0))
        prot_count = self._summary.get(core.STATUS_PROTECTED, (0, 0))[0]
        denied_count = self._summary.get(core.STATUS_DENIED, (0, 0))[0]
        self.lbl_proc_summary.configure(
            text=f"共 {len(self.procs)} 个进程 · 可整理 {ok_count} 个（{core.format_bytes(ok_bytes)}）"
                 f" · 白名单 {wl_count} 个（{core.format_bytes(wl_bytes)}）"
                 f" · 系统保护 {prot_count} 个 · 无权限 {denied_count} 个"
        )

    def _sort_by(self, col: str) -> None:
        if self._sort_key == col:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_key = col
            self._sort_reverse = col in ("ws", "pid")
        self._render_process_tree()

    def _update_headings(self) -> None:
        anchors = {"name": "w", "ws": "e", "status": "center", "pid": "e", "path": "w"}
        for col, title in PROC_HEADINGS.items():
            arrow = ""
            if col == self._sort_key:
                arrow = " ▼" if self._sort_reverse else " ▲"
            self.tree.heading(col, text=title + arrow, anchor=anchors[col])

    def _render_process_tree(self) -> None:
        keyword = self.filter_var.get().strip().lower()
        items = self.procs
        if keyword:
            items = [p for p in items if keyword in p.name.lower() or keyword in p.path.lower()]
        key = self._sort_key
        reverse = self._sort_reverse

        def sort_key(p: core.ProcessInfo):
            if key == "name":
                return (p.name.lower(), p.pid)
            if key == "ws":
                return (p.working_set, p.pid)
            if key == "status":
                return (core.STATUS_LABELS.get(p.status, ""), p.pid)
            if key == "pid":
                return p.pid
            return (p.path.lower(), p.pid)

        items = sorted(items, key=sort_key, reverse=reverse)
        selected_pids = set(self.tree.selection())
        top = self.tree.yview()[0]
        self.tree.delete(*self.tree.get_children())
        for proc in items:
            iid = str(proc.pid)
            self.tree.insert(
                "", "end", iid=iid,
                values=(proc.name, core.format_bytes(proc.working_set),
                        core.STATUS_LABELS.get(proc.status, proc.status), proc.pid, proc.path),
                tags=(proc.status,),
            )
        for iid in selected_pids:
            if self.tree.exists(iid):
                self.tree.selection_add(iid)
        self.tree.yview_moveto(top)
        self._update_headings()

    def _render_whitelist_tree(self) -> None:
        self.wl_tree.delete(*self.wl_tree.get_children())
        for index, raw in enumerate(self.cfg["whitelist"]):
            pattern = str(raw)
            matched = 0
            total_ws = 0
            for proc in self.procs:
                if core.is_whitelisted(proc.name, [pattern]):
                    matched += 1
                    total_ws += proc.working_set
            matched_text = f"{matched} 个" if matched else "未运行"
            self.wl_tree.insert("", "end", iid=f"wl{index}",
                                values=(pattern, matched_text,
                                        core.format_bytes(total_ws) if matched else "—"))

    def _selected_procs(self) -> list[core.ProcessInfo]:
        by_pid = {p.pid: p for p in self.procs}
        out = []
        for iid in self.tree.selection():
            try:
                proc = by_pid.get(int(iid))
            except ValueError:
                proc = None
            if proc:
                out.append(proc)
        return out

    # ------------------------------------------------------------------ 白名单操作

    def _save_cfg(self) -> None:
        try:
            core.save_config(self.config_path, self.cfg)
        except OSError as exc:
            self._append_log(f"保存配置失败：{exc}")

    def _add_names_to_whitelist(self, names: list[str]) -> None:
        wl = list(self.cfg["whitelist"])
        added_names: list[str] = []
        for name in dict.fromkeys(names):
            wl, added = core.add_to_whitelist(wl, name)
            if added:
                added_names.append(added)
        if not added_names:
            self._flash_action("已在白名单中，无需重复添加", MUTED)
            return
        self.cfg["whitelist"] = wl
        self._save_cfg()
        self.refresh_processes()
        matched = sum(1 for p in self.procs if core.is_whitelisted(p.name, added_names))
        message = f"已加入白名单：{'、'.join(added_names)}（当前 {matched} 个进程受保护）"
        self._flash_action(message, ACCENT)
        self._append_log(message)
        self._set_wl_feedback(message, GREEN)

    def _remove_names_from_whitelist(self, names: list[str]) -> None:
        wl = list(self.cfg["whitelist"])
        removed: list[str] = []
        for name in dict.fromkeys(names):
            new_wl = core.remove_from_whitelist(wl, name)
            if len(new_wl) != len(wl):
                removed.append(name)
            wl = new_wl
        if not removed:
            if any(core.is_whitelisted(n, self.cfg["whitelist"]) for n in names):
                message = "这些进程是由通配符条目匹配的，请到「白名单设置」页移除对应条目"
            else:
                message = "选中的进程不在白名单里"
            self._flash_action(message, WARN)
            return
        self.cfg["whitelist"] = wl
        self._save_cfg()
        self.refresh_processes()
        message = f"已移出白名单：{'、'.join(removed)}（下次优化会整理它们）"
        self._flash_action(message, MUTED)
        self._append_log(message)
        self._set_wl_feedback(message, MUTED)

    def add_selected_to_whitelist(self) -> None:
        if self.busy:
            return
        procs = self._selected_procs()
        if not procs:
            self._flash_action("先在进程列表里选中要保护的进程", WARN)
            return
        names: list[str] = []
        skipped_protected = 0
        for proc in procs:
            if proc.status == core.STATUS_PROTECTED:
                skipped_protected += 1
                continue
            if proc.status == core.STATUS_SELF:
                continue
            if proc.name not in names:
                names.append(proc.name)
        if not names:
            if skipped_protected:
                self._flash_action("系统关键进程本身就不会被整理，无需加入白名单", MUTED)
            return
        self._add_names_to_whitelist(names)

    def remove_selected_from_whitelist(self) -> None:
        if self.busy:
            return
        procs = self._selected_procs()
        if not procs:
            self._flash_action("先在进程列表里选中要移出的进程", WARN)
            return
        names = [p.name for p in procs if p.status == core.STATUS_WHITELIST]
        if not names:
            self._flash_action("选中的进程不在白名单里", WARN)
            return
        self._remove_names_from_whitelist(names)

    def _on_tree_double_click(self, event) -> None:
        if self.busy:
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        try:
            pid = int(iid)
        except ValueError:
            return
        proc = next((p for p in self.procs if p.pid == pid), None)
        if not proc:
            return
        if proc.status == core.STATUS_WHITELIST:
            self._remove_names_from_whitelist([proc.name])
        elif proc.status in (core.STATUS_OK, core.STATUS_DENIED):
            self._add_names_to_whitelist([proc.name])
        elif proc.status == core.STATUS_PROTECTED:
            self._flash_action(f"{proc.name} 是系统关键进程，本身就不会被整理", MUTED)
        else:
            self._flash_action("本工具自身的进程不会被整理", MUTED)

    def _on_tree_right_click(self, event) -> None:
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if iid not in self.tree.selection():
            self.tree.selection_set(iid)
            self.tree.focus(iid)
        try:
            self.tree_menu.tk_popup(event.x_root, event.y_root)
        finally:
            try:
                self.tree_menu.grab_release()
            except tk.TclError:
                pass

    def copy_selected_names(self) -> None:
        names = list(dict.fromkeys(p.name for p in self._selected_procs()))
        if not names:
            return
        self.clipboard_clear()
        self.clipboard_append("\n".join(names))
        self._flash_action(f"已复制：{'、'.join(names[:3])}{' 等' if len(names) > 3 else ''}", MUTED)

    def add_whitelist_from_entry(self) -> None:
        if self.busy:
            return
        text = self.wl_input_var.get()
        entry = core.normalize_whitelist_entry(text)
        if not entry:
            self._set_wl_feedback("请输入程序名，例如 Doubao.exe", WARN)
            return
        wl, added = core.add_to_whitelist(self.cfg["whitelist"], text)
        if not added:
            self._set_wl_feedback(f"「{entry}」已经在白名单里了", WARN)
            return
        self.cfg["whitelist"] = wl
        self._save_cfg()
        self.wl_input_var.set("")
        self.refresh_processes()
        matched = sum(1 for p in self.procs if core.is_whitelisted(p.name, [added]))
        if matched:
            message = f"已添加 {added}（当前匹配 {matched} 个正在运行的进程）"
        else:
            message = f"已添加 {added}（当前没有正在运行的同名进程，等它启动后生效）"
        self._set_wl_feedback(message, GREEN)
        self._append_log(message)

    def remove_selected_whitelist_entries(self) -> None:
        if self.busy:
            return
        entries: list[str] = []
        for iid in self.wl_tree.selection():
            if iid.startswith("wl"):
                try:
                    index = int(iid[2:])
                except ValueError:
                    continue
                if 0 <= index < len(self.cfg["whitelist"]):
                    entries.append(self.cfg["whitelist"][index])
        if not entries:
            self._set_wl_feedback("先在上面的列表里选中要移除的条目", WARN)
            return
        wl = list(self.cfg["whitelist"])
        for entry in entries:
            wl = core.remove_from_whitelist(wl, entry)
        self.cfg["whitelist"] = wl
        self._save_cfg()
        self.refresh_processes()
        message = f"已移除：{'、'.join(entries)}"
        self._set_wl_feedback(message, MUTED)
        self._append_log(message)

    def restore_default_whitelist(self) -> None:
        if self.busy:
            return
        message = ("恢复为默认白名单？\n\n默认包含：\n  " + "、".join(core.DEFAULT_WHITELIST)
                   + "\n\n你自己添加的条目会被移除。")
        if not messagebox.askyesno("恢复默认白名单", message, parent=self):
            return
        self.cfg["whitelist"] = list(core.DEFAULT_WHITELIST)
        self._save_cfg()
        self.refresh_processes()
        self._set_wl_feedback("已恢复默认白名单", GREEN)
        self._append_log("白名单已恢复为默认")

    # ------------------------------------------------------------------ 优化流程

    def start_optimize(self) -> None:
        if self.busy:
            return
        self.busy = True
        self.btn_optimize.state(["disabled"])
        self.btn_refresh.state(["disabled"])
        self._flash_action("正在优化，请稍候…", ACCENT, revert_ms=0)
        mode = "管理员模式：整理进程 + 清空待命缓存" if self.admin else "普通权限：整理后台进程"
        self._append_log(f"开始优化（{mode}）")
        whitelist = list(self.cfg["whitelist"])
        threading.Thread(target=self._optimize_worker, args=(whitelist,), daemon=True).start()

    def _optimize_worker(self, whitelist: list[str]) -> None:
        try:
            report = core.optimize_memory(
                whitelist, self_pid=os.getpid(), deep_clean=self.admin,
                progress=lambda msg: self._ui_queue.put(("progress", msg)),
            )
            self._ui_queue.put(("optimized", report))
        except Exception as exc:  # noqa: BLE001
            self._ui_queue.put(("error", f"{type(exc).__name__}: {exc}"))

    def _drain_queue(self) -> None:
        try:
            while True:
                kind, payload = self._ui_queue.get_nowait()
                if kind == "progress":
                    self.lbl_action.configure(text=payload, foreground=ACCENT)
                elif kind == "optimized":
                    self._on_optimized(payload)
                elif kind == "error":
                    self._on_optimize_error(payload)
        except queue.Empty:
            pass
        self._queue_job = self.after(100, self._drain_queue)

    def _on_optimized(self, report: core.OptimizeReport) -> None:
        self.busy = False
        self.btn_optimize.state(["!disabled"])
        self.btn_refresh.state(["!disabled"])
        b, a = report.before, report.after
        for line in _report_lines(report):
            self._append_log(line, timestamp=False)

        self.cfg["last_result"] = {
            "time": time.strftime("%Y-%m-%d %H:%M"),
            "trimmed_bytes": report.trimmed_bytes,
            "avail_delta": report.avail_delta,
            "elapsed_ms": report.elapsed_ms,
            "deep_clean": report.deep_clean_used,
        }
        self._save_cfg()

        self.refresh_overview()
        self.refresh_processes()
        summary = (f"优化完成：可用内存 {core.format_bytes(b.avail)} → {core.format_bytes(a.avail)}"
                   f"（{core.format_delta(report.avail_delta)}）")
        self._flash_action(summary, GREEN, revert_ms=15000)

    def _on_optimize_error(self, message: str) -> None:
        self.busy = False
        self.btn_optimize.state(["!disabled"])
        self.btn_refresh.state(["!disabled"])
        self._append_log(f"优化失败：{message}")
        self._flash_action("优化失败，详情见下方记录", DANGER, revert_ms=8000)
        messagebox.showerror("优化失败", f"优化过程中出错：\n\n{message}", parent=self)

    def restart_as_admin(self) -> None:
        if self.admin:
            return
        try:
            if _is_frozen():
                # 打包后的 exe：直接以管理员身份重新启动自己
                exe = sys.executable
                params = ""
                workdir = _app_dir()
            else:
                exe = sys.executable
                pythonw = os.path.join(os.path.dirname(exe), "pythonw.exe")
                if os.path.isfile(pythonw):
                    exe = pythonw
                script = os.path.abspath(__file__)
                params = f'"{script}"'
                workdir = os.path.dirname(script)
            shell32 = ctypes.WinDLL("shell32", use_last_error=True)
            shell32.ShellExecuteW.argtypes = [
                ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
            ]
            shell32.ShellExecuteW.restype = ctypes.c_void_p
            ret = shell32.ShellExecuteW(None, "runas", exe, params, workdir, 1)
            code = int(ret or 0)
            if code > 32:
                self._on_close()
            elif code == 5:
                messagebox.showinfo("已取消", "没有获得管理员授权，仍以普通权限运行。", parent=self)
            else:
                messagebox.showwarning(
                    "无法以管理员身份启动",
                    f"Windows 返回错误码 {code}。\n也可以右键「启动内存优化.bat」→「以管理员身份运行」。",
                    parent=self,
                )
        except Exception as exc:  # noqa: BLE001
            messagebox.showwarning(
                "无法以管理员身份启动",
                f"{type(exc).__name__}: {exc}\n也可以右键「启动内存优化.bat」→「以管理员身份运行」。",
                parent=self,
            )

    def report_callback_exception(self, exc, val, tb) -> None:
        _write_error_log("".join(traceback.format_exception(exc, val, tb)))
        try:
            messagebox.showerror("出错了", f"程序遇到错误：\n{val}", parent=self)
        except Exception:
            pass

    def _on_close(self) -> None:
        for job in (self._overview_job, self._queue_job, self._flash_job):
            if job:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
        self.destroy()


# ---------------------------------------------------------------------------
# 命令行与入口
# ---------------------------------------------------------------------------

def run_cli_debug() -> int:
    snap = core.get_memory_snapshot()
    print(f"内存：已用 {core.format_bytes(snap.used)} / {core.format_bytes(snap.total)}（{snap.percent:.1f}%）"
          f"  可用 {core.format_bytes(snap.avail)}  系统缓存 {core.format_bytes(snap.cached)}"
          f"  已提交 {core.format_bytes(snap.commit_used)} / {core.format_bytes(snap.commit_limit)}")
    cfg = core.load_config(_config_path())
    procs = core.enumerate_processes(cfg["whitelist"], self_pid=os.getpid())
    counts: dict[str, list[int]] = {}
    for proc in procs:
        item = counts.setdefault(proc.status, [0, 0])
        item[0] += 1
        item[1] += proc.working_set
    order = (core.STATUS_OK, core.STATUS_WHITELIST, core.STATUS_PROTECTED, core.STATUS_DENIED, core.STATUS_SELF)
    print("进程：" + "  ".join(
        f"{core.STATUS_LABELS[s]} {counts[s][0]} 个（{core.format_bytes(counts[s][1])}）"
        for s in order if s in counts
    ))
    print(f"白名单：{'、'.join(cfg['whitelist'])}")
    print("前 20 个进程（按内存占用）：")
    for proc in procs[:20]:
        label = core.STATUS_LABELS.get(proc.status, proc.status)
        print(f"  {label:<4} {proc.working_set / (1 << 20):8.1f} MB  {proc.pid:>6}  {proc.name:<26} {proc.path}")
    return 0


def run_cli_optimize() -> int:
    cfg = core.load_config(_config_path())
    print("开始优化（管理员模式）…" if core.is_admin() else "开始优化（普通权限）…")
    report = core.optimize_memory(cfg["whitelist"], self_pid=os.getpid(),
                                  progress=lambda msg: print("  " + msg))
    for line in _report_lines(report):
        print(line)
    return 0


def _prepare_bundled_tcl() -> None:
    """当前 Python 运行时缺少 Tcl/Tk 脚本库时，使用随工具附带的 runtime 目录。

    打包成 exe 后，Tcl/Tk 由 PyInstaller 收集并在其启动钩子里自动设置，这里只在脚本方式运行时生效。
    """
    base = _resource_dir()
    tcl_dir = os.path.join(base, "runtime", "tcl8.6")
    tk_dir = os.path.join(base, "runtime", "tk8.6")
    if not os.environ.get("TCL_LIBRARY") and os.path.isdir(tcl_dir):
        os.environ["TCL_LIBRARY"] = tcl_dir
    if not os.environ.get("TK_LIBRARY") and os.path.isdir(tk_dir):
        os.environ["TK_LIBRARY"] = tk_dir


def main() -> None:
    cli_args = ("--help", "-h", "--debug", "--optimize")
    if any(a in sys.argv for a in cli_args):
        if _is_frozen():
            # 窗口版 exe 没有控制台，命令行参数只在脚本方式（python memory_optimizer.py --debug）下可用
            return
        if "--help" in sys.argv or "-h" in sys.argv:
            print("用法：python memory_optimizer.py [--debug | --optimize]")
            print("  （不带参数）启动桌面界面；--debug 打印内存与进程归类；--optimize 不开界面执行一次优化")
            return
        if "--debug" in sys.argv:
            run_cli_debug()
            return
        if "--optimize" in sys.argv:
            run_cli_optimize()
            return

    # 高 DPI 适配，避免界面发虚
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    _prepare_bundled_tcl()
    try:
        app = MemoryOptimizerApp()
        app.mainloop()
    except Exception:
        detail = traceback.format_exc()
        _write_error_log(detail)
        try:
            ctypes.windll.user32.MessageBoxW(None, f"启动失败：\n\n{detail[-1500:]}", APP_TITLE, 0x10)
        except Exception:
            pass


if __name__ == "__main__":
    main()