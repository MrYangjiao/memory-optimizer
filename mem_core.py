# -*- coding: utf-8 -*-
"""内存优化核心逻辑（Windows，纯标准库 + ctypes，无第三方依赖）。

主要能力：
- get_memory_snapshot()  读取内存总体状态（总量 / 已用 / 可用 / 系统缓存 / 提交）
- enumerate_processes()  枚举进程及其工作集与状态（可整理 / 白名单 / 系统保护 / 无权限）
- trim_process()         整理单个进程的工作集（EmptyWorkingSet）
- optimize_memory()      一键优化：整理所有可整理进程；管理员模式下再清空待命缓存
- 白名单：normalize_whitelist_entry / is_whitelisted / load_config / save_config

说明：本文件只负责逻辑，不依赖 tkinter，方便单独测试或命令行调用。
"""

from __future__ import annotations

import ctypes
import fnmatch
import json
import os
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

# ---------------------------------------------------------------------------
# Win32 绑定
# ---------------------------------------------------------------------------

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_psapi = ctypes.WinDLL("psapi", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")

# 进程访问权限
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_SET_QUOTA = 0x0100
TRIM_ACCESS = PROCESS_QUERY_INFORMATION | PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_PATH = 260

# NtSetSystemInformation 的 SystemMemoryListInformation 信息类
SYSTEM_MEMORY_LIST_INFORMATION = 80
MEMORY_FLUSH_MODIFIED_LIST = 3
MEMORY_PURGE_STANDBY_LIST = 4
MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST = 5

# 进程状态
STATUS_OK = "ok"                # 可整理
STATUS_WHITELIST = "whitelist"  # 白名单
STATUS_PROTECTED = "protected"  # 系统关键进程
STATUS_SELF = "self"            # 本工具自身
STATUS_DENIED = "denied"        # 无权限（普通权限下多为系统/其他账户进程）

STATUS_LABELS = {
    STATUS_OK: "可整理",
    STATUS_WHITELIST: "白名单",
    STATUS_PROTECTED: "系统保护",
    STATUS_SELF: "本工具",
    STATUS_DENIED: "无权限",
}

# 默认白名单（用户可在界面里增删）：
# - Doubao.exe：豆包的所有进程，优化时保持原样
# - explorer.exe：桌面/任务栏外壳，整理它会让任务栏短暂发卡
# - 输入法相关：整理输入法进程会让打字短暂卡顿
DEFAULT_WHITELIST = [
    "Doubao.exe",
    "explorer.exe",
    "ctfmon.exe",
    "TextInputHost.exe",
    "ChsIME.exe",
    "ImeService.exe",
]

# 系统关键进程：无论白名单怎么设，都绝不整理
SYSTEM_PROTECTED = {
    "system", "system idle process", "idle", "registry", "[system process]",
    "memory compression", "memcompression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsm.exe", "fontdrvhost.exe",
    "dwm.exe", "svchost.exe", "audiodg.exe", "wudfhost.exe",
    "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe",
}

CONFIG_VERSION = 1


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class PERFORMANCE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("CommitTotal", ctypes.c_size_t),
        ("CommitLimit", ctypes.c_size_t),
        ("CommitPeak", ctypes.c_size_t),
        ("PhysicalTotal", ctypes.c_size_t),
        ("PhysicalAvailable", ctypes.c_size_t),
        ("SystemCache", ctypes.c_size_t),
        ("KernelTotal", ctypes.c_size_t),
        ("KernelPaged", ctypes.c_size_t),
        ("KernelNonpaged", ctypes.c_size_t),
        ("PageSize", ctypes.c_size_t),
        ("HandleCount", wintypes.DWORD),
        ("ProcessCount", wintypes.DWORD),
        ("ThreadCount", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wintypes.DWORD)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


_kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
_kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL

_psapi.GetPerformanceInfo.argtypes = [ctypes.POINTER(PERFORMANCE_INFORMATION), wintypes.DWORD]
_psapi.GetPerformanceInfo.restype = wintypes.BOOL

_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.GetCurrentProcess.argtypes = []
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE

_psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
_psapi.GetProcessMemoryInfo.restype = wintypes.BOOL

_kernel32.K32EmptyWorkingSet.argtypes = [wintypes.HANDLE]
_kernel32.K32EmptyWorkingSet.restype = wintypes.BOOL

_kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wintypes.BOOL
_kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wintypes.BOOL
_kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
]
_kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

_ntdll.NtSetSystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
_ntdll.NtSetSystemInformation.restype = ctypes.c_long

_advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
_advapi32.OpenProcessToken.restype = wintypes.BOOL
_advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(_LUID)]
_advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
_advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(_TOKEN_PRIVILEGES),
    wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
]
_advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------

@dataclass
class MemorySnapshot:
    """某一时刻的内存概况（单位：字节）。"""

    total: int = 0
    avail: int = 0
    percent: float = 0.0
    cached: int = 0        # 系统缓存（含待命页）
    commit_used: int = 0   # 已提交
    commit_limit: int = 0  # 提交上限

    @property
    def used(self) -> int:
        return self.total - self.avail


@dataclass
class ProcessInfo:
    pid: int
    name: str
    working_set: int = 0
    private: int = 0
    path: str = ""
    accessible: bool = False
    status: str = STATUS_OK


@dataclass
class TrimResult:
    pid: int
    name: str
    before: int
    after: int
    ok: bool
    freed: int = 0
    error: str = ""


@dataclass
class OptimizeReport:
    before: MemorySnapshot
    after: MemorySnapshot
    trimmed_count: int = 0
    trimmed_bytes: int = 0
    skipped_whitelist_count: int = 0
    skipped_whitelist_bytes: int = 0
    skipped_protected_count: int = 0
    failed_count: int = 0              # 无权限 + 整理失败
    deep_clean_used: bool = False
    flush_status: int | None = None
    purge_low_status: int | None = None
    purge_status: int | None = None
    savings_by_name: list[tuple[str, int]] = field(default_factory=list)
    elapsed_ms: int = 0
    finished_at: str = ""

    @property
    def avail_delta(self) -> int:
        return self.after.avail - self.before.avail

    @property
    def cached_released(self) -> int:
        return max(0, self.before.cached - self.after.cached)

    @property
    def deep_clean_ok(self) -> bool:
        return self.deep_clean_used and self.purge_status == 0


# ---------------------------------------------------------------------------
# 格式化工具
# ---------------------------------------------------------------------------

def format_bytes(n: float) -> str:
    """把字节数格式化成易读文本，例如 1.62 GB / 236 MB。"""
    n = float(n or 0)
    if n >= 1 << 30:
        return f"{n / (1 << 30):.2f} GB"
    if n >= 1 << 20:
        return f"{n / (1 << 20):.0f} MB"
    if n >= 1024:
        return f"{n / 1024:.0f} KB"
    return f"{int(n)} B"


def format_delta(n: float) -> str:
    """带正负号的变化量，例如 +1.62 GB / -120 MB / 0 B。"""
    if n > 0:
        return "+" + format_bytes(n)
    if n < 0:
        return "-" + format_bytes(-n)
    return "0 B"


def ntstatus_message(status: int | None) -> str:
    """把 NTSTATUS 返回码翻译成中文提示。"""
    if status is None:
        return "未执行"
    s = int(status) & 0xFFFFFFFF
    if s == 0:
        return "成功"
    if s == 0xC0000061:
        return "权限不足（需要管理员）"
    if s == 0xC0000022:
        return "访问被拒绝（需要管理员）"
    return f"失败（0x{s:08X}）"


# ---------------------------------------------------------------------------
# 权限
# ---------------------------------------------------------------------------

def is_admin() -> bool:
    """当前进程是否以管理员身份运行。"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_privilege(name: str) -> bool:
    """在当前进程令牌里启用指定权限（令牌里本来没有该权限时返回 False）。"""
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
        _kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)
    ):  # TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
        return False
    try:
        luid = _LUID()
        if not _advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = _TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = 0x0002  # SE_PRIVILEGE_ENABLED
        ctypes.set_last_error(0)
        ok = _advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        # AdjustTokenPrivileges 即使权限不存在也会返回 TRUE，要看最后错误码
        return bool(ok) and ctypes.get_last_error() == 0
    finally:
        _kernel32.CloseHandle(token)


def enable_admin_privileges() -> dict[str, bool]:
    """管理员模式下启用调试/性能配置/内存配额权限，用于访问更多进程与清空待命缓存。"""
    result: dict[str, bool] = {}
    for name in ("SeDebugPrivilege", "SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege"):
        result[name] = enable_privilege(name)
    return result


# ---------------------------------------------------------------------------
# 内存状态
# ---------------------------------------------------------------------------

def get_memory_snapshot() -> MemorySnapshot:
    """读取当前系统内存状态。"""
    ms = MEMORYSTATUSEX()
    ms.dwLength = ctypes.sizeof(ms)
    if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
        raise OSError(ctypes.get_last_error(), "GlobalMemoryStatusEx 调用失败")

    pi = PERFORMANCE_INFORMATION()
    pi.cb = ctypes.sizeof(pi)
    has_perf = bool(_psapi.GetPerformanceInfo(ctypes.byref(pi), pi.cb))
    page = int(pi.PageSize) or 4096

    total = int(ms.ullTotalPhys)
    avail = int(ms.ullAvailPhys)
    return MemorySnapshot(
        total=total,
        avail=avail,
        percent=(total - avail) * 100.0 / total if total else 0.0,
        cached=int(pi.SystemCache) * page if has_perf else 0,
        commit_used=int(pi.CommitTotal) * page if has_perf else 0,
        commit_limit=int(pi.CommitLimit) * page if has_perf else 0,
    )


# ---------------------------------------------------------------------------
# 白名单
# ---------------------------------------------------------------------------

def normalize_whitelist_entry(text: str) -> str:
    """把用户输入整理成白名单条目。

    - 去掉空白与引号；粘贴完整路径（如 D:\\Doubao\\app\\Doubao.exe）时只取文件名
    - 没写扩展名的自动补 .exe（如 doubao -> doubao.exe；chrome* -> chrome*.exe）
    - 支持通配符 * 和 ?（如 chrome*.exe）
    """
    text = (text or "").strip().strip('"').strip("'").strip()
    if not text:
        return ""
    if "\\" in text or "/" in text:
        text = text.replace("/", "\\").rstrip("\\").split("\\")[-1].strip()
    if not text:
        return ""
    if "." not in text:
        text += ".exe"
    return text


def is_whitelisted(name: str, whitelist: Iterable[str]) -> bool:
    """进程名是否命中白名单（不区分大小写，支持通配符）。"""
    low = (name or "").lower()
    if not low:
        return False
    for pattern in whitelist:
        p = str(pattern).strip().lower()
        if p and fnmatch.fnmatchcase(low, p):
            return True
    return False


def is_system_protected(name: str) -> bool:
    """是否系统关键进程（永远不整理）。"""
    low = (name or "").strip().lower()
    return (not low) or low in SYSTEM_PROTECTED


def add_to_whitelist(whitelist: Sequence[str], text: str) -> tuple[list[str], str]:
    """返回 (新列表, 实际新增的条目)；重复或无效输入时新增条目为空字符串。"""
    entry = normalize_whitelist_entry(text)
    if not entry:
        return list(whitelist), ""
    existing = {str(w).strip().lower() for w in whitelist}
    if entry.lower() in existing:
        return list(whitelist), ""
    return [*whitelist, entry], entry


def remove_from_whitelist(whitelist: Sequence[str], entry: str) -> list[str]:
    """按条目名（不区分大小写）移除。"""
    target = (entry or "").strip().lower()
    return [w for w in whitelist if str(w).strip().lower() != target]


def default_config() -> dict:
    return {"version": CONFIG_VERSION, "whitelist": list(DEFAULT_WHITELIST), "last_result": None}


def load_config(path: str) -> dict:
    """读取配置；文件不存在或损坏时返回默认配置。"""
    cfg = default_config()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        return cfg
    except (OSError, ValueError):
        return cfg
    if isinstance(raw, dict):
        wl = raw.get("whitelist")
        if isinstance(wl, list):
            cfg["whitelist"] = [str(x).strip() for x in wl if isinstance(x, str) and str(x).strip()]
        if isinstance(raw.get("last_result"), dict):
            cfg["last_result"] = raw["last_result"]
    return cfg


def save_config(path: str, cfg: dict) -> None:
    """原子写入配置文件。"""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# 进程枚举与整理
# ---------------------------------------------------------------------------

def _iter_process_entries() -> list[tuple[int, str]]:
    """用 Toolhelp 快照列出 (pid, 进程名)。"""
    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        raise OSError(ctypes.get_last_error(), "CreateToolhelp32Snapshot 调用失败")
    items: list[tuple[int, str]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            items.append((int(entry.th32ProcessID), entry.szExeFile))
            ok = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)
    return items


def _get_process_memory(handle) -> tuple[int, int] | None:
    """返回 (工作集大小, 私有提交大小)。"""
    counters = PROCESS_MEMORY_COUNTERS_EX()
    counters.cb = ctypes.sizeof(counters)
    if not _psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
        return None
    return int(counters.WorkingSetSize), int(counters.PrivateUsage)


def _get_process_path(handle) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    size = wintypes.DWORD(len(buf))
    if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return buf.value
    return ""


def _query_process(pid: int, name: str) -> ProcessInfo:
    info = ProcessInfo(pid=pid, name=name or "")
    handle = _kernel32.OpenProcess(TRIM_ACCESS, False, pid)
    if handle:
        try:
            mem = _get_process_memory(handle)
            if mem:
                info.working_set, info.private = mem
            info.path = _get_process_path(handle)
            info.accessible = True
        finally:
            _kernel32.CloseHandle(handle)
    else:
        # 没有整理权限时，用受限查询权限尽量读出它的内存占用和路径
        handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            try:
                mem = _get_process_memory(handle)
                if mem:
                    info.working_set, info.private = mem
                info.path = _get_process_path(handle)
            finally:
                _kernel32.CloseHandle(handle)
    return info


def classify_process(name: str, pid: int, accessible: bool, whitelist: Iterable[str],
                     self_pid: int | None = None) -> str:
    """给进程归类：protected / self / whitelist / ok / denied。"""
    if is_system_protected(name):
        return STATUS_PROTECTED
    if self_pid is not None and pid == self_pid:
        return STATUS_SELF
    if is_whitelisted(name, whitelist):
        return STATUS_WHITELIST
    return STATUS_OK if accessible else STATUS_DENIED


def enumerate_processes(whitelist: Iterable[str] = (), self_pid: int | None = None) -> list[ProcessInfo]:
    """枚举当前所有进程，附带工作集、路径和归类状态。按内存占用从大到小排序。"""
    self_pid = os.getpid() if self_pid is None else self_pid
    wl = list(whitelist)
    result: list[ProcessInfo] = []
    for pid, name in _iter_process_entries():
        info = _query_process(pid, name)
        info.status = classify_process(info.name, info.pid, info.accessible, wl, self_pid)
        result.append(info)
    result.sort(key=lambda p: (-p.working_set, p.name.lower(), p.pid))
    return result


def trim_process(pid: int, name: str = "", before_ws: int = 0) -> TrimResult:
    """整理单个进程的工作集：把它的闲置物理页交还给系统（进程本身不受影响）。"""
    handle = _kernel32.OpenProcess(TRIM_ACCESS, False, pid)
    if not handle:
        err = ctypes.get_last_error()
        return TrimResult(pid=pid, name=name, before=before_ws, after=before_ws,
                          ok=False, freed=0, error=f"无法打开进程（错误码 {err}）")
    try:
        if before_ws <= 0:
            mem = _get_process_memory(handle)
            before_ws = mem[0] if mem else 0
        ctypes.set_last_error(0)
        ok = bool(_kernel32.K32EmptyWorkingSet(handle))
        err = 0 if ok else ctypes.get_last_error()
        mem = _get_process_memory(handle)
        after_ws = mem[0] if mem else before_ws
        freed = max(0, before_ws - after_ws)
        return TrimResult(pid=pid, name=name, before=before_ws, after=after_ws, ok=ok,
                          freed=freed if ok else 0,
                          error="" if ok else f"整理失败（错误码 {err}）")
    finally:
        _kernel32.CloseHandle(handle)


def set_memory_list_command(command: int) -> int:
    """调用 NtSetSystemInformation 执行系统内存链表操作，返回 NTSTATUS（0 表示成功）。"""
    cmd = ctypes.c_int(command)
    return int(_ntdll.NtSetSystemInformation(
        SYSTEM_MEMORY_LIST_INFORMATION, ctypes.byref(cmd), ctypes.sizeof(cmd)
    ))


def deep_clean_memory() -> dict[str, int]:
    """深度清理：把已修改页写回磁盘，再清空待命缓存。需要管理员权限。

    返回各步骤的 NTSTATUS：flush_modified / purge_low_priority_standby / purge_standby
    """
    if is_admin():
        enable_admin_privileges()
    statuses: dict[str, int] = {}
    statuses["flush_modified"] = set_memory_list_command(MEMORY_FLUSH_MODIFIED_LIST)
    statuses["purge_low_priority_standby"] = set_memory_list_command(MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST)
    statuses["purge_standby"] = set_memory_list_command(MEMORY_PURGE_STANDBY_LIST)
    return statuses


def optimize_memory(whitelist: Iterable[str] = (), self_pid: int | None = None,
                    deep_clean: bool | None = None,
                    progress: Callable[[str], None] | None = None) -> OptimizeReport:
    """一键优化。

    1. 读取优化前内存状态
    2. 逐个整理「可整理」进程的工作集（跳过白名单 / 系统保护 / 本工具 / 无权限）
    3. 管理员模式下（deep_clean 默认跟随权限）再清空待命缓存
    4. 等待片刻读取优化后状态，生成报告
    """
    started = time.perf_counter()
    self_pid = os.getpid() if self_pid is None else self_pid
    wl = list(whitelist)
    admin = is_admin()
    deep_clean = admin if deep_clean is None else bool(deep_clean and admin)
    notify = progress or (lambda _msg: None)

    if admin:
        enable_admin_privileges()

    before = get_memory_snapshot()
    notify("正在扫描进程…")
    processes = enumerate_processes(wl, self_pid=self_pid)

    report = OptimizeReport(before=before, after=before)
    savings: dict[str, int] = {}
    step = 0
    for proc in processes:
        if proc.status == STATUS_WHITELIST:
            report.skipped_whitelist_count += 1
            report.skipped_whitelist_bytes += proc.working_set
        elif proc.status == STATUS_PROTECTED:
            report.skipped_protected_count += 1
        elif proc.status == STATUS_SELF:
            continue
        elif proc.status == STATUS_DENIED:
            report.failed_count += 1
        else:
            res = trim_process(proc.pid, proc.name, proc.working_set)
            step += 1
            if res.ok:
                report.trimmed_count += 1
                report.trimmed_bytes += res.freed
                if res.freed > 0:
                    savings[proc.name] = savings.get(proc.name, 0) + res.freed
            else:
                report.failed_count += 1
            if step % 15 == 0:
                notify(f"正在整理进程…（已整理 {step} 个）")

    if deep_clean:
        notify("正在清空待命缓存…")
        statuses = deep_clean_memory()
        report.deep_clean_used = True
        report.flush_status = statuses.get("flush_modified")
        report.purge_low_status = statuses.get("purge_low_priority_standby")
        report.purge_status = statuses.get("purge_standby")

    report.after = _settle_snapshot() if (report.trimmed_bytes > 0 or deep_clean) else get_memory_snapshot()
    report.savings_by_name = sorted(savings.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    report.elapsed_ms = int((time.perf_counter() - started) * 1000)
    report.finished_at = time.strftime("%Y-%m-%d %H:%M:%S")
    return report


def _settle_snapshot(max_wait: float = 3.0) -> MemorySnapshot:
    """整理后，系统的「已修改页」会被后台逐步写回磁盘，可用内存随之上升。

    每隔 0.3 秒看一次，连续两次涨幅都不足 48 MB（且至少等了 0.9 秒）就认为稳定；
    最多等 max_wait 秒。
    """
    start = time.perf_counter()
    last = get_memory_snapshot()
    stable_rounds = 0
    while time.perf_counter() - start < max_wait:
        time.sleep(0.3)
        cur = get_memory_snapshot()
        if cur.avail - last.avail < 48 * 1024 * 1024:
            stable_rounds += 1
        else:
            stable_rounds = 0
        last = cur
        if stable_rounds >= 2 and time.perf_counter() - start >= 0.9:
            break
    return last