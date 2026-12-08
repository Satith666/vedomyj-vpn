"""«Выгрузить процессы»: остановить всё, что программа запускала, и добить зависшие процессы.

Бывает, что ядро, мост sing-box, tun2proxy, zapret (winws) или ByeDPI остаются висеть после сбоя, мешают
следующему запуску или держат порт. Кнопка выключает VPN, AmneziaWG и ускорение как обычно, а потом ищет
оставшиеся процессы и закрывает только наши: по полному пути к файлу (в папке программы), а не по имени —
чужой xray.exe (например, другой VPN-программы) не трогается. Процессы с правами администратора (zapret,
TUN) закрывает помощник — по тому же списку путей.
"""

from __future__ import annotations

# сами функции — в помощнике (он запускается отдельным файлом и не может импортировать остальную программу)
from .admin_helper import find_own, kill_pid as kill, list_processes  # noqa: E402,F401

import json  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402

from .admin_helper import pid_alive  # noqa: E402

IS_WINDOWS = sys.platform == "win32"


# ---------- 1.35: «Проверка всего» не оставляет после себя процессов ----------
# Раньше: закрыли окно проверки крестиком — Python умирал сразу, а Xray, ByeDPI и туннель AmneziaWG оставались
# работать в фоне (и держали порты основной программы), а копия папки data с подписками — на диске.
# Теперь: (1) все процессы, запущенные проверкой, — в «задании» Windows, которое закрывается вместе с ней;
# (2) на закрытие окна — быстрая уборка; (3) что всё же осталось, убирает основная программа при запуске.

def kill_children_on_exit():
    """Поместить этот процесс в задание Windows «закрыть всех вместе со мной»: всё, что он запустит
    (без флага CREATE_BREAKAWAY_FROM_JOB), закроется, как только он завершится — даже аварийно.
    Возвращает дескриптор (его нельзя закрывать) или None."""
    if not IS_WINDOWS:
        return None
    import ctypes
    from ctypes import wintypes

    class BASIC(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class IO(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                   "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class EXTENDED(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BASIC), ("IoInfo", IO), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = EXTENDED()
    info.BasicLimitInformation.LimitFlags = 0x2000 | 0x0800  # KILL_ON_JOB_CLOSE | BREAKAWAY_OK
    if not k32.SetInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info)):
        return None
    if not k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(k32.GetCurrentProcess())):
        return None
    return job


BREAKAWAY = 0x01000000  # CREATE_BREAKAWAY_FROM_JOB — для того, что должно пережить проверку (Блокнот с отчётом)


def on_console_close(cleanup) -> object:
    """Закрытие окна консоли крестиком (а также выход из Windows): успеть выполнить cleanup — у Windows на это
    около 5 секунд. Ctrl+C не перехватывается — он остаётся обычной остановкой (KeyboardInterrupt).
    Возвращает обработчик (ссылку нужно хранить)."""
    if not IS_WINDOWS:
        return None
    import ctypes
    from ctypes import wintypes
    proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

    def handler(event):
        if event in (2, 5, 6):  # CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
            try:
                cleanup()
            except Exception:  # noqa: BLE001 — уборка на выходе: падать здесь некуда
                pass
            return True
        return False
    h = proto(handler)
    ctypes.windll.kernel32.SetConsoleCtrlHandler(h, True)
    return h


def livecheck_dir(app_dir: str) -> str:
    return os.path.join(app_dir, "data", "livecheck")


def livecheck_mark(app_dir: str) -> str:
    return os.path.join(livecheck_dir(app_dir), "running.json")


def write_livecheck_mark(app_dir: str, **extra) -> None:
    path = livecheck_mark(app_dir)
    data = read_livecheck_mark(app_dir) or {}
    data.update(extra, pid=os.getpid(), ts=int(time.time()))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def read_livecheck_mark(app_dir: str) -> dict | None:
    try:
        with open(livecheck_mark(app_dir), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def livecheck_state(app_dir: str) -> str:
    """"running" — «Проверка всего» идёт сейчас; "leftover" — её прервали и что-то могло остаться; "" — нет."""
    mark = read_livecheck_mark(app_dir)
    if mark is None:
        return "leftover" if os.path.isdir(livecheck_dir(app_dir)) else ""
    try:
        pid = int(mark.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    if pid > 0 and pid != os.getpid() and pid_alive(pid) and _is_python(pid):
        return "running"
    return "leftover"


def _is_python(pid: int) -> bool:
    """Номер процесса мог достаться другой программе — «проверка идёт», только если это Python."""
    name = ""
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            buf = ctypes.create_unicode_buffer(1024)
            size = wintypes.DWORD(1024)
            if k32.QueryFullProcessImageNameW(wintypes.HANDLE(h), 0, buf, ctypes.byref(size)):
                name = buf.value
        finally:
            k32.CloseHandle(wintypes.HANDLE(h))
    else:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                name = f.read().split(b"\0")[0].decode("utf-8", "replace")
        except OSError:
            return False
    return os.path.basename(name).lower().startswith(("python", "py"))


def kill_in_dir(folder: str, skip=None, procs=None, killer=None) -> list[str]:
    """Закрыть процессы, запущенные из файлов в этой папке (у нас — bin: Xray, sing-box, ByeDPI…).
    Возвращает имена закрытых. Процессы с правами администратора так не закрыть — их закрывает помощник,
    а он сам всё останавливает, когда закрывается программа, что его запустила."""
    base = os.path.normcase(os.path.abspath(folder)) + os.sep
    procs = list_processes() if procs is None else procs
    done = []
    for pid, path in procs:
        if pid in (skip or set()) or not path:
            continue
        if os.path.normcase(os.path.abspath(path)).startswith(base) and kill(pid, killer):
            done.append(os.path.basename(path))
    return done
