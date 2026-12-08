"""1.34: наименьший размер окна программы.

Окно — это браузер (Edge/Chrome в режиме приложения), у него нельзя задать «не уже N». Без этого окно можно
сжать до 200 px: панель подключения ломается, появляются полосы прокрутки. Поэтому программа сама следит за своим
окном (заголовок «Enigma», процесс браузера) и, когда человек отпустил мышь, возвращает ширину и высоту до
наименьших. Развёрнутое и свёрнутое окно не трогается. Работает только в Windows.
"""

from __future__ import annotations

import os
import threading
import time

from . import APP_NAME

MIN_W, MIN_H = 440, 520  # в точках интерфейса (при масштабе Windows 100 %), рамка окна — внутри
COMPACT_W, COMPACT_H = 470, 860  # 1.34.3: компактный вид (кнопка в шапке) — одна колонка, листается вниз
FULL_W, FULL_H = 1180, 760       # полный вид по умолчанию (если прежний размер не запомнен)
BROWSERS = ("msedge.exe", "chrome.exe", "brave.exe", "vivaldi.exe", "opera.exe", "browser.exe", "chromium.exe")


def needed(w: int, h: int, scale: float, min_w: int = MIN_W, min_h: int = MIN_H) -> tuple[int, int] | None:
    """Новый размер окна (в пикселях экрана) или None, если окно и так не меньше наименьшего."""
    mw, mh = round(min_w * scale), round(min_h * scale)
    if w >= mw and h >= mh:
        return None
    return max(w, mw), max(h, mh)


def target_rect(mode: str, rect: tuple[int, int, int, int], work: tuple[int, int, int, int], scale: float,
                full: tuple[int, int] | None) -> tuple[int, int, int, int]:
    """Куда поставить окно (x, y, ширина, высота) для «compact» или «full»: левый верхний угол прежний,
    но окно целиком в рабочей области экрана (без панели задач)."""
    x, y = rect[0], rect[1]
    wl, wt, wr, wb = work
    if mode == "compact":
        w, h = round(COMPACT_W * scale), round(COMPACT_H * scale)
    else:
        w, h = full or (round(FULL_W * scale), round(FULL_H * scale))
    w, h = min(w, wr - wl), min(h, wb - wt)
    w, h = max(w, min(round(MIN_W * scale), wr - wl)), max(h, min(round(MIN_H * scale), wb - wt))
    x = min(max(x, wl), wr - w)
    y = min(max(y, wt), wb - h)
    return x, y, w, h


class MinSize:
    def __init__(self, title: str = APP_NAME, interval: float = 0.4):
        self.title = title
        self.interval = interval
        self._stop = threading.Event()
        self._req = ""            # «compact» / «full» — просьба из окна (кнопка в шапке)
        self._full: tuple[int, int] | None = None  # размер окна до компактного вида — чтобы вернуть

    def request(self, mode: str) -> bool:
        if mode not in ("compact", "full") or os.name != "nt":
            return False
        self._req = mode
        return True

    def start(self) -> bool:
        if os.name != "nt":
            return False
        threading.Thread(target=self._run, name="winsize", daemon=True).start()
        return True

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        try:
            import ctypes
            from ctypes import wintypes
        except ImportError:
            return
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                        ctypes.c_int, ctypes.c_uint]
        try:
            get_dpi = user32.GetDpiForWindow
            get_dpi.argtypes = [wintypes.HWND]
            get_dpi.restype = ctypes.c_uint
        except AttributeError:  # Windows 7/8
            get_dpi = None
        VK_LBUTTON, SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE = 0x01, 0x0002, 0x0004, 0x0010
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        mine: dict[int, bool] = {}  # окно → это окно браузера (проверено один раз)

        def is_browser(hwnd) -> bool:
            if hwnd in mine:
                return mine[hwnd]
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            ok = False
            h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
            if h:
                try:
                    buf = ctypes.create_unicode_buffer(1024)
                    size = wintypes.DWORD(1024)
                    if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                        ok = os.path.basename(buf.value).lower() in BROWSERS
                finally:
                    kernel32.CloseHandle(h)
            cls = ctypes.create_unicode_buffer(64)
            user32.GetClassNameW(hwnd, cls, 64)
            ok = ok and cls.value.startswith("Chrome_WidgetWin")
            mine[hwnd] = ok
            return ok

        def check(hwnd, _lparam):
            try:
                if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                    return True
                if user32.IsZoomed(hwnd) and not self._req:
                    return True
                n = user32.GetWindowTextLengthW(hwnd)
                if n != len(self.title):
                    return True
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if buf.value != self.title or not is_browser(hwnd):
                    return True
                r = wintypes.RECT()
                if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
                    return True
                scale = (get_dpi(hwnd) / 96.0) if get_dpi else 1.0
                req, self._req = self._req, ""
                if req and user32.IsZoomed(hwnd):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE: развёрнутое на весь экран — сначала в обычное
                    if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
                        return True
                if req:
                    mi = MONITORINFO()
                    mi.cbSize = ctypes.sizeof(MONITORINFO)
                    mon = user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
                    if mon and user32.GetMonitorInfoW(mon, ctypes.byref(mi)):
                        work = (mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom)
                    else:
                        work = (r.left, r.top, r.left + 4000, r.top + 3000)
                    w0, h0 = r.right - r.left, r.bottom - r.top
                    if req == "compact" and w0 > round(COMPACT_W * scale) + 40:
                        self._full = (w0, h0)  # запомнить широкий размер — кнопкой вернём его
                    x, y, w, h = target_rect(req, (r.left, r.top, w0, h0), work, scale or 1.0,
                                             None if req == "compact" else self._full)
                    user32.SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE)
                    return True
                want = needed(r.right - r.left, r.bottom - r.top, scale or 1.0)
                if want:
                    user32.SetWindowPos(hwnd, None, 0, 0, want[0], want[1], SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)
            except Exception:
                pass
            return True

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                        ("dwFlags", wintypes.DWORD)]
        user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
        user32.MonitorFromWindow.restype = wintypes.HANDLE
        user32.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MONITORINFO)]
        callback = enum_proc(check)
        while not self._stop.wait(0.1 if self._req else self.interval):
            # пока человек тянет край окна — не мешаем; поправим, когда отпустит
            if not self._req and user32.GetAsyncKeyState(VK_LBUTTON) & 0x8000:
                continue
            try:
                user32.EnumWindows(callback, 0)
            except Exception:
                time.sleep(2)
            if len(mine) > 200:
                mine.clear()
