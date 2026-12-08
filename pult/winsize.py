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
BROWSERS = ("msedge.exe", "chrome.exe", "brave.exe", "vivaldi.exe", "opera.exe", "browser.exe", "chromium.exe")


def needed(w: int, h: int, scale: float, min_w: int = MIN_W, min_h: int = MIN_H) -> tuple[int, int] | None:
    """Новый размер окна (в пикселях экрана) или None, если окно и так не меньше наименьшего."""
    mw, mh = round(min_w * scale), round(min_h * scale)
    if w >= mw and h >= mh:
        return None
    return max(w, mw), max(h, mh)


class MinSize:
    def __init__(self, title: str = APP_NAME, interval: float = 0.4):
        self.title = title
        self.interval = interval
        self._stop = threading.Event()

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
                if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd) or user32.IsZoomed(hwnd):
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
                want = needed(r.right - r.left, r.bottom - r.top, scale or 1.0)
                if want:
                    user32.SetWindowPos(hwnd, None, 0, 0, want[0], want[1], SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)
            except Exception:
                pass
            return True

        callback = enum_proc(check)
        while not self._stop.wait(self.interval):
            # пока человек тянет край окна — не мешаем; поправим, когда отпустит
            if user32.GetAsyncKeyState(VK_LBUTTON) & 0x8000:
                continue
            try:
                user32.EnumWindows(callback, 0)
            except Exception:
                time.sleep(2)
            if len(mine) > 200:
                mine.clear()
