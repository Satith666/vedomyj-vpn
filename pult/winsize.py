"""1.34: наименьший размер окна программы.

Окно — это браузер (Edge/Chrome в режиме приложения), у него нельзя задать «не уже N». Без этого окно можно
сжать до 200 px: панель подключения ломается, элементы уходят за край. Поэтому программа сама следит за своим
окном (заголовок «Enigma», процесс браузера). 1.35.1: прямо пока человек тянет край — Windows сообщает о каждом
изменении размера (SetWinEventHook, EVENT_OBJECT_LOCATIONCHANGE), и окно сразу возвращается к наименьшему: край
упирается, меньше не становится. Раньше размер поправлялся только после того, как отпустили мышь.
Развёрнутое и свёрнутое окно не трогается. Работает только в Windows.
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


def clamp_rect(rect: tuple[int, int, int, int], prev: tuple[int, int, int, int] | None, scale: float,
               min_w: int = MIN_W, min_h: int = MIN_H) -> tuple[int, int, int, int] | None:
    """1.35.1: окно тянут за край и оно стало меньше наименьшего → (x, y, ширина, высота), куда его вернуть,
    или None. rect и prev — (left, top, right, bottom) сейчас и до этого. Тянут за левый (верхний) край —
    неподвижным остаётся правый (нижний): окно упирается, а не уезжает."""
    left, top, right, bottom = rect
    mw, mh = round(min_w * scale), round(min_h * scale)
    w, h = right - left, bottom - top
    if w >= mw and h >= mh:
        return None
    x, y = left, top
    if w < mw:
        if prev and prev[2] == right and prev[0] != left:  # левый край
            x = right - mw
        w = mw
    if h < mh:
        if prev and prev[3] == bottom and prev[1] != top:  # верхний край
            y = bottom - mh
        h = mh
    return x, y, w, h


def small_screen(work: tuple[int, int, int, int], scale: float) -> bool:
    """Рабочая область меньше полного вида (1180 × 760 точек) — сразу компактный вид, чтобы ничего не обрезалось."""
    w, h = (work[2] - work[0]) / (scale or 1.0), (work[3] - work[1]) / (scale or 1.0)
    return w < FULL_W or h < FULL_H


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
        self._live_ok = False     # упор при перетаскивании работает (иначе — поправка после того, как отпустили)
        self._seen: set = set()   # окна, которые уже видели (компактный вид на маленьком экране — один раз)

    def request(self, mode: str) -> bool:
        if mode not in ("compact", "full") or os.name != "nt":
            return False
        self._req = mode
        return True

    def start(self) -> bool:
        if os.name != "nt":
            return False
        threading.Thread(target=self._run, name="winsize", daemon=True).start()
        threading.Thread(target=self._live, name="winsize-live", daemon=True).start()
        return True

    def _live(self) -> None:
        """Упор при перетаскивании края: событие «окно сдвинулось или изменило размер» → сразу наименьший размер."""
        try:
            import ctypes
            from ctypes import wintypes
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        except (ImportError, OSError, AttributeError):
            return
        EVENT_LOCATION, OBJID_WINDOW, OUTOFCONTEXT, SKIPOWN = 0x800B, 0, 0x0000, 0x0002
        SWP = 0x0004 | 0x0010  # NOZORDER | NOACTIVATE
        proc_t = ctypes.WINFUNCTYPE(None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND, wintypes.LONG,
                                    wintypes.LONG, wintypes.DWORD, wintypes.DWORD)
        user32.SetWinEventHook.restype = wintypes.HANDLE
        user32.SetWinEventHook.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE, proc_t,
                                           wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
        user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                        ctypes.c_int, ctypes.c_uint]
        try:
            get_dpi = user32.GetDpiForWindow
            get_dpi.argtypes = [wintypes.HWND]
            get_dpi.restype = ctypes.c_uint
        except AttributeError:
            get_dpi = None
        known: dict[int, bool] = {}
        last: dict[int, tuple] = {}

        def ours(hwnd) -> bool:
            if hwnd in known:
                return known[hwnd]
            ok = False
            n = user32.GetWindowTextLengthW(hwnd)
            if n == len(self.title):
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                if buf.value == self.title:
                    cls = ctypes.create_unicode_buffer(64)
                    user32.GetClassNameW(hwnd, cls, 64)
                    pid = wintypes.DWORD()
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    h = kernel32.OpenProcess(0x1000, False, pid.value)
                    if h:
                        try:
                            b = ctypes.create_unicode_buffer(1024)
                            size = wintypes.DWORD(1024)
                            if kernel32.QueryFullProcessImageNameW(h, 0, b, ctypes.byref(size)):
                                ok = os.path.basename(b.value).lower() in BROWSERS and cls.value.startswith("Chrome_WidgetWin")
                        finally:
                            kernel32.CloseHandle(h)
            if ok or n == len(self.title):  # заголовок ещё может смениться — чужие окна с другим заголовком не кэшируем
                known[hwnd] = ok
            if len(known) > 500:
                known.clear()
            return ok

        def on_event(_hook, _event, hwnd, id_object, _id_child, _thread, _time):
            try:
                if id_object != OBJID_WINDOW or not hwnd or not ours(hwnd):
                    return
                if user32.IsIconic(hwnd) or user32.IsZoomed(hwnd):
                    return
                r = wintypes.RECT()
                if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
                    return
                rect = (r.left, r.top, r.right, r.bottom)
                scale = (get_dpi(hwnd) / 96.0) if get_dpi else 1.0
                fix = clamp_rect(rect, last.get(hwnd), scale or 1.0)
                if fix:
                    user32.SetWindowPos(hwnd, None, fix[0], fix[1], fix[2], fix[3], SWP)
                    last[hwnd] = (fix[0], fix[1], fix[0] + fix[2], fix[1] + fix[3])
                else:
                    last[hwnd] = rect
            except Exception:  # noqa: BLE001 — сбой упора не должен ронять программу
                pass

        callback = proc_t(on_event)
        hook = user32.SetWinEventHook(EVENT_LOCATION, EVENT_LOCATION, None, callback, 0, 0, OUTOFCONTEXT | SKIPOWN)
        if not hook:
            return
        self._live_ok = True
        msg = wintypes.MSG()
        try:
            while not self._stop.is_set():
                # события приходят через очередь сообщений этого потока; раз в 0,5 с — проверить «стоп»
                if user32.MsgWaitForMultipleObjects(0, None, False, 500, 0x04FF) == 0:
                    while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                        user32.TranslateMessage(ctypes.byref(msg))
                        user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            user32.UnhookWinEvent(hook)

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
                # 1.35.1: окно оказалось вне всех мониторов (второй монитор отключили) — вернуть на основной
                if not user32.MonitorFromWindow(hwnd, 0):  # MONITOR_DEFAULTTONULL
                    mi0 = MONITORINFO()
                    mi0.cbSize = ctypes.sizeof(MONITORINFO)
                    mon0 = user32.MonitorFromWindow(hwnd, 1)  # MONITOR_DEFAULTTOPRIMARY
                    if mon0 and user32.GetMonitorInfoW(mon0, ctypes.byref(mi0)):
                        user32.SetWindowPos(hwnd, None, mi0.rcWork.left + 40, mi0.rcWork.top + 40, 0, 0,
                                            0x0001 | SWP_NOZORDER | SWP_NOACTIVATE)  # SWP_NOSIZE
                    return True
                # 1.35.1: маленький экран (ноутбук 1366 × 768 и меньше) — при первом показе сразу компактный вид
                if hwnd not in self._seen:
                    self._seen.add(hwnd)
                    mi1 = MONITORINFO()
                    mi1.cbSize = ctypes.sizeof(MONITORINFO)
                    mon1 = user32.MonitorFromWindow(hwnd, 2)
                    if not self._req and mon1 and user32.GetMonitorInfoW(mon1, ctypes.byref(mi1)) and small_screen(
                            (mi1.rcWork.left, mi1.rcWork.top, mi1.rcWork.right, mi1.rcWork.bottom), scale or 1.0):
                        self._req = "compact"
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


def close_windows(title: str = APP_NAME) -> int:
    """1.36.3: «Выход» (из значка у часов или в окне) — закрыть и окно программы. Раньше программа выходила, а окно
    браузера оставалось на панели задач («Программа закрыта»), и при новом запуске открывалось второе. Закрываются
    только окна браузера в режиме приложения с заголовком ровно «Enigma» (как и для наименьшего размера):
    у обычных окон браузера заголовок другой («… — Microsoft Edge»). → сколько окон попросили закрыться."""
    if os.name != "nt":
        return 0
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (ImportError, OSError, AttributeError):
        return 0
    enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.PostMessageW.argtypes = [wintypes.HWND, ctypes.c_uint, wintypes.WPARAM, wintypes.LPARAM]
    found: list = []

    def check(hwnd, _lparam):
        try:
            n = user32.GetWindowTextLengthW(hwnd)
            if n != len(title) or not user32.IsWindowVisible(hwnd):
                return True
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            cls = ctypes.create_unicode_buffer(64)
            user32.GetClassNameW(hwnd, cls, 64)
            if buf.value != title or not cls.value.startswith("Chrome_WidgetWin"):
                return True
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            h = kernel32.OpenProcess(0x1000, False, pid.value)
            if h:
                try:
                    b = ctypes.create_unicode_buffer(1024)
                    size = wintypes.DWORD(1024)
                    if kernel32.QueryFullProcessImageNameW(h, 0, b, ctypes.byref(size)) \
                            and os.path.basename(b.value).lower() in BROWSERS:
                        found.append(hwnd)
                finally:
                    kernel32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            pass
        return True

    try:
        user32.EnumWindows(enum_proc(check), 0)
    except Exception:  # noqa: BLE001
        return 0
    for hwnd in found:
        user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE — как крестик: браузер закрывает окно сам
    return len(found)
