"""Связь с помощником с правами администратора (pult/admin_helper.py).

Один помощник на сеанс: Windows спрашивает разрешение один раз, при первом включении zapret или TUN.
Через него запускаются winws.exe (zapret), sing-box, tun2proxy и Xray в режиме TUN,
и включается туннель AmneziaWG (команда его клиента из Program Files).
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time

IS_WINDOWS = sys.platform == "win32"


# 1.40.2: во время самопроверки («Полная проверка») права администратора не запрашиваются: раньше тесты на
# обычном компьютере показывали окно Windows «Разрешить?» и могли запустить настоящего помощника. Там, где
# программа уже запущена от администратора (проверка на GitHub), всё как было.
NO_PROMPT = False


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        return False


class AdminError(RuntimeError):
    """Windows не дала прав администратора."""


TASK_WAIT = 12.0  # сколько ждать помощника, запущенного задачей, прежде чем спросить Windows как обычно


class AdminHelper:
    def __init__(self, app_dir: str, data_dir: str, allowed: dict[str, str], use_task=None, log=None):
        self.app_dir = app_dir
        self.data_dir = data_dir
        self.allowed = allowed  # вид → путь к exe
        self.port = 0
        self.token = ""
        self.pid = 0
        self.via_task = False  # 1.36.3: этот помощник запущен задачей Планировщика (без окна Windows)
        self._lock = threading.Lock()
        # 1.36.3: «Не спрашивать разрешение каждый раз» — включено ли (функция без параметров) и куда писать журнал
        self.use_task = use_task or (lambda: False)
        self.log = log or (lambda _text: None)
        self._key_cache: tuple = ()
        self._installing = False

    # ---------- 1.36.3: копия в Program Files и задача Планировщика ----------

    def _script(self) -> str:
        return os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_helper.py")

    def trust_key(self) -> str:
        """Отпечаток того, что сейчас было бы скопировано (программы, помощник, Python); считается не чаще
        раза в минуту и заново — если поменялся размер или время любого файла."""
        from . import admin_helper as ah
        files = ah.trust_files(self.allowed)
        stamp = []
        for path in sorted(files.values()) + [self._script()]:
            try:
                st = os.stat(path)
                stamp.append((path, st.st_size, int(st.st_mtime)))
            except OSError:
                stamp.append((path, 0, 0))
        stamp = tuple(stamp)
        if self._key_cache and self._key_cache[0] == stamp:
            return self._key_cache[1]
        try:
            key = ah.trust_key(self.allowed, self._script(), sys.base_prefix)
        except OSError:
            key = ""
        self._key_cache = (stamp, key)
        return key

    def task_state(self) -> str:
        """"off" — выключено, "ready" — копия свежая, задача есть, "stale" — нужно обновить копию (с окном Windows)."""
        if not IS_WINDOWS or not self.use_task():
            return "off"
        from . import admin_helper as ah
        m = ah.read_manifest()
        if not m or os.path.normcase(os.path.abspath(str(m.get("data") or ""))) != \
                os.path.normcase(os.path.abspath(self.data_dir)):
            return "stale"
        return "ready" if m.get("key") and m.get("key") == self.trust_key() else "stale"

    def _start_task(self, port_file: str) -> bool:
        """Запустить помощника задачей: ключ сеанса и номер процесса — в файл-просьбу, задача его заберёт."""
        from . import admin_helper as ah
        req = os.path.join(self.data_dir, ah.REQUEST_FILE)
        try:
            with open(req, "w", encoding="utf-8") as f:
                json.dump({"token": self.token, "parent": os.getpid()}, f)
            r = subprocess.run(["schtasks", "/run", "/tn", ah.TASK_NAME], capture_output=True, timeout=20,
                               creationflags=0x08000000)
        except (OSError, subprocess.TimeoutExpired):
            return False
        if r.returncode != 0:
            try:
                os.remove(req)
            except OSError:
                pass
            return False
        return self._wait_port(port_file, TASK_WAIT)

    def _wait_port(self, port_file: str, wait: float) -> bool:
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                with open(port_file, encoding="utf-8") as f:
                    info = json.load(f)
                self.port, self.pid = int(info["port"]), int(info.get("pid") or 0)
                if self.alive():
                    return True
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(0.3)
        return False

    def _install_later(self) -> None:
        """Помощник запущен с окном Windows, а копия устарела — обновить её в фоне (следующие запуски — без окна)."""
        if self._installing:
            return
        self._installing = True

        def work():
            try:
                self.install_now()
            finally:
                self._installing = False
        threading.Thread(target=work, name="admin-trust", daemon=True).start()

    def install_now(self) -> bool:
        r = self.run("trust_install", [], timeout=300)
        if r.get("ok"):
            self.log("Разрешение Windows: помощник установлен — дальше программа не будет спрашивать.")
            return True
        self.log(f"Разрешение Windows: не удалось установить помощника: {r.get('error') or 'ошибка'}")
        return False

    def trust_remove(self) -> None:
        """Выключили — убрать задачу (через помощника, если он запущен; иначе — при следующем запуске помощника)."""
        if self.port:
            try:
                self.call({"cmd": "run", "kind": "trust_remove", "args": []}, timeout=60)
            except (OSError, ValueError):
                pass

    def alive(self) -> bool:
        if not self.port:
            return False
        try:
            return bool(self.call({"cmd": "ping"}, timeout=2).get("ok"))
        except OSError:
            return False

    def ensure(self, wait: float = 60.0) -> None:
        with self._lock:
            if self.alive():
                return
            if NO_PROMPT and IS_WINDOWS and not is_admin():
                raise AdminError("Windows не дала права администратора")
            self.token = secrets.token_hex(16)
            port_file = os.path.join(self.data_dir, "admin_helper.json")
            try:
                os.remove(port_file)
            except OSError:
                pass
            state = self.task_state()
            self.via_task = False
            if state == "ready":
                if self._start_task(port_file):
                    self.via_task = True
                    return
                self.log("Разрешение Windows: помощник без окна не запустился — спрашиваю как обычно.")
            script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_helper.py")
            params = [script, "--token", self.token, "--port-file", port_file, "--parent", str(os.getpid()),
                      "--data", self.data_dir]
            for kind, path in self.allowed.items():
                params += ["--allow", f"{kind}={path}"]
            if IS_WINDOWS:
                import ctypes
                exe = sys.executable
                folder, name = os.path.split(exe)
                if name.lower() == "python.exe" and os.path.isfile(os.path.join(folder, "pythonw.exe")):
                    exe = os.path.join(folder, "pythonw.exe")
                rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(params),
                                                         self.app_dir, 0)
                if rc <= 32:
                    raise AdminError("Windows не дала права администратора")
            else:
                subprocess.Popen([sys.executable] + params, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            if self._wait_port(port_file, wait):
                if state == "stale":
                    self._install_later()
                elif state == "off" and IS_WINDOWS:
                    from . import admin_helper as ah
                    if ah.read_manifest():  # выключили, когда помощника не было, — задача ещё стоит
                        threading.Thread(target=self.trust_remove, name="admin-untrust", daemon=True).start()
                return
            raise AdminError("не получил права администратора — нажми «Да» в окне Windows, когда оно появится")

    def call(self, msg: dict, timeout: float = 20.0) -> dict:
        msg = dict(msg, token=self.token)
        with socket.create_connection(("127.0.0.1", self.port), timeout=timeout) as s:
            s.sendall(json.dumps(msg).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        return json.loads(data.decode("utf-8") or "{}")

    def start(self, name: str, kind: str, args: list[str], cwd: str = "") -> dict:
        self.ensure()
        exe = self.allowed[kind]
        return self.call({"cmd": "start", "name": name, "kind": kind, "exe": exe, "args": args,
                          "cwd": cwd or os.path.dirname(exe)})

    def run(self, kind: str, args: list[str], timeout: float = 40.0) -> dict:
        """Разовая команда (клиент AmneziaWG): помощник сам проверяет программу и параметры."""
        self.ensure()
        try:
            return self.call({"cmd": "run", "kind": kind, "args": args}, timeout=timeout + 5)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": str(exc)}

    def status(self, name: str) -> dict:
        if not self.port:
            return {"running": False, "error": ""}
        try:
            return self.call({"cmd": "status", "name": name}, timeout=3)
        except OSError:
            return {"running": False, "error": ""}

    def stop(self, name: str) -> None:
        if self.port:
            try:
                self.call({"cmd": "stop", "name": name}, timeout=8)
            except OSError:
                pass

    def shutdown(self) -> None:
        if self.port:
            try:
                self.call({"cmd": "quit"}, timeout=3)
            except OSError:
                pass
        self.port = 0
