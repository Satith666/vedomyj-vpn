"""Помощник с правами администратора: zapret (WinDivert) и режим TUN (сетевой адаптер и маршруты).

Windows даёт ему права один раз за сеанс (окно «Разрешить этому приложению вносить изменения?»).
Он умеет только запускать и останавливать заранее известные программы из папки программы
(и разово выполнить команду клиента AmneziaWG из Program Files — включить или выключить наш туннель,
а также распаковать подписанный Amnezia официальный установщик в Program Files → VEDOMYJ → AmneziaWG):
- слушает только 127.0.0.1 и требует секретный ключ;
- запускает только те файлы, пути к которым ему передали при старте (--allow вид=путь);
- для каждой программы проверяет параметры: ничего, что могло бы записать файлы в чужие места
  или выполнить команду с правами администратора;
- сам всё останавливает и закрывается, когда программа закрыта.
Файл не зависит от остальной программы (запускается отдельно, со своими правами).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

IS_WINDOWS = sys.platform == "win32"
# 1.35: чужой обход замедлений, который помощник может остановить по кнопке «Остановить» (только эти имена;
# процессы из папки программы не трогаются). Тот же список читает pult/conflicts.py.
FOREIGN_DPI_SERVICES = ("zapret", "GoodbyeDPI", "winws1", "winws2")
FOREIGN_DPI_EXES = ("winws.exe", "winws2.exe", "goodbyedpi.exe")
# 1.35.1: убрать зависший адаптер TUN программы (по имени) и отключённые «призраки» Wintun
TUN_CLEANUP_PS = (
    "$ErrorActionPreference='SilentlyContinue'; $ids=@(); "
    "$ids += (Get-CimInstance Win32_NetworkAdapter -Filter \"NetConnectionID='VedomyjVPN'\").PNPDeviceID; "
    "$ids += (Get-PnpDevice -Class Net | Where-Object { -not $_.Present -and $_.InstanceId -like 'SWD\\WINTUN\\*' "
    "-and $_.FriendlyName -match 'Enigma|VEDOMYJ|Vedomyj|Xray|sing-box|tun2proxy|Wintun' }).InstanceId; "
    "$ids | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { & pnputil.exe /remove-device \"$_\" | Out-Null; "
    "Write-Output $_ }")


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return True
    if IS_WINDOWS:
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _inside(path: str, folder: str) -> bool:
    p, f = _norm(path), _norm(folder)
    return p == f or p.startswith(f.rstrip("\\/") + os.sep)


AWG_NAME = re.compile(r"^[A-Za-z0-9_=+.-]{1,32}$")
AWG_SCRIPT_KEYS = {"preup", "postup", "predown", "postdown"}  # команды в конфиге WireGuard — с правами администратора нельзя
AWG_CONF_MAX = 65536


# 1.30 «Своя Амнезия»: движок AmneziaWG без установки отдельной программы. Официальный установщик Amnezia
# распаковывается (msiexec /a — только файлы, без установки) в Program Files\VEDOMYJ\AmneziaWG: туда пишет лишь
# администратор, поэтому служба туннеля (она работает от имени системы) не запустит подменённый файл.
AWG_MSI = re.compile(r"^amneziawg-(amd64|arm64|x86)-\d{1,4}(\.\d{1,6}){1,3}\.msi$")
AWG_MSI_MAX = 64 * 1024 * 1024
AWG_SIGNERS = ("Privacy Technologies OU",)  # компания Amnezia (имя в сертификате): ею подписаны установщик и amneziawg.exe
AWG_LIB_SIGNERS = AWG_SIGNERS + ("WireGuard LLC",)  # wintun.dll подписан WireGuard
AWG_FILES = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _program_files() -> str:
    for env in ("ProgramW6432", "ProgramFiles"):
        root = os.environ.get(env)
        if root and os.path.isdir(root):
            return root
    return ""


# ---------- «Выгрузить процессы» (unload.py): найти и закрыть только наши процессы ----------

def list_processes(runner=None) -> list:
    """(PID, полный путь к файлу) всех процессов, путь которых видно. В Windows — через CIM."""
    if runner is None:
        if not IS_WINDOWS:
            return []
        ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        try:
            out = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command",
                                  "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | "
                                  "Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"],
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=30, env=env,
                                 creationflags=0x08000000).stdout.decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            return []
    else:
        out = runner()
    try:
        data = json.loads(out or "[]")
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    res = []
    for x in data if isinstance(data, list) else []:
        try:
            res.append((int(x.get("ProcessId")), str(x.get("ExecutablePath") or "")))
        except (TypeError, ValueError, AttributeError):
            continue
    return res


def find_own(exes: list, procs: list, skip=None) -> list:
    """Процессы, запущенные ровно из наших файлов (сравнение полного пути, а не имени)."""
    want = {_norm(x) for x in exes if x}
    skip = skip or set()
    return [(pid, path) for pid, path in procs if pid not in skip and path and _norm(path) in want]


def kill_pid(pid: int, killer=None) -> bool:
    """Закрыть процесс (и его дочерние). False — не вышло (обычно процесс с правами администратора)."""
    if killer:
        return killer(pid)
    if not IS_WINDOWS:
        return False
    try:
        r = subprocess.run(["taskkill", "/PID", str(int(pid)), "/F", "/T"], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=10, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def own_awg_dir() -> str:
    """Папка движка AmneziaWG, который распаковала сама программа (Program Files → VEDOMYJ → AmneziaWG)."""
    root = _program_files()
    return os.path.join(root, "VEDOMYJ", "AmneziaWG") if root else ""


def awg_exe() -> str:
    """Клиент AmneziaWG — только из Program Files (туда может писать лишь администратор), путь не берётся извне:
    установленная программа AmneziaWG или движок, распакованный программой."""
    if not IS_WINDOWS:
        return ""
    for env in ("ProgramW6432", "ProgramFiles"):
        root = os.environ.get(env)
        if root:
            path = os.path.join(root, "AmneziaWG", "amneziawg.exe")
            if os.path.isfile(path):
                return path
    own = own_awg_dir()
    if own and os.path.isfile(os.path.join(own, "amneziawg.exe")):
        return os.path.join(own, "amneziawg.exe")
    return ""


def signature(path: str) -> str:
    """Подпись файла Windows (Authenticode): «Valid|имя владельца сертификата (CN, разобранное Windows)|CN=…, O=…».
    Путь передаётся через переменную окружения, а не в тексте команды — его нельзя превратить в команду PowerShell."""
    if not IS_WINDOWS:
        return ""
    ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    # PSModulePath от PowerShell 7 ломает загрузку модулей Windows PowerShell 5.1 («модуль не загружен») — убираем
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env["VEDOMYJ_SIG_PATH"] = path
    try:
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command",
                            "$s = Get-AuthenticodeSignature -LiteralPath $env:VEDOMYJ_SIG_PATH; "
                            "$c = $s.SignerCertificate; $n = ''; if ($c) { $n = $c.GetNameInfo("
                            "[System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }; "
                            "Write-Output ($s.Status.ToString() + '|' + $n + '|' + $c.Subject)"],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=60, env=env, creationflags=0x08000000)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    out = r.stdout.decode("utf-8", "replace").strip()
    if not out:
        return "Error|" + r.stderr.decode("utf-8", "replace").strip()[-200:]
    return out.splitlines()[-1].strip()


def signed_by(sig: str, signers: tuple) -> bool:
    """Подпись действительна (Windows проверила цепочку) и владелец сертификата — ровно один из signers."""
    parts = (sig or "").split("|")
    return len(parts) >= 2 and parts[0].strip() == "Valid" and parts[1].strip() in signers


def msiexec_unpack(msi: str, target: str, timeout: float) -> int:
    """msiexec /a — «административная установка»: только распаковать файлы установщика в папку, ничего не ставя."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "msiexec.exe")
    # строкой: msiexec сам разбирает «СВОЙСТВО="путь"»; пути — наши (Program Files), кавычек в путях Windows не бывает
    cmd = f'"{exe}" /a "{msi}" /qn TARGETDIR="{target}"'
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                          creationflags=0x08000000).returncode


IFINDEX = re.compile(r"^\d{1,6}$")


def _ip(value: str) -> bool:
    """Обычный IPv4-адрес (для DNS адаптера), без лишних символов."""
    import ipaddress
    try:
        return isinstance(value, str) and str(ipaddress.IPv4Address(value)) == value
    except ValueError:
        return False


def netsh_exe() -> str:
    """netsh — только из System32 Windows, путь не берётся извне."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    return os.path.join(root, "System32", "netsh.exe")


def dns_commands(args: list) -> list[list[str]] | None:
    """DNS адаптера: только вернуть, как было до старой «блокировки рекламы через DNS» (dnsrestore.py):
    ["static", индекс, DNS1, DNS2?] — прежние адреса; ["dhcp", индекс] — «автоматически».
    → команды netsh (без exe) или None, если что-то не так."""
    if len(args) < 2 or not all(isinstance(a, str) for a in args) or not IFINDEX.match(args[1]):
        return None
    mode, idx, rest = args[0], args[1], args[2:]
    base = ["interface", "ipv4"]
    if mode == "dhcp" and not rest:
        return [base + ["set", "dnsservers", f"name={idx}", "source=dhcp"]]
    if mode == "static" and 1 <= len(rest) <= 2:
        servers = rest
    else:
        return None
    if not all(_ip(x) for x in servers):
        return None
    cmds = [base + ["set", "dnsservers", f"name={idx}", "source=static", f"address={servers[0]}", "register=primary",
                    "validate=no"]]
    for n, extra in enumerate(servers[1:], start=2):
        cmds.append(base + ["add", "dnsservers", f"name={idx}", f"address={extra}", f"index={n}", "validate=no"])
    return cmds


T2P_FLAGS_WITH_VALUE = {"--proxy", "--dns", "--tun", "--bypass", "--verbosity", "-v"}
T2P_FLAGS = {"--setup", "--ipv6-enabled", "--exit-on-fatal-error"}


class Helper:
    def __init__(self, token: str, allowed: dict[str, str], parent: int, data_dir: str):
        self.token = token
        self.allowed = {k: _norm(v) for k, v in allowed.items()}
        self.parent = parent
        self.data_dir = data_dir
        self.procs: dict[str, subprocess.Popen] = {}
        self.tails: dict[str, bytes] = {}
        self.lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.awg_exe = awg_exe
        self.own_awg_dir = own_awg_dir
        self.signature = signature
        self.msiexec_unpack = msiexec_unpack
        self.list_processes = list_processes
        self.kill_pid = kill_pid

    # ---------- проверка параметров ----------

    def _check_config(self, path: str, kind: str) -> str:
        """Конфиг ядра читается помощником сам: пути журналов — только в папке data программы."""
        if not _inside(path, self.data_dir) or not os.path.isfile(path):
            return "конфиг вне папки программы"
        try:
            with open(path, encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            return "конфиг не читается"
        log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
        if kind in ("xray", "xray_legacy"):
            for key in ("access", "error"):
                value = log.get(key)
                if value and not _inside(str(value), self.data_dir):
                    return "журнал вне папки программы"
        else:  # sing-box
            if log.get("output") or "experimental" in cfg:
                return "лишние параметры в конфиге"
        return ""

    def _check_args(self, kind: str, args: list) -> str:
        if not all(isinstance(a, str) for a in args):
            return "неверные параметры"
        if kind in ("winws", "winws2"):
            if any(a.lower().startswith("--debug") for a in args):
                return "неверные параметры"
            if kind == "winws2":  # скрипты lua — только из папки самой сборки zapret (рядом с winws2.exe)
                base = os.path.dirname(os.path.dirname(self.allowed["winws2"]))
                for a in args:
                    if a.lower().startswith(("--lua-init=", "--lua-gc")) and "=@" in a:
                        if not _inside(a.split("=@", 1)[1], base):
                            return "неверные параметры"
            return ""
        if kind in ("xray", "xray_legacy", "singbox"):
            if len(args) != 3 or args[0] != "run" or args[1] != "-c":
                return "неверные параметры"
            return self._check_config(args[2], kind)
        if kind == "tun2proxy":
            i = 0
            while i < len(args):
                a = args[i]
                if a in T2P_FLAGS:
                    i += 1
                elif a in T2P_FLAGS_WITH_VALUE and i + 1 < len(args):
                    if a == "--proxy" and not args[i + 1].startswith("socks5://127.0.0.1:"):
                        return "неверные параметры"
                    i += 2
                else:
                    return "неверные параметры"
            return ""
        return "запрещённая программа"

    def _check_run(self, kind: str, args: list) -> str:
        """Разовые команды: клиент AmneziaWG («включить наш конфиг» или «выключить туннель») и DNS адаптера
        (только наш фильтр 127.0.0.1 или прежние адреса — см. dns_commands)."""
        if kind == "dns":
            return "" if dns_commands(list(args)) else "неверные параметры"
        if kind == "kill_own":
            return "" if not args else "неверные параметры"
        if kind == "stop_foreign_dpi":
            return "" if not args else "неверные параметры"
        if kind == "tun_cleanup":
            return "" if not args else "неверные параметры"
        if kind == "awg_log":
            return "" if not args else "неверные параметры"
        if kind == "awg_unpack":
            if len(args) != 1 or not isinstance(args[0], str):
                return "неверные параметры"
            path, folder = args[0], os.path.join(self.data_dir, "awg")
            if not _inside(path, folder) or os.path.islink(path) or not AWG_MSI.match(os.path.basename(path)) \
                    or not os.path.isfile(path):
                return "установщик вне папки программы"
            if os.path.getsize(path) > AWG_MSI_MAX:
                return "установщик слишком большой"
            return ""
        if kind != "awg":
            return "запрещённая программа"
        if len(args) != 2 or not all(isinstance(a, str) for a in args):
            return "неверные параметры"
        if args[0] == "/uninstalltunnelservice":
            return "" if AWG_NAME.match(args[1]) else "неверные параметры"
        if args[0] != "/installtunnelservice":
            return "неверные параметры"
        path, folder = args[1], os.path.join(self.data_dir, "awg")
        base = os.path.basename(path)
        if not _inside(path, folder) or os.path.islink(path) or not base.endswith(".conf") \
                or not AWG_NAME.match(base[:-5]) or not os.path.isfile(path):
            return "конфиг вне папки программы"
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read(AWG_CONF_MAX + 1)
        except (OSError, UnicodeDecodeError):
            return "конфиг не читается"
        if len(text) > AWG_CONF_MAX:
            return "конфиг слишком большой"
        for line in text.splitlines():
            if line.split("=", 1)[0].strip().lower() in AWG_SCRIPT_KEYS:
                return "в конфиге есть команды PreUp/PostUp — они запрещены"
        return ""

    def run(self, kind: str, args: list, timeout: float = 40.0) -> dict:
        error = self._check_run(kind, list(args))
        if error:
            return {"ok": False, "error": error}
        if kind == "dns":
            return self._run_dns(list(args), timeout)
        if kind == "awg_unpack":
            return self._awg_unpack(str(args[0]))
        if kind == "kill_own":
            return self._kill_own()
        if kind == "stop_foreign_dpi":
            return self._stop_foreign_dpi()
        if kind == "tun_cleanup":
            return self._tun_cleanup()
        if kind == "awg_log":
            exe = self.awg_exe()
            if not exe:
                return {"ok": False, "error": "клиент AmneziaWG не установлен"}
            try:
                r = self._exec([exe, "/dumplog"], 20)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "log": (r.stdout or b"").decode("utf-8", "replace")[-12000:]}
        exe = self.awg_exe()
        if not exe:
            return {"ok": False, "error": "клиент AmneziaWG не установлен"}
        try:
            r = self._exec([exe] + list(args), timeout)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "клиент AmneziaWG не ответил"}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
        out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()[-400:]
        return {"ok": r.returncode == 0, "code": r.returncode,
                "error": "" if r.returncode == 0 else (out or f"код выхода {r.returncode}")}

    def _kill_own(self) -> dict:
        """«Выгрузить процессы»: закрыть зависшие процессы программы с правами администратора (zapret, TUN).
        Только те, что запущены ровно из разрешённых файлов (self.allowed), — ничего чужого."""
        self.stop_all()
        own = find_own(list(self.allowed.values()), self.list_processes(), {os.getpid()})
        killed = [os.path.basename(path) for pid, path in own if self.kill_pid(pid)]
        return {"ok": True, "killed": killed}

    def _stop_foreign_dpi(self) -> dict:
        """1.35: остановить чужой zapret / GoodbyeDPI: службы из списка — стоп и «вручную» (чтобы не вернулись после
        перезагрузки), процессы winws / goodbyedpi не из папки программы — закрыть. Ничего со стороны не принимается."""
        own_root = _norm(os.path.dirname(self.allowed.get("xray", "") or ""))  # папка bin программы
        stopped: list[str] = []
        for name in FOREIGN_DPI_SERVICES:
            try:
                r = self._exec(["sc", "stop", name], 20)
                if r.returncode == 0:
                    stopped.append(name)
                if r.returncode in (0, 1062):  # 1062 — служба есть, но уже остановлена
                    self._exec(["sc", "config", name, "start=", "demand"], 20)
            except (OSError, subprocess.TimeoutExpired):
                continue
        killed: list[str] = []
        for pid, path in self.list_processes():
            base = os.path.basename(path or "").lower()
            if base in FOREIGN_DPI_EXES and not (own_root and _norm(path).startswith(own_root + os.sep)) \
                    and self.kill_pid(pid):
                killed.append(base)
        return {"ok": True, "stopped": stopped, "killed": killed}

    def _tun_cleanup(self) -> dict:
        """1.35.1: адаптер TUN «VedomyjVPN» остался от прошлого запуска (завис, сломался, его держит упавший
        процесс) — новый не создаётся: «Cannot create a file when that file already exists». Убрать это устройство
        и «призраки» Wintun (отключённые устройства, которых уже нет). Скрипт постоянный, извне ничего не берётся."""
        ps = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        try:
            r = self._exec([ps, "-NoProfile", "-NonInteractive", "-Command", TUN_CLEANUP_PS], 90)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": f"не удалось убрать адаптер: {exc}"}
        removed = [x.strip() for x in r.stdout.decode("utf-8", "replace").splitlines()
                   if x.strip().upper().startswith(("SWD\\", "ROOT\\"))]
        return {"ok": True, "removed": removed}

    def _awg_unpack(self, path: str) -> dict:
        """Распаковать официальный установщик AmneziaWG в Program Files → VEDOMYJ → AmneziaWG.
        Установщик сначала копируется в папку администратора (его нельзя подменить между проверкой и запуском),
        проверяется подпись Amnezia; после распаковки — подпись каждого exe и dll."""
        dest = self.own_awg_dir()
        if not dest:
            return {"ok": False, "error": "нет папки Program Files"}
        root = os.path.dirname(dest)
        work, old = dest + ".new", dest + ".old"
        msi = os.path.join(root, "amneziawg-unpack.msi")
        try:
            os.makedirs(root, exist_ok=True)
            for d in (work, old):
                shutil.rmtree(d, ignore_errors=True)
            shutil.copyfile(path, msi)
            if not signed_by(self.signature(msi), AWG_SIGNERS):
                return {"ok": False, "error": "у установщика AmneziaWG нет подписи Amnezia — файл не тот, не распаковываю"}
            os.makedirs(work)
            try:
                code = self.msiexec_unpack(msi, work, 180)
            except subprocess.TimeoutExpired:
                return {"ok": False, "error": "распаковка AmneziaWG не закончилась за 3 минуты"}
            if code != 0:
                return {"ok": False, "error": f"распаковка AmneziaWG не удалась (код {code})"}
            found = ""
            for top, _dirs, files in os.walk(work):
                if "amneziawg.exe" in files:
                    found = top
                    break
            if not found:
                return {"ok": False, "error": "в установщике нет amneziawg.exe"}
            names = sorted(os.listdir(found))
            for name in names:
                full = os.path.join(found, name)
                if not AWG_FILES.match(name) or not os.path.isfile(full) or os.path.islink(full):
                    return {"ok": False, "error": f"лишний файл в установщике: {name[:40]}"}
                if name.lower().endswith((".exe", ".dll")):
                    signers = AWG_SIGNERS if name.lower().endswith(".exe") else AWG_LIB_SIGNERS
                    if not signed_by(self.signature(full), signers):
                        return {"ok": False, "error": f"у {name} нет нужной подписи — не использую"}
            if os.path.isdir(dest):
                os.replace(dest, old)  # файл занят (туннель работает) — здесь будет ошибка, старый движок цел
            os.replace(found, dest)
            return {"ok": True, "files": names}
        except OSError as exc:
            if os.path.isdir(old) and not os.path.isdir(dest):
                os.replace(old, dest)
            return {"ok": False, "error": f"не удалось распаковать AmneziaWG: {exc}"}
        finally:
            for d in (work, old):
                shutil.rmtree(d, ignore_errors=True)
            try:
                os.remove(msi)
            except OSError:
                pass

    def _run_dns(self, args: list, timeout: float) -> dict:
        exe = netsh_exe()
        if not IS_WINDOWS or not os.path.isfile(exe):
            return {"ok": False, "error": "netsh не найден"}
        for cmd in dns_commands(args) or []:
            try:
                r = self._exec([exe] + cmd, timeout)
            except (subprocess.TimeoutExpired, OSError) as exc:
                return {"ok": False, "error": str(exc)}
            if r.returncode != 0:
                out = (r.stdout + r.stderr).decode("cp866", "replace").strip()[-300:]
                return {"ok": False, "code": r.returncode, "error": out or f"код выхода {r.returncode}"}
        return {"ok": True}

    @staticmethod
    def _exec(cmd: list, timeout: float) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                              creationflags=0x08000000 if IS_WINDOWS else 0)

    # ---------- процессы ----------

    def _read_out(self, name: str, proc: subprocess.Popen) -> None:
        try:
            for line in proc.stdout:
                self.tails[name] = (self.tails.get(name, b"") + line)[-3000:]
        except (OSError, ValueError):
            pass

    def start(self, name: str, kind: str, exe: str, args: list, cwd: str) -> dict:
        if kind not in self.allowed or _norm(exe) != self.allowed[kind]:
            return {"ok": False, "error": "запрещённая программа"}
        error = self._check_args(kind, list(args))
        if error:
            return {"ok": False, "error": error}
        self.stop(name)
        flags = 0x08000000 if IS_WINDOWS else 0  # без окна консоли
        try:
            proc = subprocess.Popen([exe] + list(args), cwd=cwd or None, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=flags)
        except OSError as exc:
            return {"ok": False, "error": str(exc)}
        with self.lock:
            self.procs[name] = proc
            self.tails[name] = b""
        threading.Thread(target=self._read_out, args=(name, proc), daemon=True).start()
        time.sleep(1.0)
        if proc.poll() is not None:
            time.sleep(0.2)
            return {"ok": False, "error": self._tail(name) or f"код выхода {proc.returncode}"}
        return {"ok": True, "pid": proc.pid}

    def _tail(self, name: str) -> str:
        return self.tails.get(name, b"").decode("utf-8", "replace").strip()[-400:]

    def stop(self, name: str) -> dict:
        with self.lock:
            proc = self.procs.pop(name, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        return {"ok": True}

    def stop_all(self) -> None:
        for name in list(self.procs):
            self.stop(name)

    def status(self, name: str) -> dict:
        proc = self.procs.get(name)
        running = bool(proc and proc.poll() is None)
        return {"ok": True, "running": running, "error": "" if running else self._tail(name), "log": self._tail(name),
                "pid": proc.pid if running else 0}

    def handle(self, msg: dict) -> dict:
        if msg.get("token") != self.token:
            return {"ok": False, "error": "неверный ключ"}
        cmd = msg.get("cmd")
        name = str(msg.get("name") or "main")
        if cmd == "ping":
            return {"ok": True}
        if cmd == "start":
            return self.start(name, str(msg.get("kind", "")), str(msg.get("exe", "")), list(msg.get("args") or []),
                              str(msg.get("cwd", "")))
        if cmd == "stop":
            return self.stop(name)
        if cmd == "run":
            return self.run(str(msg.get("kind", "")), list(msg.get("args") or []))
        if cmd == "status":
            return self.status(name)
        if cmd == "quit":
            self.stop_all()
            self.stop_flag.set()
            return {"ok": True}
        return {"ok": False, "error": "неизвестная команда"}

    def watchdog(self) -> None:
        while not self.stop_flag.wait(3):
            if not pid_alive(self.parent):
                self.stop_all()
                self.stop_flag.set()


def serve(helper: Helper, port_file: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(1.0)
    tmp = port_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"port": srv.getsockname()[1], "pid": os.getpid()}, f)
    os.replace(tmp, port_file)
    threading.Thread(target=helper.watchdog, daemon=True).start()
    while not helper.stop_flag.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=_client, args=(helper, conn), daemon=True).start()
    helper.stop_all()
    srv.close()


def _client(helper: Helper, conn: socket.socket) -> None:
    with conn:
        conn.settimeout(15)
        data = b""
        try:
            while not data.endswith(b"\n") and len(data) < 1_000_000:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            reply = helper.handle(json.loads(data.decode("utf-8") or "{}"))
        except (OSError, ValueError) as exc:
            reply = {"ok": False, "error": str(exc)}
        try:
            conn.sendall(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
        except OSError:
            pass


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--token", required=True)
    p.add_argument("--port-file", required=True)
    p.add_argument("--parent", type=int, default=0)
    p.add_argument("--data", required=True)
    p.add_argument("--allow", action="append", default=[])
    a = p.parse_args()
    allowed = dict(item.split("=", 1) for item in a.allow if "=" in item)
    serve(Helper(a.token, allowed, a.parent, a.data), a.port_file)


if __name__ == "__main__":
    main()
