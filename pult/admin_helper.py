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
    "Write-Output $_ }; "
    # 1.39.3: адреса TUN (постоянные константы программы), оставшиеся у старого или чужого адаптера, —
    # иначе новый адаптер не получает адрес: «unable to set ips > The object already exists»
    "Get-NetIPAddress -IPAddress '172.19.0.1','fdfe:dcba:9876::1' | ForEach-Object { "
    "Remove-NetIPAddress -InputObject $_ -Confirm:$false; Write-Output ('ROOT\\IP\\' + $_.InterfaceAlias) }")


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
CONFIG_MAX = 8 * 1024 * 1024   # конфиг ядра: больше не бывает (сотни серверов — сотни килобайт)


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
    движок, распакованный программой (1.39.1: первым — он свежий, умеет AmneziaWG 3.1), или установленная программа."""
    if not IS_WINDOWS:
        return ""
    own = own_awg_dir()
    if own and os.path.isfile(os.path.join(own, "amneziawg.exe")):
        return os.path.join(own, "amneziawg.exe")
    for env in ("ProgramW6432", "ProgramFiles"):
        root = os.environ.get(env)
        if root:
            path = os.path.join(root, "AmneziaWG", "amneziawg.exe")
            if os.path.isfile(path):
                return path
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


# ---------- 1.36.3: «Не спрашивать разрешение каждый раз» ----------
# Один раз (с окном Windows) помощник копирует себя, свой Python и программы, которые запускает (Xray, zapret с его
# lua, sing-box, tun2proxy), в Program Files → VEDOMYJ → Helper — туда пишет лишь администратор, — и создаёт задачу
# Планировщика с наивысшими правами. Дальше программа запускает помощника задачей, без окна; он берёт программы только
# из своей копии (подменить их в папке программы бесполезно), настройки и списки — как раньше, с проверкой.
TASK_NAME = "VedomyjVPN Helper"
TRUST_MANIFEST = "manifest.json"
TRUST_SKIP_DIRS = {"lists", "__pycache__"}   # списки zapret — данные, их программа меняет сама; остаются на месте


def run_dir() -> str:
    """1.39.4: папка для копий конфигов ядра, запущенного с правами администратора (пишет только администратор)."""
    root = _program_files() if IS_WINDOWS else ""
    return os.path.join(root, "VEDOMYJ", "Run") if root else ""


def clean_run_dir(folder: str) -> None:
    """Копии конфигов, оставшиеся от прошлого запуска (программа упала, компьютер выключили)."""
    if not folder or not os.path.isdir(folder):
        return
    for name in os.listdir(folder):
        if name.endswith((".json", ".tmp")):
            try:
                os.remove(os.path.join(folder, name))
            except OSError:
                pass


def secure_dir(folder: str) -> bool:
    """Создать папку и оставить доступ только администраторам и системе: в копии конфига — ключи серверов,
    другим пользователям компьютера их видеть незачем. False — не вышло (тогда папкой не пользуемся)."""
    if not IS_WINDOWS:
        return False
    icacls = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    try:
        os.makedirs(folder, exist_ok=True)
        r = subprocess.run([icacls, folder, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
                            "/grant:r", "*S-1-5-18:(OI)(CI)F"], stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=20, creationflags=0x08000000)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def trust_dir() -> str:
    root = _program_files()
    return os.path.join(root, "VEDOMYJ", "Helper") if root else ""


def file_sha256(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def trust_files(allowed: dict) -> dict:
    """Что копировать: {путь относительно bin программы: полный путь}. Xray и прочие — сам exe и dll рядом (wintun),
    zapret — вся сборка, кроме списков. Только файлы внутри папки bin (рядом с xray.exe)."""
    bin_src = os.path.dirname(allowed.get("xray") or "")
    out: dict = {}
    if not bin_src:
        return out
    for kind, exe in sorted(allowed.items()):
        if not exe or not os.path.isfile(exe) or not _inside(exe, bin_src):
            continue
        if kind in ("winws", "winws2"):
            root = os.path.dirname(os.path.dirname(exe))
            for top, dirs, files in os.walk(root):
                dirs[:] = sorted(d for d in dirs if d.lower() not in TRUST_SKIP_DIRS)
                for name in sorted(files):
                    full = os.path.join(top, name)
                    if not os.path.islink(full):
                        out[os.path.relpath(full, bin_src)] = full
        else:
            folder = os.path.dirname(exe)
            out[os.path.relpath(exe, bin_src)] = exe
            for name in sorted(os.listdir(folder)):
                if name.lower().endswith(".dll") and os.path.isfile(os.path.join(folder, name)):
                    out[os.path.relpath(os.path.join(folder, name), bin_src)] = os.path.join(folder, name)
    return out


def trust_fingerprint(files: dict) -> str:
    """Один отпечаток всех копируемых файлов: обновилось ядро или zapret — отпечаток другой, копию нужно обновить."""
    import hashlib
    h = hashlib.sha256()
    for rel in sorted(files, key=str.lower):
        h.update(rel.lower().replace("\\", "/").encode() + b"\0" + file_sha256(files[rel]).encode() + b"\n")
    return h.hexdigest()


def task_xml(user_sid: str, python_exe: str, script: str, manifest: str) -> str:
    """Задача Планировщика: от имени этого пользователя (пока он вошёл в Windows), с наивысшими правами, без пароля,
    только по запросу (без расписания), одна копия, без ограничения времени, обычный приоритет."""
    from xml.sax.saxutils import escape
    args = f'-I -B "{script}" --task "{manifest}"'
    return ('<?xml version="1.0" encoding="UTF-16"?>\n'
            '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
            '  <RegistrationInfo><Description>Enigma: helper for zapret and TUN without asking every time</Description>'
            '</RegistrationInfo>\n'
            f'  <Principals><Principal id="Author"><UserId>{escape(user_sid)}</UserId><LogonType>InteractiveToken</LogonType>'
            '<RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n'
            '  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>'
            '<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>'
            '<AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>false</StartWhenAvailable>'
            '<AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden>'
            '<ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>4</Priority></Settings>\n'
            f'  <Actions Context="Author"><Exec><Command>{escape(python_exe)}</Command><Arguments>{escape(args)}</Arguments>'
            '</Exec></Actions>\n'
            '</Task>\n')


PY_SKIP_DIRS = {"site-packages", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3",
                "__pycache__", "venv", "pydoc_data", "tcl", "doc", "scripts", "tools", "include", "libs", "share"}
REQUEST_FILE = "admin_helper_request.json"
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")


def python_files(base: str) -> dict:
    """Файлы Python, на котором работает помощник: {путь относительно папки Python: полный путь}. Встроенный
    Python (сборка программы) — целиком; обычный — exe, dll, DLLs и стандартная библиотека без лишнего."""
    out: dict = {}
    embedded = any(n.lower().endswith("._pth") for n in os.listdir(base))
    for top, dirs, files in os.walk(base):
        rel_top = os.path.relpath(top, base)
        if not embedded:
            if rel_top == ".":
                dirs[:] = [d for d in dirs if d.lower() in ("lib", "dlls")]
                files = [f for f in files if f.lower().endswith((".dll", ".exe")) or f.lower() == "license.txt"]
            else:
                dirs[:] = [d for d in dirs if d.lower() not in PY_SKIP_DIRS]
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(top, name)
            if not os.path.islink(full) and not name.lower().endswith((".pyc", ".pdb")):
                out[os.path.normpath(os.path.join(rel_top, name))] = full
    return out


def trust_key(allowed: dict, helper_script: str, base: str) -> str:
    """Отпечаток всего, что ляжет в копию: программы, сам помощник и главные файлы Python (стандартную библиотеку
    целиком не считаем — она меняется только вместе с python3xx.dll)."""
    files = dict(trust_files(allowed))
    files["@helper"] = helper_script
    for name in sorted(os.listdir(base)):
        if name.lower().endswith((".exe", ".dll")) and name.lower().startswith(("python", "vcruntime")):
            files["@py/" + name] = os.path.join(base, name)
    return trust_fingerprint(files)


def read_manifest() -> dict:
    """Описание установленной копии (его читает и программа без прав). {} — копии нет или она испорчена."""
    folder = trust_dir()
    if not folder:
        return {}
    try:
        with open(os.path.join(folder, TRUST_MANIFEST), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) and isinstance(data.get("allowed"), dict) else {}


def _user_sid(runner=None) -> str:
    r = (runner or subprocess.run)(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, timeout=20,
                                   creationflags=0x08000000 if IS_WINDOWS else 0)
    m = re.search(rb'"(S-1-5-[0-9-]+)"', r.stdout or b"")
    return m.group(1).decode() if m else ""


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


# 1.39.4: параметры zapret, которые пишут файлы (журнал, сохранённый фильтр, «автосписок», папка для записи из lua).
# С правами администратора это запись в любое место компьютера, поэтому они не принимаются никогда.
WINWS_WRITE_FLAGS = ("--debug", "--wf-save", "--hostlist-auto", "--hostlist-auto-debug", "--pidfile", "--writeable",
                     "--chdir", "--daemon")
_ABS_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/])")


def winws_flag(arg: str) -> str:
    """Имя параметра zapret без значения, строчными: «--WF-Save=x» → «--wf-save»."""
    return arg.split("=", 1)[0].strip().lower()


def winws_path(arg: str) -> str:
    """Путь к файлу в параметре zapret или "" (значение — не файл). Файл — после «@» (--wf-raw=@файл,
    --blob=имя:@файл) или всё значение, если оно похоже на путь (--hostlist=C:\\…\\list.txt)."""
    if "=" not in arg:
        return ""
    value = arg.split("=", 1)[1].strip().strip('"')
    if "@" in value:
        value = value.split("@", 1)[1].strip().strip('"')
    if _ABS_PATH.match(value) or ".." in re.split(r"[\\/]", value):
        return value
    return ""


T2P_FLAGS_WITH_VALUE = {"--proxy", "--dns", "--tun", "--bypass", "--verbosity", "-v"}
T2P_FLAGS = {"--setup", "--ipv6-enabled", "--exit-on-fatal-error"}


def _bad_ext(value: str) -> bool:
    """«ext:файл:метка» в правилах xray: файл — только имя в папке списков (без путей, диска и «..»)."""
    if not value.lower().startswith("ext:"):
        return False
    name = value[4:].rsplit(":", 1)[0] if value.count(":") >= 2 else ""
    return not name or any(c in name for c in "/\\:") or ".." in name


class Helper:
    def __init__(self, token: str, allowed: dict[str, str], parent: int, data_dir: str, src: dict | None = None):
        self.token = token
        self.allowed = {k: _norm(v) for k, v in allowed.items()}
        # 1.36.3: запуск задачей — программы из копии в Program Files; src — где они лежат у программы (так их
        # называет программа; подменённый там файл не запустится — берётся копия)
        self.src = {k: _norm(v) for k, v in (src or {}).items() if k in self.allowed}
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
        self.run_dir = run_dir
        self.secure_dir = secure_dir
        self.frozen: dict[str, str] = {}   # имя процесса → копия его конфига (убирается при остановке)

    # ---------- проверка параметров ----------

    def _check_config(self, path: str, kind: str, raw: bytes | None = None) -> str:
        """Конфиг ядра читается помощником сам: пути журналов — только в папке data программы.
        raw — уже прочитанный текст конфига (1.39.4: проверяется ровно то, что потом запустится)."""
        if raw is None:
            if not _inside(path, self.data_dir) or not os.path.isfile(path):
                return "конфиг вне папки программы"
            try:
                with open(path, "rb") as f:
                    raw = f.read(CONFIG_MAX + 1)
            except OSError:
                return "конфиг не читается"
        if len(raw) > CONFIG_MAX:
            return "конфиг слишком большой"
        try:
            cfg = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return "конфиг не читается"
        if not isinstance(cfg, dict):
            return "конфиг не читается"
        log = cfg.get("log") if isinstance(cfg.get("log"), dict) else {}
        bad = self._config_paths(cfg, kind)
        if bad:
            return bad
        if kind in ("xray", "xray_legacy"):
            for key in ("access", "error"):
                value = log.get(key)
                if value and not _inside(str(value), self.data_dir):
                    return "журнал вне папки программы"
        else:  # sing-box
            if log.get("output") or "experimental" in cfg:
                return "лишние параметры в конфиге"
        return ""

    def _freeze_config(self, name: str, kind: str, args: list) -> tuple[list, str]:
        """1.39.4: конфиг ядра лежит в папке программы, куда пишет любая программа этого пользователя, — между
        проверкой и запуском его можно было подменить. Теперь он читается один раз, проверяется, и ядро запускается
        с копии в папке, куда пишет только администратор (Program Files → VEDOMYJ → Run). Нет такой папки
        (не Windows, нет прав) — как раньше, с исходного файла. → (параметры, ошибка)."""
        if len(args) != 3 or args[0] != "run" or args[1] != "-c":
            return args, "неверные параметры"
        path = args[2]
        if not _inside(path, self.data_dir) or not os.path.isfile(path) or os.path.islink(path):
            return args, "конфиг вне папки программы"
        try:
            with open(path, "rb") as f:
                raw = f.read(CONFIG_MAX + 1)
        except OSError:
            return args, "конфиг не читается"
        error = self._check_config(path, kind, raw)
        if error:
            return args, error
        folder = self.run_dir()
        if not folder or not self.secure_dir(folder):
            return args, ""
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", name)[:40] or "main"
        # расширение .json — по нему ядро узнаёт формат; имя каждый раз новое (старую копию уберёт остановка)
        target = os.path.join(folder, f"{safe}-{kind}-{os.getpid()}-{time.monotonic_ns()}.json")
        try:
            os.makedirs(folder, exist_ok=True)
            tmp = target + ".tmp"
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, target)
        except OSError:
            return args, ""
        return [args[0], args[1], target], ""

    def _config_paths(self, cfg, kind: str) -> str:
        """1.38.2: ядро с правами администратора не должно читать файлы вне программы по указке конфига
        (а их содержимое — попадать в ответ помощника через текст ошибки)."""
        stack = [cfg]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for k, v in node.items():
                    if isinstance(v, str):
                        # xray: «ext:файл:метка» — только имя файла в папке списков, без путей
                        if kind in ("xray", "xray_legacy") and _bad_ext(v):
                            return "путь к файлу в конфиге"
                        # sing-box: *_path и файлы правил (route.rule_set[].path) — только в папке программы
                        if kind == "singbox" and (k.endswith("_path") or (k == "path" and node.get("type") == "local")) \
                                and not _inside(v, self.data_dir):
                            return "путь к файлу в конфиге"
                    else:
                        stack.append(v)
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str) and kind in ("xray", "xray_legacy") and _bad_ext(node):
                return "путь к файлу в конфиге"
        return ""

    def _check_args(self, kind: str, args: list, cwd: str = "", frozen: str = "") -> str:
        if not all(isinstance(a, str) for a in args):
            return "неверные параметры"
        if kind in ("winws", "winws2"):
            # 1.39.4: только параметры вида «--имя[=значение]» (файл с параметрами «@файл» обошёл бы проверку),
            # ничего, что пишет файлы, и файлы — только из сборки zapret или папки программы
            roots = self._winws_roots(kind, cwd)
            for a in args:
                if not a.startswith("--") or winws_flag(a).startswith(WINWS_WRITE_FLAGS[0]) \
                        or winws_flag(a) in WINWS_WRITE_FLAGS:
                    return "неверные параметры"
                low = a.lower()
                if low.startswith(("--lua-init", "--lua-gc")):
                    continue  # скрипты lua — отдельная, более строгая проверка ниже
                if low.startswith("--lua-desync"):
                    # код lua прямо в параметре (luaexec:code=…) при запуске без окна Windows — только если
                    # ровно такой параметр есть в файлах самой сборки
                    if self.src and "code=" in low and not self._lua_in_build(a.split("=", 1)[1], roots[0] if roots else ""):
                        return "неверные параметры"
                    continue
                path = winws_path(a)
                if path:
                    full = path if _ABS_PATH.match(path) or not cwd else os.path.join(cwd, path)
                    if not any(_inside(full, r) for r in roots):
                        return "файл вне папки программы"
            if kind == "winws2":  # скрипты lua — только из папки самой сборки zapret (рядом с winws2.exe)
                base = os.path.dirname(os.path.dirname(self.allowed["winws2"]))
                for a in args:
                    low = a.lower()
                    if low.startswith("--lua-init=@"):
                        if not _inside(a.split("=@", 1)[1], base):
                            return "неверные параметры"
                    elif low.startswith("--lua-init"):
                        # строка кода lua (в сборках бывает: fake_default_tls = tls_mod(…)). 1.36.3: при запуске
                        # задачей (без окна Windows) — только если ровно такая строка есть в файлах самой сборки в
                        # копии (туда пишет лишь администратор): чужая программа не подсунет свой код
                        if self.src and not self._lua_in_build(a.split("=", 1)[1] if "=" in a else "", base):
                            return "неверные параметры"
                    elif low.startswith("--lua-gc") and "=@" in a and not _inside(a.split("=@", 1)[1], base):
                        return "неверные параметры"
            return ""
        if kind in ("xray", "xray_legacy", "singbox"):
            if len(args) != 3 or args[0] != "run" or args[1] != "-c":
                return "неверные параметры"
            if frozen and _norm(args[2]) == _norm(frozen):
                return ""  # копия в папке администратора: уже проверена в _freeze_config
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

    def _winws_roots(self, kind: str, cwd: str = "") -> list:
        """Откуда zapret может читать файлы: своя сборка (и её место у программы — там списки), папка data."""
        roots = []
        for exe in (self.allowed.get(kind), self.src.get(kind)):
            if exe:
                roots.append(os.path.dirname(os.path.dirname(exe)))
        if self.data_dir:
            roots.append(self.data_dir)
        return roots

    def _check_run(self, kind: str, args: list) -> str:
        """Разовые команды: клиент AmneziaWG («включить наш конфиг» или «выключить туннель») и DNS адаптера
        (только наш фильтр 127.0.0.1 или прежние адреса — см. dns_commands)."""
        if kind == "dns":
            # 1.38.2: в режиме задачи (без окна Windows) — только «автоматически» (DHCP). Любые адреса DNS для всего
            # компьютера без вопроса Windows — это то, о чём попросила бы и чужая программа того же пользователя;
            # прежние адреса старой версии возвращает обычный запуск помощника (с окном)
            if self.src and args and args[0] == "static":
                return "прежние адреса DNS возвращаются только из обычного запуска (с окном Windows)"
            return "" if dns_commands(list(args)) else "неверные параметры"
        if kind == "kill_own":
            return "" if not args else "неверные параметры"
        if kind == "stop_foreign_dpi":
            return "" if not args else "неверные параметры"
        if kind == "tun_cleanup":
            return "" if not args else "неверные параметры"
        if kind == "awg_log":
            return "" if not args else "неверные параметры"
        if kind in ("trust_install", "trust_remove"):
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
        if kind == "trust_install":
            return self._trust_install()
        if kind == "trust_remove":
            return self._trust_remove()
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
        own = find_own(list(self.allowed.values()) + list(self.src.values()), self.list_processes(), {os.getpid()})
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
            mine = [r for r in (own_root, _norm(trust_dir()) if trust_dir() else "") if r]
            if base in FOREIGN_DPI_EXES and not any(_norm(path).startswith(r + os.sep) for r in mine) \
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
        if kind not in self.allowed or _norm(exe) not in (self.allowed[kind], self.src.get(kind)):
            return {"ok": False, "error": "запрещённая программа"}
        env = None
        if self.src.get(kind):
            exe = self.allowed[kind]
            args = self._remap(kind, list(args))
            if kind in ("xray", "xray_legacy"):  # geoip.dat / geosite.dat — данные, лежат у программы
                env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.dirname(self.src[kind]))
        frozen = ""
        if kind in ("xray", "xray_legacy", "singbox"):
            args, error = self._freeze_config(name, kind, list(args))
            if error:
                return {"ok": False, "error": error}
            if not _inside(args[2], self.data_dir):
                frozen = args[2]
        error = self._check_args(kind, list(args), cwd, frozen)
        if error:
            return {"ok": False, "error": error}
        homes = [os.path.dirname(self.allowed[kind])] + ([os.path.dirname(self.src[kind])] if self.src.get(kind) else [])
        if cwd and not any(_inside(cwd, h) for h in homes):
            return {"ok": False, "error": "рабочая папка вне программы"}  # 1.38.2: не запускать из чужой папки
        self.stop(name)
        if frozen:
            with self.lock:
                self.frozen[name] = frozen
        flags = 0x08000000 if IS_WINDOWS else 0  # без окна консоли
        try:
            proc = subprocess.Popen([exe] + list(args), cwd=cwd or None, stdin=subprocess.DEVNULL, env=env,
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

    def _lua_in_build(self, code: str, base: str) -> bool:
        code = code.strip().strip('"')
        if not code:
            return False
        if not hasattr(self, "_build_text"):
            parts = []
            for top, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if d.lower() not in TRUST_SKIP_DIRS]
                for name in files:
                    if name.lower().endswith((".bat", ".cmd")):
                        try:
                            with open(os.path.join(top, name), encoding="utf-8", errors="replace") as f:
                                parts.append(f.read())
                        except OSError:
                            pass
            self._build_text = "\n".join(parts)
        if code in self._build_text:
            return True
        # кавычки внутри строки теряются при разборе .bat — сравниваем и без них
        if not hasattr(self, "_build_plain"):
            self._build_plain = self._build_text.replace('"', "")
        return code.replace('"', "") in self._build_plain

    def _remap(self, kind: str, args: list) -> list:
        """Скрипты lua zapret2 (=@путь в сборке у программы) — из копии: код с правами администратора берётся только
        оттуда, куда пишет лишь администратор."""
        if kind != "winws2":
            return args
        src_root = os.path.dirname(os.path.dirname(self.src[kind]))
        dst_root = os.path.dirname(os.path.dirname(self.allowed[kind]))
        out = []
        for a in args:
            if "=@" in a and a.lower().startswith(("--lua-init", "--lua-gc")):
                head, path = a.split("=@", 1)
                if _inside(path, src_root):
                    a = head + "=@" + os.path.join(dst_root, os.path.relpath(os.path.abspath(path), src_root))
            out.append(a)
        return out

    # ---------- 1.36.3: копия в Program Files и задача Планировщика ----------

    def _trust_install(self) -> dict:
        """Положить копию (Python, помощник, программы) в Program Files → VEDOMYJ → Helper и создать задачу.
        Только из обычного запуска с окном Windows (не из самой задачи) и только из путей, известных помощнику."""
        if self.src:
            return {"ok": False, "error": "обновить копию можно только из обычного запуска"}
        dst = trust_dir()
        if not dst or not IS_WINDOWS:
            return {"ok": False, "error": "нет папки Program Files"}
        files = trust_files(self.allowed)
        if not files:
            return {"ok": False, "error": "нет программ для копии"}
        base = sys.base_prefix
        tmp = dst + ".new"
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            os.makedirs(tmp)
            for rel, full in list(python_files(base).items()):
                target = os.path.join(tmp, "python", rel)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy2(full, target)
            pth = os.path.join(tmp, "python", "python%d%d._pth" % sys.version_info[:2])
            if not any(n.lower().endswith("._pth") for n in os.listdir(os.path.join(tmp, "python"))):
                with open(pth, "w", encoding="utf-8") as f:  # только своя библиотека: без PYTHONPATH и site-packages
                    f.write("Lib\nDLLs\n")
            allowed_dst = {}
            for rel, full in files.items():
                target = os.path.join(tmp, "bin", rel)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy2(full, target)
            bin_src = os.path.dirname(self.allowed["xray"])
            for kind, exe in self.allowed.items():
                if _inside(exe, bin_src) and os.path.relpath(exe, bin_src) in files:
                    allowed_dst[kind] = os.path.join(dst, "bin", os.path.relpath(exe, bin_src))
            script = os.path.abspath(__file__)
            shutil.copy2(script, os.path.join(tmp, "admin_helper.py"))
            sid = _user_sid()
            if not sid:
                raise OSError("не узнал пользователя Windows")
            manifest = {"version": 1, "data": self.data_dir, "user_sid": sid, "allowed": allowed_dst,
                        "src": {k: self.allowed[k] for k in allowed_dst},
                        "key": trust_key(self.allowed, script, base), "at": int(time.time())}
            with open(os.path.join(tmp, TRUST_MANIFEST), "w", encoding="utf-8") as f:
                json.dump(manifest, f, ensure_ascii=False, indent=1)
            self._trust_task_delete()
            shutil.rmtree(dst, ignore_errors=True)
            if os.path.exists(dst):
                raise OSError("старая копия занята — перезапусти программу")
            os.replace(tmp, dst)
            xml = os.path.join(dst, "task.xml")
            with open(xml, "w", encoding="utf-16") as f:
                f.write(task_xml(sid, os.path.join(dst, "python", "pythonw.exe"), os.path.join(dst, "admin_helper.py"),
                                 os.path.join(dst, TRUST_MANIFEST)))
            r = self._exec(["schtasks", "/create", "/tn", TASK_NAME, "/xml", xml, "/f"], 30)
            if r.returncode != 0:
                raise OSError((r.stdout + r.stderr).decode("cp866", "replace").strip()[-300:] or "задача не создалась")
        except (OSError, shutil.Error, subprocess.TimeoutExpired) as exc:
            shutil.rmtree(tmp, ignore_errors=True)
            return {"ok": False, "error": str(exc)[-300:]}
        return {"ok": True, "files": len(files)}

    def _trust_task_delete(self) -> None:
        try:
            self._exec(["schtasks", "/delete", "/tn", TASK_NAME, "/f"], 30)
        except (OSError, subprocess.TimeoutExpired):
            pass

    def _trust_remove(self) -> dict:
        """Выключить: удалить задачу и описание копии (копией больше не воспользоваться); файлы — что не заняты
        (занятые — сам Python задачи — уберёт следующий обычный запуск помощника)."""
        self._trust_task_delete()
        dst = trust_dir()
        if dst:
            try:
                os.remove(os.path.join(dst, TRUST_MANIFEST))
            except OSError:
                pass
            if not self.src:
                shutil.rmtree(dst, ignore_errors=True)
            shutil.rmtree(dst + ".new", ignore_errors=True)
        return {"ok": True}

    def _tail(self, name: str) -> str:
        return self.tails.get(name, b"").decode("utf-8", "replace").strip()[-400:]

    def stop(self, name: str) -> dict:
        with self.lock:
            proc = self.procs.pop(name, None)
            copy = self.frozen.pop(name, "")
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if copy:
            try:
                os.remove(copy)
            except OSError:
                pass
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
    clean_run_dir(helper.run_dir())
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


def task_helper(manifest_path: str) -> Helper | None:
    """Запуск задачей Планировщика: всё — из описания копии (его может записать только администратор), от программы
    берутся лишь ключ сеанса и номер её процесса (файл-просьба в папке data; его тут же удаляем)."""
    folder = trust_dir()
    if not folder or _norm(os.path.dirname(os.path.abspath(manifest_path))) != _norm(folder) \
            or not _inside(os.path.abspath(__file__), folder):
        return None
    data = read_manifest()
    data_dir = str(data.get("data") or "")
    allowed = {k: str(v) for k, v in (data.get("allowed") or {}).items()}
    src = {k: str(v) for k, v in (data.get("src") or {}).items()}
    if not data_dir or not allowed or any(not _inside(v, folder) for v in allowed.values()):
        return None
    req = os.path.join(data_dir, REQUEST_FILE)
    try:
        if os.path.islink(req):
            return None
        with open(req, encoding="utf-8") as f:
            ask = json.load(f)
    except (OSError, ValueError):
        return None
    finally:
        try:
            os.remove(req)
        except OSError:
            pass
    token, parent = str(ask.get("token") or ""), ask.get("parent")
    if not TOKEN_RE.match(token) or not isinstance(parent, int) or parent <= 0 or not pid_alive(parent):
        return None
    return Helper(token, allowed, parent, data_dir, src=src)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--task", default="")
    p.add_argument("--token", default="")
    p.add_argument("--port-file", default="")
    p.add_argument("--parent", type=int, default=0)
    p.add_argument("--data", default="")
    p.add_argument("--allow", action="append", default=[])
    a = p.parse_args()
    if a.task:
        helper = task_helper(a.task)
        if helper:
            serve(helper, os.path.join(helper.data_dir, "admin_helper.json"))
        return
    if not (a.token and a.port_file and a.data):
        p.error("нужны --token, --port-file и --data")
    allowed = dict(item.split("=", 1) for item in a.allow if "=" in item)
    folder = trust_dir()  # копия выключена, а файлы были заняты — убрать остатки
    if folder and os.path.isdir(folder) and not os.path.isfile(os.path.join(folder, TRUST_MANIFEST)):
        shutil.rmtree(folder, ignore_errors=True)
    serve(Helper(a.token, allowed, a.parent, a.data), a.port_file)


if __name__ == "__main__":
    main()
