"""AmneziaWG на компьютере: «отдельный VPN», который запускает официальный клиент AmneziaWG для Windows.

AmneziaWG — это WireGuard с маскировкой (мусорные пакеты, случайные заголовки, сигнатуры перед рукопожатием),
поэтому его не узнаёт оборудование провайдера. Ядро Xray его не умеет, sing-box тоже, поэтому программа:
  • хранит конфиги AmneziaWG вместе со своими серверами (строкой awg://, в зашифрованных настройках);
  • включает туннель командой клиента «amneziawg.exe /installtunnelservice <файл.conf>» через помощника с правами
    администратора (в его белом списке — только этот exe из Program Files и только наш файл в папке data);
  • выключает — «/uninstalltunnelservice vedomyj» и стирает файл с закрытым ключом.
1.30 «Своя Амнезия»: отдельную программу ставить не нужно. Если её нет, программа сама скачивает официальный
установщик Amnezia с GitHub (контрольная сумма сверяется с GitHub), а помощник распаковывает его без установки
(msiexec /a) в Program Files → VEDOMYJ → AmneziaWG, проверив подпись Amnezia, — это движок, как Xray.
Выключается настройкой «Свой движок AmneziaWG» (awg_auto_engine).
Пока работает AmneziaWG, весь трафик компьютера идёт через него: ядро Xray выключено, правила программы
(российское напрямую, свои маршруты) в этом режиме не действуют — так и пишется в окне.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import subprocess
import sys
import threading
import time

from . import links, warp
from .links import Server

IS_WINDOWS = sys.platform == "win32"
TUNNEL = "vedomyj"
SERVICE = f"AmneziaWGTunnel${TUNNEL}"
CLIENT_REPO = "amnezia-vpn/amneziawg-windows-client"
DOWNLOAD_URL = f"https://github.com/{CLIENT_REPO}/releases"


def own_dir() -> str:
    """Движок, распакованный программой (та же папка, что у помощника: Program Files → VEDOMYJ → AmneziaWG)."""
    for env in ("ProgramW6432", "ProgramFiles"):
        root = os.environ.get(env)
        if root and os.path.isdir(root):
            return os.path.join(root, "VEDOMYJ", "AmneziaWG")
    return ""


def find_client() -> str:
    """Путь к amneziawg.exe: установленная программа AmneziaWG или движок, распакованный программой; иначе ""."""
    if not IS_WINDOWS:
        return ""
    own = own_dir()  # 1.39.1: свой движок первым (как у помощника) — он свежий и умеет AmneziaWG 3.1
    if own and os.path.isfile(os.path.join(own, "amneziawg.exe")):
        return os.path.join(own, "amneziawg.exe")
    for env in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
        root = os.environ.get(env)
        if root:
            path = os.path.join(root, "AmneziaWG", "amneziawg.exe")
            if os.path.isfile(path):
                return path
    return ""


def client_major(path: str, own_tag: str = "") -> int:
    """Главная цифра версии клиента AmneziaWG (2 или 3); 0 — не узнали. Свой движок — по метке выпуска,
    установленная программа — по версии файла."""
    if not path:
        return 0
    if own_dir() and os.path.normcase(path).startswith(os.path.normcase(own_dir())) and own_tag:
        m = re.match(r"v?(\d+)\.", own_tag)
        return int(m.group(1)) if m else 0
    if not IS_WINDOWS:
        return 0
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                              f"(Get-Item -LiteralPath '{path}').VersionInfo.FileVersion"], capture_output=True, text=True,
                             encoding="oem", errors="replace", timeout=15, creationflags=0x08000000).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 0
    m = re.match(r"(\d+)\.", out)
    return int(m.group(1)) if m else 0


def arch() -> str:
    m = (os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE") or platform.machine()).lower()
    return "arm64" if m in ("arm64", "aarch64") else "amd64"


def pick_msi(release: dict, cpu: str) -> dict:
    """Официальный установщик для этого компьютера: amneziawg-amd64-3.1.0.msi и т.п."""
    rx = re.compile(rf"^amneziawg-{cpu}-\d{{1,4}}(\.\d{{1,6}}){{1,3}}\.msi$")
    for a in release.get("assets") or []:
        if rx.match(str(a.get("name") or "")) and str(a.get("browser_download_url") or "").startswith("https://"):
            return a
    return {}


def find_msi_files(dirs: list[str], cpu: str) -> list[str]:
    """1.35.1: официальный установщик AmneziaWG, скачанный из канала (GitHub у человека может быть закрыт):
    amneziawg-amd64-2.0.0.msi или «… (1).msi» (так Telegram называет повторную загрузку). Новые — первыми."""
    rx = re.compile(rf"^amneziawg-{cpu}-(\d{{1,4}}(?:\.\d{{1,6}}){{1,3}})(?: \(\d{{1,3}}\))?\.msi$", re.I)
    found = []
    for d in dirs:
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            m = rx.match(n)
            path = os.path.join(d, n)
            if m and os.path.isfile(path) and os.path.getsize(path) < 64 * 1024 * 1024:
                found.append((tuple(int(x) for x in m.group(1).split(".")), os.path.getmtime(path), path))
    return [p for _v, _t, p in sorted(found, reverse=True)]


def handshake_state(log: str, tunnel: str = "") -> str:
    """По журналу клиента AmneziaWG: "ok" — сервер ответил на рукопожатие, "none" — рукопожатие так и не прошло,
    "" — не понять (журнала нет)."""
    lines = [ln for ln in (log or "").splitlines() if not tunnel or tunnel in ln][-120:]
    ok = any("Received handshake response" in ln or "Keypair 1 created" in ln or "Receiving keepalive packet" in ln
             for ln in lines)
    if ok:
        return "ok"
    if any("Handshake did not complete" in ln or "Sending handshake initiation" in ln for ln in lines):
        return "none"
    return ""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _service_state(name: str) -> int | None:
    """Состояние службы через API Windows (без запуска sc.exe): 4 — работает, 1 — остановлена,
    0 — службы нет; None — API недоступно."""
    try:
        import ctypes
        from ctypes import wintypes
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        adv.OpenSCManagerW.restype = wintypes.HANDLE
        adv.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        adv.OpenServiceW.restype = wintypes.HANDLE
        adv.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
        adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]

        class Status(ctypes.Structure):
            _fields_ = [(n, wintypes.DWORD) for n in ("type", "state", "accepted", "exit", "svc_exit",
                                                       "checkpoint", "wait_hint")]
        adv.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(Status)]
    except (AttributeError, OSError, ImportError):
        return None
    scm = adv.OpenSCManagerW(None, None, 0x0001)  # SC_MANAGER_CONNECT — хватает обычных прав
    if not scm:
        return None
    try:
        svc = adv.OpenServiceW(scm, name, 0x0004)  # SERVICE_QUERY_STATUS
        if not svc:
            return 0 if ctypes.get_last_error() == 1060 else None  # 1060 — такой службы нет
        try:
            st = Status()
            if not adv.QueryServiceStatus(svc, ctypes.byref(st)):
                return None
            return int(st.state)
        finally:
            adv.CloseServiceHandle(svc)
    finally:
        adv.CloseServiceHandle(scm)


def service_running(name: str = SERVICE) -> bool:
    """Работает ли служба туннеля. Обычно — через API Windows (без запуска программ: монитор
    спрашивает каждые 5 секунд); если API недоступно — через «sc query»."""
    if not IS_WINDOWS:
        return False
    state = _service_state(name)
    if state is not None:
        return state == 4  # SERVICE_RUNNING
    try:
        out = subprocess.run(["sc", "query", name], capture_output=True, timeout=8,
                             creationflags=0x08000000).stdout.decode("cp866", "replace")
    except (OSError, subprocess.SubprocessError):
        return False
    return "RUNNING" in out


class Runner:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.client = find_client()
        self.folder = os.path.join(data_dir, "awg")
        self.conf_path = os.path.join(self.folder, TUNNEL + ".conf")

    def refresh(self) -> str:
        self.client = find_client()
        return self.client

    def running(self) -> bool:
        return service_running()

    def write_conf(self, conf: str) -> None:
        """Файл для клиента. Команды PreUp/PostUp выкидываются: с правами администратора они не нужны и опасны."""
        lines = [x for x in conf.strip().splitlines()
                 if x.split("=", 1)[0].strip().lower() not in ("preup", "postup", "predown", "postdown")]
        os.makedirs(self.folder, exist_ok=True)
        if os.path.islink(self.conf_path):
            os.remove(self.conf_path)
        with open(self.conf_path, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")

    def wipe(self) -> None:
        try:
            if os.path.isfile(self.conf_path):
                with open(self.conf_path, "r+b") as f:
                    f.write(b"\0" * os.path.getsize(self.conf_path))
                os.remove(self.conf_path)
        except OSError:
            pass


class AwgMixin:
    """Часть движка: включить и выключить AmneziaWG, следить, что туннель жив."""

    def awg_servers(self) -> list[Server]:
        return [s for s in self.servers if s.engine == "awg"]

    def _awg_admin(self) -> None:
        if self.awg.client or self.awg.refresh():
            return
        if IS_WINDOWS and self.settings.get("awg_auto_engine", True):
            self.awg_engine_get()
            return
        raise RuntimeError("Для AmneziaWG нужен движок AmneziaWG. Включи «Свой движок AmneziaWG» (Настройки → Обновления) "
                           "или скачай программу AmneziaWG на GitHub («Движок → AmneziaWG → Скачать клиент»).")

    def awg_from_file(self) -> str:
        """1.35.1: движок AmneziaWG из файла в «Загрузках» (amneziawg-amd64-….msi из канала) — когда GitHub закрыт.
        Файл копируется в data/awg, помощник проверяет подпись Amnezia и распаковывает. Путь из окна не принимается."""
        from . import update
        files = find_msi_files(update.download_dirs(), arch())
        if not files:
            raise RuntimeError(f"В «Загрузках» нет установщика AmneziaWG (amneziawg-{arch()}-….msi). Скачай его из канала "
                               "или с GitHub и нажми ещё раз.")
        src = files[0]
        os.makedirs(self.awg.folder, exist_ok=True)
        name = re.sub(r" \(\d{1,3}\)(?=\.msi$)", "", os.path.basename(src))
        dst = os.path.join(self.awg.folder, name)
        import shutil
        shutil.copyfile(src, dst)
        tag = re.search(r"-(\d[\d.]*)\.msi$", name).group(1)
        self.progress("Распаковываю движок AmneziaWG (без установки)…")
        self._awg_unpack(dst, tag)
        self.resolve("awg_engine")
        return tag

    def _awg_unpack(self, path: str, tag: str) -> None:
        try:
            r = self.admin.run("awg_unpack", [path], timeout=240)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        if not r.get("ok"):
            raise RuntimeError(f"Движок AmneziaWG не готов: {r.get('error') or 'помощник вернул ошибку'}.")
        if not self.awg.refresh():
            raise RuntimeError("Движок AmneziaWG распакован, но не найден — попробуй ещё раз.")
        self.settings["awg_engine_ver"] = tag
        self.save()
        self.log(f"Движок AmneziaWG {tag} готов (официальный, без установки отдельной программы).")

    def awg_engine_get(self) -> str:
        """Скачать официальный установщик AmneziaWG и распаковать движок без установки (через помощника).
        1.35.1: GitHub закрыт — берётся установщик из «Загрузок»; нет и его — «!» с кнопкой «Взять из «Загрузок»»."""
        from . import dpi, netutil, update
        cpu = arch()
        if find_msi_files(update.download_dirs(), cpu):
            return self.awg_from_file()
        self.progress("Скачиваю движок AmneziaWG (официальный, ~4 МБ)…")
        os.makedirs(self.awg.folder, exist_ok=True)

        def job(port):
            release = dpi.latest_release(CLIENT_REPO, port)
            asset = pick_msi(release, cpu)
            if not asset:
                raise RuntimeError(f"в выпуске AmneziaWG нет установщика для {cpu}")
            path = os.path.join(self.awg.folder, asset["name"])
            netutil.download_file(asset["browser_download_url"], path, proxy_port=port, timeout=180)
            want = str(asset.get("digest") or "")
            if want.startswith("sha256:") and sha256_file(path) != want[7:].lower():
                os.remove(path)
                raise RuntimeError("скачанный установщик AmneziaWG повреждён (не совпала контрольная сумма GitHub)")
            return path, str(release.get("tag_name") or "")

        try:
            path, tag = self._fetch_any(job, "AmneziaWG")
        except Exception as exc:
            self.problem("awg_engine", "Движок AmneziaWG не скачался", str(exc), where="Движок → AmneziaWG",
                         fix=f"Скачай файл amneziawg-{cpu}-….msi из канала программы (или с GitHub на другом устройстве) "
                             "в «Загрузки» и нажми «Взять из «Загрузок»».", action="awg_from_file")
            raise
        self.progress("Распаковываю движок AmneziaWG (без установки)…")
        self._awg_unpack(path, tag)
        self.resolve("awg_engine")
        return tag

    def connect_awg(self, srv: Server) -> None:
        if srv.engine != "awg":
            raise RuntimeError("Это не конфиг AmneziaWG.")
        self._awg_admin()
        if self.connected or self.kill_on:
            self.disconnect(quiet=True)  # весь трафик возьмёт AmneziaWG — ядро Xray не нужно
        self.disconnect_awg(quiet=True)  # прошлый туннель (и оставшийся от прошлого запуска) — выключить
        self.progress(f"Включаю AmneziaWG: {srv.name}")
        if warp.is_warp(srv.awg_conf):
            self._connect_warp(srv)
        else:
            self._awg_need_gen(srv.awg_conf)
            self._awg_up(srv.awg_conf)
            self._awg_verify(srv)
        self.awg_active = srv
        self.settings["last_awg_key"] = srv.key
        self.resolve("awg_down")
        self.resolve("warp_dead")
        self.save()
        self.log(f"Подключено через AmneziaWG: {srv.name}. Весь трафик компьютера идёт через него.")
        self.notify("status")

    def _awg_need_gen(self, conf: str) -> None:
        """1.39.1: конфиг AmneziaWG 3.x (шифрование заголовков и т.п.) старый клиент 2.0 не примет — взять свежий движок."""
        if links.awg_generation(conf) < 3 or not IS_WINDOWS:
            return
        if client_major(self.awg.client, self.settings.get("awg_engine_ver", "")) >= 3:
            return
        if not self.settings.get("awg_auto_engine", True):
            raise RuntimeError("Это конфиг AmneziaWG 3.x, а установленная программа AmneziaWG старше. Обнови AmneziaWG "
                               "или включи «Свой движок AmneziaWG» в настройках.")
        self.log("Конфиг AmneziaWG 3.x: беру свежий движок AmneziaWG (старый его не примет).")
        self.awg_engine_get()
        if client_major(self.awg.client, self.settings.get("awg_engine_ver", "")) < 3:
            raise RuntimeError("Свежий движок AmneziaWG 3.x не получился — этот конфиг пока не включить.")

    def _awg_up(self, conf: str) -> None:
        """Записать конфиг и включить туннель клиентом AmneziaWG (через помощника с правами администратора)."""
        self.awg.write_conf(conf)
        r = self.admin.run("awg", ["/installtunnelservice", self.awg.conf_path])
        if not r.get("ok"):
            self.awg.wipe()
            raise RuntimeError(f"AmneziaWG не включился: {r.get('error') or 'клиент AmneziaWG вернул ошибку'}. "
                               "Можно открыть AmneziaWG и добавить туда файл конфига вручную.")
        deadline = time.time() + 12
        while time.time() < deadline and not self.awg.running():
            time.sleep(0.4)
        if not self.awg.running():
            self.admin.run("awg", ["/uninstalltunnelservice", TUNNEL])
            self.awg.wipe()
            raise RuntimeError("Туннель AmneziaWG не запустился. Проверь конфиг или открой AmneziaWG и посмотри журнал.")

    awg_verify_on = IS_WINDOWS   # 1.35.1: после включения проверить, что интернет идёт (в самопроверке — свой тест)
    AWG_VERIFY_FOR = 12.0        # с

    def _awg_verify(self, srv: Server) -> None:
        """Туннель включился — а идёт ли через него интернет? Нет — по журналу клиента понятно почему:
        сервер не ответил на рукопожатие (выключен, UDP закрыт, конфиг этого устройства не принят) — туннель
        выключается, чтобы не оставить компьютер без интернета; ответил, но сайты не идут — «!» с подсказкой."""
        from . import netutil
        if not self.awg_verify_on:
            return
        deadline = time.time() + self.AWG_VERIFY_FOR
        while time.time() < deadline:
            self.check_stop()
            for host, path in ((self.settings.get("ping_host"), self.settings.get("ping_path")),
                               ("www.gstatic.com", "/generate_204")):
                if host and netutil.http_ping(host, path or "/", None, rounds=1, timeout=3)["ok"]:
                    self.resolve("awg_dead")
                    return
            time.sleep(1.0)
        try:
            state = handshake_state(str(self.admin.run("awg_log", [], timeout=25).get("log") or ""), TUNNEL)
        except Exception:  # noqa: BLE001 — журнал — только для понятной причины
            state = ""
        if state == "ok":
            self.problem("awg_dead", f"AmneziaWG «{srv.name}»: сервер отвечает, а сайты не открываются",
                         "Рукопожатие с сервером прошло, но интернет через туннель не идёт: на сервере не включена "
                         "пересылка трафика или не отвечает DNS из конфига.", where="Движок → AmneziaWG",
                         fix="Попробуй другой конфиг. Если сервер свой — нажми у него «AmneziaWG 2.0» ещё раз.")
            self.log(f"AmneziaWG «{srv.name}»: сервер отвечает на рукопожатие, но интернет через туннель не идёт.")
            return
        self._awg_down()
        if state == "none":
            raise RuntimeError("Сервер AmneziaWG не ответил на рукопожатие. Так бывает, когда сервер выключен, провайдер "
                               "режет UDP на его порт, или сервер больше не принимает этот конфиг (устройство удалено, "
                               "не совпадают параметры маскировки) — возьми свежий конфиг. AmneziaWG выключен, "
                               "интернет — как был.")
        raise RuntimeError("Через AmneziaWG интернет не пошёл за 12 секунд. Сервер не отвечает или конфиг устарел — "
                           "проверь конфиг или возьми новый. AmneziaWG выключен, интернет — как был.")

    def _awg_down(self) -> None:
        """Выключить туннель (между попытками WARP): без записей в журнал."""
        try:
            self.admin.run("awg", ["/uninstalltunnelservice", TUNNEL])
        except Exception as exc:
            self.log(f"AmneziaWG: {exc}")
        deadline = time.time() + 6
        while time.time() < deadline and self.awg.running():
            time.sleep(0.3)
        self.awg.wipe()

    # ---------- бесплатный WARP ----------

    WARP_VERIFY_DELAYS = (1.0, 2.5, 3.5)  # когда проверять, что трафик идёт через WARP (всего ~7 с)
    WARP_HEALTH_EVERY = 60
    WARP_HEALTH_RECHECK = 10.0
    WARP_NETS_MAX = 30

    def _warp_check(self) -> bool:
        return warp.trace_ok()

    def _warp_verify(self) -> bool:
        for delay in self.WARP_VERIFY_DELAYS:
            if self.conn_stop.is_set():
                break
            time.sleep(delay)
            if self._warp_check():
                return True
        return False

    def _warp_net(self) -> str:
        """Ключ сети для памяти обманок (хеш, как у памяти способов). До включения туннеля — иначе
        провайдером оказался бы Cloudflare."""
        if not self.settings.get("net_memory", True):
            return ""
        try:
            return self._net_id(cached_only=True) or self._net_id()
        except Exception:
            return ""

    def _warp_candidates(self, srv: Server, net: str, skip: str = ""):
        """Варианты конфига по очереди: рабочий в этой сети раньше → как в конфиге → наборы обманок."""
        saved = (self.settings.get("warp_nets") or {}).get(net) if net else None
        if saved:
            yield warp.variant(srv.awg_conf, saved)
        yield srv.awg_conf
        for i in range(len(warp.PRESETS)):
            yield warp.variant(srv.awg_conf, warp.preset(i))

    @staticmethod
    def _warp_sig(conf: str) -> str:
        p = warp.current_params(conf)
        return f"{p.get('endpoint')}|{p.get('i1')}" if p else conf

    def _connect_warp(self, srv: Server, skip: str = "") -> None:
        """Включить WARP: каждый вариант обманок — туннель и проверка, что Cloudflare видит трафик через WARP.
        Не прошло — следующий вариант. Рабочий запоминается для этой сети."""
        net = self._warp_net()
        seen = {skip} if skip else set()
        total = 2 + len(warp.PRESETS)
        tried = 0
        for conf in self._warp_candidates(srv, net):
            sig = self._warp_sig(conf)
            if sig in seen:
                continue
            seen.add(sig)
            tried += 1
            self.check_stop()
            self.progress(f"WARP: пробую обманки, вариант {tried} из {total}")
            self._awg_up(conf)
            if self._warp_verify():
                self._warp_conf = conf
                p = warp.current_params(conf)
                if net and p:
                    nets = dict(self.settings.get("warp_nets") or {})
                    nets.pop(net, None)
                    nets[net] = {k: p[k] for k in ("endpoint", "jc", "jmin", "jmax", "i1")}
                    while len(nets) > self.WARP_NETS_MAX:
                        nets.pop(next(iter(nets)))
                    self.settings["warp_nets"] = nets
                if tried > 1:
                    self.log(f"WARP работает с обманками «{p.get('label', '') if p else ''}» (вариант {tried}).")
                return
            self._awg_down()
        raise RuntimeError(f"WARP не пробился в этой сети: проверил {tried} вариантов обманок. Провайдер блокирует "
                           "WARP — попробуй позже, в другой сети или используй обычный VPN-сервер.")

    def _warp_bases(self) -> list[str]:
        return [f"https://{h}" for h in warp.API_HOSTS]

    def _warp_register(self, port: int | None, base: str) -> dict:
        return warp.register(warp.opener_for(port), base)

    def create_warp(self) -> Server:
        """Зарегистрировать бесплатный WARP и сохранить его конфиг среди своих серверов (прошлый свой WARP
        заменяется). Если VPN включён — регистрация идёт через него: напрямую в России её часто блокируют."""
        routes: list = []
        if self.connected and self.ports.get("health"):
            routes.append(self.ports["health"])
        routes.append(None)
        acct, kinds = None, []
        for port in routes:
            for base in self._warp_bases():
                self.check_stop()
                self.progress("Регистрирую WARP у Cloudflare" + (" через VPN" if port else ""))
                try:
                    acct = self._warp_register(port, base)
                    break
                except warp.WarpError as exc:
                    kinds.append(exc.kind)
                    if port:
                        self.log(f"WARP: регистрация через VPN не удалась ({exc}).")
                    else:
                        self.log(f"WARP: регистрация напрямую не удалась ({exc}).")
            if acct:
                break
        if not acct:
            if "limit" in kinds:
                raise RuntimeError("Cloudflare сейчас не даёт создать WARP: слишком много регистраций с твоего "
                                   "адреса. Попробуй через полчаса.")
            if routes[0]:
                raise RuntimeError("Не получилось связаться с Cloudflare ни через VPN, ни напрямую. Попробуй позже.")
            raise RuntimeError("Не получилось связаться с Cloudflare: в твоей сети регистрацию WARP, похоже, "
                               "блокируют. Включи на минуту любой VPN-сервер и нажми снова — регистрация пройдёт "
                               "через него. Или вставь готовый конфиг WARP через «+».")
        net = self._warp_net()
        saved = (self.settings.get("warp_nets") or {}).get(net) if net else None
        conf = warp.build_conf(acct, saved or warp.preset(0))
        link = links.awg_link(conf, warp.NAME)
        old = [x for x in self.servers if x.sub_id == "manual" and x.engine == "awg" and x.name == warp.NAME]
        if self.awg_active and self.awg_active in old:
            self.disconnect_awg(quiet=True)
        drop = {x.link for x in old}
        saved_links = [x for x in self.settings.get("manual_links", []) if x.strip() not in drop]
        saved_links.append(link)
        self.settings["manual_links"] = saved_links
        self._rebuild_servers()
        srv = next((x for x in self.servers if x.link == link), None)
        if not srv:
            raise RuntimeError("Конфиг WARP не сохранился.")
        self.settings["last_awg_key"] = srv.key
        self.save()
        self.log("Создан бесплатный WARP (ключи созданы на этом компьютере).")
        self.notify("servers")
        return srv

    def warp_start(self) -> None:
        """Кнопка «Создать бесплатный WARP»: создать конфиг, выбрать способ AmneziaWG и, если клиент
        AmneziaWG установлен, сразу включить."""
        srv = self.create_warp()
        if self.method() != "awg":
            self.set_method("awg")
        if not self.awg.client and not self.awg.refresh():
            self.notify("info", text="WARP создан. Чтобы включить его, установи программу AmneziaWG и нажми большую кнопку.")
            return
        self.connect(srv)

    def awg_conf_text(self, srv: Server) -> str:
        """Конфиг для ручного переноса: у работающего WARP — с обманками, которые сейчас пробивают блокировку."""
        if self.awg_active is srv and getattr(self, "_warp_conf", ""):
            return self._warp_conf
        return srv.awg_conf

    def _warp_health(self) -> None:
        """Раз в минуту, пока работает WARP: идёт ли трафик. Два промаха подряд — подобрать другие обманки."""
        srv = self.awg_active
        if not srv or not warp.is_warp(srv.awg_conf) or getattr(self, "_warp_checking", False) or self.is_busy():
            return
        self._warp_checking = True

        def job():
            try:
                if self._warp_check():
                    return
                time.sleep(self.WARP_HEALTH_RECHECK)
                if self.awg_active is not srv or self._warp_check() or self.is_busy():
                    return
                self.log("WARP перестал пропускать трафик — подбираю другие обманки.")
                self.run_task("Чиню WARP", self._warp_repair, srv, lane="conn")
            finally:
                self._warp_checking = False
        threading.Thread(target=job, daemon=True).start()

    def _warp_repair(self, srv: Server) -> None:
        if self.awg_active is not srv:
            return
        self._lane.why = "WARP перестал пропускать трафик"
        skip = self._warp_sig(getattr(self, "_warp_conf", "") or srv.awg_conf)
        self._warp_switching = True
        try:
            self._awg_down()
            try:
                self._connect_warp(srv, skip=skip)
            except Exception as exc:
                self.awg_active = None
                self._warp_conf = ""
                self._journal("fail", srv, str(exc))
                self.problem("warp_dead", "WARP не пропускает трафик", str(exc), where="Способ → AmneziaWG",
                             fix="Попробуй позже, в другой сети или выбери обычный VPN-сервер.")
                self.notify("status")
                return
        finally:
            self._warp_switching = False
        self.save()
        self._journal("reconnect", srv)
        self.notify("status")

    def disconnect_awg(self, quiet: bool = False) -> None:
        if self.awg.client and (self.awg_active or self.awg.running()):  # иначе незачем спрашивать права администратора
            try:
                self.admin.run("awg", ["/uninstalltunnelservice", TUNNEL])
            except Exception as exc:  # туннель мог уже быть выключен в самом клиенте
                self.log(f"AmneziaWG: {exc}")
        self.awg.wipe()
        was = self.awg_active
        self._warp_conf = ""
        if was and not quiet:
            self._journal("disconnect", was)
        self.awg_active = None
        if was and not quiet:
            self.log(f"AmneziaWG выключен: {was.name}.")
        self.notify("status")

    def awg_watch(self) -> None:
        """Из монитора: туннель выключили в самом клиенте или он упал — сказать об этом."""
        if self.awg_active and not getattr(self, "_warp_switching", False) and not self.awg.running():
            name = self.awg_active.name
            self.awg_active = None
            self.awg.wipe()
            self.log(f"Туннель AmneziaWG «{name}» остановился.")
            self.journal.add("disconnect", name, "AmneziaWG", "туннель остановился сам или выключен в клиенте AmneziaWG",
                             "awg")
            self.problem("awg_down", "AmneziaWG остановился", name, where="Движок → AmneziaWG",
                         fix="Нажми большую кнопку, чтобы включить снова, или выбери другой движок.")
            self.notify("status")

    def awg_restore(self) -> None:
        """При запуске программы: туннель AmneziaWG, включённый раньше, ещё работает — показать это."""
        key = self.settings.get("last_awg_key") or ""
        srv = self.find(key) if key else None
        if srv and srv.engine == "awg" and self.awg.running():
            self.awg_active = srv
            self.log(f"AmneziaWG работает: {srv.name}.")

    def awg_state(self) -> dict:
        if not self.awg.client and IS_WINDOWS:
            self.awg.refresh()  # клиент могли установить, пока программа открыта (проверка — пара вызовов isfile)
        own = [x for x in self.awg_servers() if x.name == warp.NAME and x.sub_id == "manual"]
        auto = IS_WINDOWS and bool(self.settings.get("awg_auto_engine", True))
        engine = "" if not self.awg.client else ("own" if os.path.dirname(self.awg.client) == own_dir() else "official")
        return {"client": bool(self.awg.client) or auto, "engine": engine, "auto": auto,
                "active": self.awg_active.key if self.awg_active else "",
                "name": self.awg_active.name if self.awg_active else "", "count": len(self.awg_servers()),
                "warp": own[0].key if own else "", "download": DOWNLOAD_URL}
