"""Настоящая проверка подключения целиком: программа (Engine) + настоящее ядро Xray + свои серверы VLESS на этой
же машине. Ловит то, чего не видно в проверке настроек (xray -test) и в самопроверке на заглушках: ядро или движок
TUN падают через несколько секунд после подключения, «подключено», а сайты не открываются.

Серверы — настоящий Xray на этой машине: VLESS + REALITY + Vision (как у большинства подписок) и VLESS без шифрования
(запасной для «мгновенного переключения»). Ключи создаются на месте, наружу ничего не уходит.

Настройки — как у человека из отчёта: «всё через VPN», российские напрямую, системный прокси, маскировка сама,
белые списки сами, мультисервер, мгновенное переключение, без автопилота. Круги:
  proxy                — без TUN;
  tun-xray / tun-singbox / tun-tun2proxy — режим TUN каждым движком (только Windows, нужны права администратора).
В каждом круге: подключение через Engine.connect, потом ~75 секунд каждые 3 секунды запрос к сайту (в TUN — без
прокси, как браузер), живы ли ядро и движок TUN, что в «проблемах» и журнале подключения. Круг прошёл, если в конце
сайты открываются: в TUN или, если TUN не держится, через системный прокси (так программа чинит себя сама с 1.26.1) —
в отчёте видно, что именно. Не прошёл — повтор без правила «Discord через VPN».
В конце — «Автонастройка» целиком.

Запуск: python build/e2e_live.py [--rounds proxy,tun-xray] [--seconds 75]. Код выхода 1 — если основной круг
(proxy, а на Windows ещё и TUN) не прошёл. Отчёт: e2e-report.txt рядом с программой.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
import urllib.request
import uuid as uuidmod
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pult import APP_VERSION, netutil, xray  # noqa: E402
from pult import engine as engmod  # noqa: E402

IS_WINDOWS = sys.platform == "win32"
EXE = "xray.exe" if IS_WINDOWS else "xray"
PROBE = "http://www.gstatic.com/generate_204"


def lan_ip() -> str:
    """Адрес основного адаптера (до включения TUN)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 53))
            return s.getsockname()[0]
    except OSError:
        return ""


# 127.0.0.1 и localhost программа считает «заглушкой провайдера» (так помечают сообщения в подписках). На Windows
# серверы слушают на адресе основного адаптера и выходят в интернет только через него (sendThrough): иначе в режиме
# TUN их собственный трафик ушёл бы в TUN — петля, которой у настоящего (удалённого) сервера не бывает, а привязка
# выходов программы к адаптеру (tun2proxy, Xray TUN) ломает соединения к петле 127.x.
HOST = (lan_ip() if IS_WINDOWS else "") or "127.0.0.2"
REPORT: list[str] = []
FAILS: list[str] = []


def say(text: str = "") -> None:
    print(text, flush=True)
    REPORT.append(text)


# ---------- ядро и серверы ----------

def core_dir(tag: str) -> str:
    """Папка с ядром: «latest» — то, что скачивает программа; иначе — конкретный выпуск."""
    folder = os.path.join(ROOT, "build", "e2e-cores", tag)
    if os.path.isfile(os.path.join(folder, EXE)):
        return folder
    os.makedirs(folder, exist_ok=True)
    if tag == "latest":
        repo_bin = os.path.join(ROOT, "bin")
        if os.path.isfile(os.path.join(repo_bin, EXE)):  # уже скачано проверкой на Windows (field_check.py)
            for name in os.listdir(repo_bin):
                if name == EXE or name.endswith(".dat") or name == xray.GEO_MARK:
                    shutil.copy2(os.path.join(repo_bin, name), folder)
            return folder
        url = "https://github.com/XTLS/Xray-core/releases/latest/download/" + xray.xray_zip_name()
    else:
        url = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/" + xray.xray_zip_name()
    zpath = os.path.join(folder, "core.zip")
    netutil.download_file(url, zpath, timeout=120)
    with zipfile.ZipFile(zpath) as zf:
        for name in zf.namelist():
            if os.path.basename(name) in (EXE, "geosite.dat", "geoip.dat"):
                with zf.open(name) as src, open(os.path.join(folder, os.path.basename(name)), "wb") as dst:
                    dst.write(src.read())
    os.remove(zpath)
    if not IS_WINDOWS:
        os.chmod(os.path.join(folder, EXE), 0o755)
    return folder


def core_version(folder: str) -> str:
    out = subprocess.run([os.path.join(folder, EXE), "version"], capture_output=True, text=True, timeout=20).stdout
    m = re.search(r"Xray (\d+\.\d+\.\d+)", out)
    return m.group(1) if m else "?"


def x25519(folder: str) -> tuple[str, str]:
    out = subprocess.run([os.path.join(folder, EXE), "x25519"], capture_output=True, text=True, timeout=20).stdout
    priv = re.search(r"Private ?[Kk]ey:\s*(\S+)", out)
    pub = re.search(r"(?:Public ?[Kk]ey|Password(?: \(PublicKey\))?):\s*(\S+)", out)
    if not priv or not pub:
        raise RuntimeError("xray x25519: непонятный вывод")
    return priv.group(1), pub.group(1)


def tls_cert(folder: str) -> dict | None:
    """Самоподписанный сертификат от самого ядра (xray tls cert): {"certificate": [...], "key": [...]}."""
    try:
        out = subprocess.run([os.path.join(folder, EXE), "tls", "cert", "--domain=www.microsoft.com"],
                             capture_output=True, text=True, timeout=20).stdout
        c = json.loads(out[out.index("{"):])
        return c if c.get("certificate") and c.get("key") else None
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def _open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


class Servers:
    """Два настоящих сервера Xray на этой машине (REALITY + Vision и простой VLESS) — для одного ядра."""

    def __init__(self, folder: str, work: str):
        self.folder, self.work = folder, work
        self.procs: list[subprocess.Popen] = []
        self.uid = str(uuidmod.uuid4())
        self.sid = os.urandom(4).hex()
        self.priv, self.pub = x25519(folder)
        self.p1, self.p2, self.p3 = netutil.find_free_ports(3, start=24600)
        # маска REALITY — свой TLS-сервер на 127.0.0.1, а не www.microsoft.com: сервер стоит на той же машине,
        # и его поход к маске ушёл бы в TUN клиента и закольцевался (у настоящего сервера такого нет)
        self.cert = tls_cert(folder)

    def config(self, reality_key: str) -> dict:
        target = f"127.0.0.1:{self.p3}" if self.cert else "www.microsoft.com:443"
        reality = {"show": False, reality_key: target, "serverNames": ["www.microsoft.com"],
                   "privateKey": self.priv, "shortIds": [self.sid]}
        return {"log": {"loglevel": "warning"},
                "inbounds": [
                    {"listen": HOST, "port": self.p1, "protocol": "vless",
                     "settings": {"clients": [{"id": self.uid, "flow": "xtls-rprx-vision"}], "decryption": "none"},
                     "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}},
                    {"listen": HOST, "port": self.p2, "protocol": "vless",
                     "settings": {"clients": [{"id": self.uid}], "decryption": "none"},
                     "streamSettings": {"network": "tcp", "security": "none"}}]
                + ([{"listen": "127.0.0.1", "port": self.p3, "protocol": "vless", "tag": "mask",
                     "settings": {"clients": [{"id": str(uuidmod.uuid4())}], "decryption": "none"},
                     "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                         "alpn": ["h2", "http/1.1"], "minVersion": "1.2",
                         "certificates": [{"certificate": self.cert["certificate"], "key": self.cert["key"]}]}}}]
                   if self.cert else []),
                # сервер на той же машине, что и клиент: защита от утечек в TUN (WFP у Xray, strict_route у
                # sing-box) закрывает порт 53 мимо туннеля всем процессам, кроме самой программы, — и нашему
                # серверу тоже. Поэтому сервер узнаёт адреса через DoH (порт 443), а запросы DNS клиента,
                # пришедшие на порт 53, отвечает сам (выход dns), а не пересылает в сеть.
                "dns": {"servers": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]},
                "routing": {"rules": [{"type": "field", "port": 53, "outboundTag": "dns-out"}]},
                "outbounds": [dict({"protocol": "freedom", "tag": "out", "settings": {"domainStrategy": "UseIPv4"}},
                                   **({"sendThrough": HOST} if not HOST.startswith("127.") else {})),
                              {"protocol": "dns", "tag": "dns-out"}]}

    def start(self) -> None:
        path = os.path.join(self.work, "server.json")
        exe = os.path.join(self.folder, EXE)
        for key in ("target", "dest"):  # новое имя поля — target; старые ядра знают только dest
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.config(key), f)
            if subprocess.run([exe, "run", "-test", "-c", path], capture_output=True, timeout=20).returncode == 0:
                break
        log = open(os.path.join(self.work, "server.log"), "wb")
        self.procs.append(subprocess.Popen([exe, "run", "-c", path], stdout=log, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL))
        deadline = time.monotonic() + 15
        while not all(_open(HOST, p) for p in (self.p1, self.p2)):
            if time.monotonic() > deadline:
                raise RuntimeError("серверы Xray не запустились: " + self.tail())
            time.sleep(0.3)

    def tail(self, n: int = 15) -> str:
        try:
            with open(os.path.join(self.work, "server.log"), encoding="utf-8", errors="replace") as f:
                return " | ".join(f.read().splitlines()[-n:])
        except OSError:
            return ""

    def links(self) -> list[str]:
        return [f"vless://{self.uid}@{HOST}:{self.p1}?type=tcp&security=reality&pbk={self.pub}&fp=chrome"
                f"&sni=www.microsoft.com&sid={self.sid}&flow=xtls-rprx-vision#E2E-Reality",
                f"vless://{self.uid}@{HOST}:{self.p2}?type=tcp&security=none#E2E-Plain"]

    def stop(self) -> None:
        for p in self.procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


# ---------- программа ----------

USER_SETTINGS = dict(
    lang="ru", mode="vpn", ru_direct=True, system_proxy=True, leak_protection=True, dns_encrypted=False,
    mask_auto=True, whitelist_auto=True, autopilot=False, multi_enabled=True,
    zapret_enabled=False, byedpi_role="off", allow_lan=False, game_mode=False, auto_connect_on_start=False,
    autostart=False, background=True, auto_routes=True, auto_stall=True, failover=True, stall_check=True,
    warp_fallback=False, family_dht=False, collect_until=0,
)
# фоновые обновления (ядро, списки) во время проверки не нужны: ядро круга не должно смениться само
QUIET = ("last_core_check", "last_geo_check", "app_update_checked")


def make_engine(folder: str, links: list[str], tun_engine: str, failover: bool) -> tuple[engmod.Engine, str]:
    app = tempfile.mkdtemp(prefix="vedomyj-e2e-")
    os.makedirs(os.path.join(app, "bin"))
    for name in os.listdir(folder):
        if name == EXE or name.endswith(".dat") or name == xray.GEO_MARK:
            shutil.copy2(os.path.join(folder, name), os.path.join(app, "bin", name))
    for sub in ("singbox", "tun2proxy"):  # движки TUN скачиваются один раз на все круги
        src = os.path.join(ROOT, "build", "e2e-cores", sub)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(app, "bin", sub), dirs_exist_ok=True)
    events: list = []
    e = engmod.Engine(app, lambda ev, **d: events.append((ev, d)))
    socks, http = netutil.find_free_ports(2, start=25800)
    e.settings.update(USER_SETTINGS, socks_port=socks, http_port=http, manual_links=list(links),
                      tun_enabled=bool(tun_engine), tun_engine=tun_engine or "auto", failover=failover,
                      **{k: time.time() for k in QUIET})
    e.save()
    e.events = events
    return e, app


def keep_tun_engines(app: str) -> None:
    """Скачанные в круге sing-box и tun2proxy — в общую папку, чтобы следующие круги их не качали снова."""
    for sub in ("singbox", "tun2proxy"):
        src = os.path.join(app, "bin", sub)
        if os.path.isdir(src) and os.listdir(src):
            shutil.copytree(src, os.path.join(ROOT, "build", "e2e-cores", sub), dirs_exist_ok=True)


def probe(proxy_port: int | None) -> tuple[bool, str]:
    handlers = [urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{proxy_port}"} if proxy_port else {})]
    opener = urllib.request.build_opener(*handlers)
    t0 = time.monotonic()
    try:
        with opener.open(PROBE, timeout=8) as r:
            ok = r.status in (200, 204)
            return ok, f"{r.status} за {int((time.monotonic() - t0) * 1000)} мс"
    except Exception as exc:  # noqa: BLE001 — в отчёт любую причину
        return False, f"{type(exc).__name__}: {str(exc)[:120]}"


def dns_lines(host: str) -> list[str]:
    """Что отвечает DNS Windows: системный и 1.1.1.1, по UDP и по TCP (по 3 с на каждый)."""
    ps = (f"foreach ($s in @('', '1.1.1.1', '172.19.0.2')) {{ foreach ($t in @($false, $true)) {{ "
          f"$n = $(if ($s) {{$s}} else {{'системный'}}) + $(if ($t) {{' TCP'}} else {{' UDP'}}); "
          f"$a = @{{Name='{host}'; Type='A'; DnsOnly=$true; QuickTimeout=$true; ErrorAction='Stop'; TcpOnly=$t}}; "
          f"if ($s) {{ $a.Server = $s }}; "
          f"try {{ $r = Resolve-DnsName @a; 'DNS ' + $n + ': ' + (($r | Where-Object {{$_.IPAddress}} | "
          f"Select-Object -First 1 -ExpandProperty IPAddress)) }} catch {{ 'DNS ' + $n + ': нет ответа' }} }} }}; "
          "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} | "
          "ForEach-Object { 'адаптер ' + $_.InterfaceAlias + ': ' + ($_.ServerAddresses -join ',') }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True,
                             timeout=90, encoding="utf-8", errors="replace").stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        out = f"PowerShell не ответил: {exc}"
    return [ln.strip()[:200] for ln in out.splitlines() if ln.strip()][:20]


def dns_diag(e) -> None:
    """Сайт не открывается в TUN из-за DNS: что отвечает DNS внутри туннеля (UDP и TCP), лог ядра про DNS."""
    for ln in dns_lines(urllib.parse.urlparse(PROBE).hostname or "www.gstatic.com"):
        say("    dns> " + ln)
    if e.tun_active in ("singbox", "tun2proxy"):
        st = e.tun_proc.helper.status(e.tun_proc.NAME)
        log = [ln.strip() for ln in str(st.get("log") or st.get("error") or "").splitlines() if ln.strip()]
        for ln in log[-25:] or ["без вывода"]:
            say("    TUN> " + ln[:260])
    for ln in [x for x in e.logs if re.search(r"dns|DNS", x)][-8:]:
        say("    лог> " + ln[:240])


def hot_check(e) -> bool:
    """1.34: свой маршрут «блок» для сайта проверки меняется в работающем ядре через его API — ядро то же
    (тот же процесс), сайт закрывается; правило убрали — сайт снова открывается, ядро опять не перезапускалось."""
    port = e.settings["http_port"]
    pid0 = e.proc.proc.pid if getattr(e.proc, "proc", None) else None
    ok0, _ = probe(port)
    e.route_site("gstatic.com", "block")
    e.reconnect()
    pid1 = e.proc.proc.pid if getattr(e.proc, "proc", None) else None
    blocked, d1 = probe(port)
    e.reset_site("gstatic.com")
    e.reconnect()
    pid2 = e.proc.proc.pid if getattr(e.proc, "proc", None) else None
    time.sleep(1)
    ok2, d2 = probe(port)
    good = ok0 and not blocked and ok2 and pid0 == pid1 == pid2
    say(f"Правка на лету (без перезапуска ядра): до {'да' if ok0 else 'нет'}, с блоком {'открылся' if blocked else 'закрыт'} "
        f"({d1}), после {'да' if ok2 else 'нет'} ({d2}); ядро {'то же' if pid0 == pid1 == pid2 else 'ПЕРЕЗАПУСКАЛОСЬ'} — "
        f"{'ПРОШЛА' if good else 'НЕ ПРОШЛА'}")
    return good


def run_round(name: str, folder: str, links: list[str], seconds: int, failover: bool = True, discord: bool = True) -> bool:
    tun_engine = name[4:] if name.startswith("tun-") else ""
    title = f"{name} | ядро {core_version(folder)} | мгновенное переключение: {'да' if failover else 'нет'}" \
        + ("" if discord else " | без правила Discord")
    say(f"\n=== Круг: {title}")
    e, app = make_engine(folder, links, tun_engine, failover)
    e.settings["discord_via_vpn"] = discord
    ok_round = True
    try:
        e.startup()
        working = e.test_all()
        say(f"Проверка серверов: работают {working} из {len(e.servers)}")
        best = e.best()
        if not best:
            say("ОШИБКА: best() не выбрал сервер")
            return False
        e.connect(best)
        say(f"Подключено: {best.name}; TUN: {e.tun_active or 'нет'}; запасной: {e._failover_tag or 'нет'}")
        if tun_engine and e.tun_active != tun_engine:
            say(f"ОШИБКА: TUN не включился движком {tun_engine}: {e.tun_error}")
            ok_round = False
        if not tun_engine and not hot_check(e):
            ok_round = False
        good = bad = 0
        deaths = []
        results: list[bool] = []
        t_end = time.monotonic() + seconds
        dns_told = False
        while time.monotonic() < t_end:
            port = None if e.tun_active else e.settings["http_port"]
            ok, detail = probe(port)
            if not ok and e.tun_active and not dns_told:
                dns_told = True
                dns_diag(e)
            good += ok
            bad += not ok
            results.append(ok)
            core = e.proc.alive()
            tunp = e.tun_proc.alive() if e.tun_active in ("singbox", "tun2proxy") else True
            stamp = f"{seconds - int(t_end - time.monotonic()):>3} с"
            if not ok or not core or not tunp:
                say(f"  {stamp}: сайт {'да' if ok else 'НЕТ'} ({detail}); ядро {'живо' if core else 'УПАЛО'}; "
                    f"TUN {'жив' if tunp else 'УПАЛ'}; подключено {e.connected}")
            if not core or not tunp:
                deaths.append(stamp)
                lines = list(e.proc.lines)[-25:] if hasattr(e.proc, "lines") else []
                for ln in lines:
                    say("    ядро> " + ln[:300])
                if e.tun_active in ("singbox", "tun2proxy"):
                    say("    TUN> " + (e.tun_proc.error() or "без текста ошибки"))
            time.sleep(3)
        say(f"Запросы к сайту: удачных {good}, неудачных {bad}; падений: {len(deaths)}")
        if tun_engine and e.tun_active != tun_engine:
            say(f"ОШИБКА: TUN {tun_engine} не удержался до конца круга (сейчас: {e.tun_active or 'прокси'})")
            ok_round = False
        probs = [f"{p['key']}: {p['title']} — {p['detail'][:200]}" for p in e.problems_list()]
        for p in probs:
            say("  проблема> " + p)
        for it in reversed(e.journal.recent(15)):
            say(f"  журнал> {it['kind']} {it['server']} ({it['who']}){': ' + it['why'] if it['why'] else ''}")
        crash = [ln for ln in e.logs if re.search(r"неожиданно|panic|fatal", ln, re.I)]
        for ln in crash[-10:]:
            say("  лог> " + ln[:300])
        tail_ok = all(results[-4:]) if len(results) >= 4 else False
        say(f"В конце круга: {'сайты открываются' if tail_ok else 'сайты НЕ открываются'}; "
            f"TUN: {e.tun_active or ('нет — программа ушла на системный прокси' if tun_engine else 'нет')}")
        if tun_engine and not e.tun_active:
            say("  TUN не удержался: " + "; ".join(f"{k}: {v[1]}" for k, v in e._tun_skip.items()))
        if not tail_ok or (deaths and not tail_ok):
            ok_round = False
    except Exception as exc:  # noqa: BLE001
        say(f"ОШИБКА круга: {exc}")
        say(traceback.format_exc()[-1500:])
        ok_round = False
    finally:
        try:
            tail = [ln for ln in e.logs][-40:]
            if not ok_round:
                for ln in tail:
                    say("  лог> " + ln[:300])
            e.shutdown()
        except Exception as exc:  # noqa: BLE001
            say(f"(завершение: {exc})")
        keep_tun_engines(app)
        shutil.rmtree(app, ignore_errors=True)
    say(f"Итог круга {name}: {'ПРОШЁЛ' if ok_round else 'НЕ ПРОШЁЛ'}")
    return ok_round


def autosetup_round(folder: str, links: list[str]) -> bool:
    say("\n=== Автонастройка целиком (без TUN)")
    e, app = make_engine(folder, links, "", True)
    try:
        e.startup()
        e.settings["engine_pick"] = "awg"   # как после нажатия WARP / AmneziaWG: «Автонастройка» всё равно должна работать
        e.settings["conn_method"] = "awg"
        e.auto_setup()
        ok, detail = probe(e.settings["http_port"])
        say(f"Автонастройка: подключено {e.connected} ({e.current.name if e.current else '-'}); сайт: {detail}")
        return bool(e.connected and ok)
    except Exception as exc:  # noqa: BLE001
        say(f"ОШИБКА автонастройки: {exc}")
        for ln in list(e.logs)[-20:]:
            say("  лог> " + ln[:300])
        return False
    finally:
        try:
            e.shutdown()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(app, ignore_errors=True)


class BanGate:
    """Вход сервера «через адрес, который забанят»: пересылает свой порт → сервер. ban() — как бан IP у ТСПУ:
    новые соединения принимаются и молчат, текущие замирают (пакеты дропаются, а не отклоняются)."""

    def __init__(self, target_host: str, target_port: int):
        import threading
        self.target = (target_host, target_port)
        self.banned = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((target_host, 0))  # не 127.0.0.1: такой адрес у «серверов-сообщений» провайдера
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.conns: list = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _pipe(self, a, b) -> None:
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                if self.banned:
                    continue  # молча проглатываем
                b.sendall(d)
        except OSError:
            pass

    def _loop(self) -> None:
        import threading
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)
            if self.banned:
                continue  # соединение есть, ответа нет
            try:
                u = socket.create_connection(self.target, timeout=5)
            except OSError:
                c.close()
                continue
            self.conns.append(u)
            threading.Thread(target=self._pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=self._pipe, args=(u, c), daemon=True).start()

    def ban(self) -> None:
        self.banned = True

    def close(self) -> None:
        self.sock.close()
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass


def ipban_round(folder: str, srv: "Servers", limit: float = 60.0) -> bool:
    """Этап 4 плана: адрес сервера банят посреди работы — программа сама уходит на другой путь (IPv6 того же
    сервера, мост или другой сервер) меньше чем за минуту, без участия человека."""
    say("\n=== Круг: бан адреса сервера посреди работы")
    gate = BanGate(HOST, srv.p1)
    main_link = srv.links()[0].replace(f"@{HOST}:{srv.p1}", f"@{HOST}:{gate.port}").replace("#E2E-Reality", "#E2E-Main")
    alt_link = srv.links()[0].replace("#E2E-Reality", "#E2E-Alt")
    e, app = make_engine(folder, [main_link, alt_link], "", True)
    e.settings["autopilot"] = True
    ok_round = False
    try:
        e.startup()
        e.test_all()
        first = next((x for x in e.servers if x.name == "E2E-Main"), None)
        if not first:
            say("ОШИБКА: нет основного сервера")
            return False
        e.connect(first)
        port = e.settings["http_port"]
        ok0, d0 = probe(port)
        say(f"Подключено: {first.name}; запасной в ядре: {e._failover_tag or 'нет'}; сайт {'да' if ok0 else 'НЕТ (' + d0 + ')'}")
        if not ok0:
            return False
        gate.ban()
        t0 = time.monotonic()
        back = None
        while time.monotonic() - t0 < limit + 30:
            ok, _d = probe(port)
            if ok:
                back = time.monotonic() - t0
                break
            time.sleep(2)
        cur = e.current.name if e.current else "-"
        if back is None:
            say(f"ОШИБКА: за {limit + 30:.0f} с связь не вернулась; сейчас: {cur}")
        else:
            ok_round = back <= limit
            say(f"Связь вернулась через {back:.0f} с (норма — до {limit:.0f} с); сейчас: {cur}; "
                f"{'ПРОШЁЛ' if ok_round else 'СЛИШКОМ ДОЛГО'}")
        for ln in [x for x in e.logs if re.search(r"переключ|запасн|не отвечает|умер|Автопилот", x, re.I)][-6:]:
            say("    лог> " + ln[:220])
        return ok_round
    except Exception:
        say("ОШИБКА: " + traceback.format_exc()[-800:])
        return False
    finally:
        gate.close()
        try:
            e.shutdown()
        except Exception:
            pass
        shutil.rmtree(app, ignore_errors=True)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    seconds = int(args[args.index("--seconds") + 1]) if "--seconds" in args else 60
    rounds = args[args.index("--rounds") + 1].split(",") if "--rounds" in args else \
        (["proxy", "tun-xray", "tun-singbox", "tun-tun2proxy"] if IS_WINDOWS else ["proxy"])
    xray.WIPE_CONFIGS = False
    say(f"Enigma {APP_VERSION} — настоящее подключение целиком ({sys.platform})")
    work = tempfile.mkdtemp(prefix="vedomyj-e2e-srv-")
    latest = core_dir("latest")
    srv = Servers(latest, work)
    srv.start()
    say(f"Серверы: REALITY + Vision и простой VLESS на {HOST}, ядро {core_version(latest)}; маска REALITY — "
        + ("свой TLS на 127.0.0.1" if srv.cert else "www.microsoft.com (xray tls cert не сработал)"))
    if IS_WINDOWS:  # для сравнения с TUN: как DNS отвечает без VPN
        for ln in dns_lines(urllib.parse.urlparse(PROBE).hostname or "www.gstatic.com"):
            say("  без VPN dns> " + ln)
    results: dict[str, bool] = {}
    try:
        for name in rounds:
            ok = run_round(name, latest, srv.links(), seconds)
            results[name] = ok
            if ok:
                continue
            # не прошло — не виновато ли правило «Discord через VPN» (процесс в маршрутах ядра, только в TUN)?
            # (мгновенное переключение и ядро 26.10.31 вместо 26.11.9 в прошлых прогонах ничего не меняли)
            results[name + " без правила Discord"] = run_round(name, latest, srv.links(), seconds, discord=False)
        results["Автонастройка после WARP/AmneziaWG"] = autosetup_round(latest, srv.links())
        if "--no-ipban" not in args:
            results["Бан адреса: сам ушёл на другой путь"] = ipban_round(latest, srv)
    finally:
        srv.stop()
        say("\nСерверы: " + (srv.tail(8) or "без ошибок"))
        shutil.rmtree(work, ignore_errors=True)
    say("\n=== Итог")
    for k, v in results.items():
        say(f"{'OK  ' if v else 'FAIL'} {k}")
    with open(os.path.join(ROOT, "e2e-report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(REPORT) + "\n")
    main_rounds = [k for k in results if k in rounds or k.startswith(("Автонастройка", "Бан адреса"))]
    sys.exit(0 if all(results[k] for k in main_rounds) else 1)


if __name__ == "__main__":
    main()
